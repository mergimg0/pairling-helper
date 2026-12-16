"""Durable parent-to-child session driving state, single-writer locks, and balanced turn digests.

Antigravity acts as the parent conductor driving one or more Pairling child sessions
(such as Codex or Claude). Child turns in the same project directory serialize through
an in-process workspace writer lock while distinct git worktrees run independently.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sqlite3
import threading
import time
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Any

VALID_DRIVE_STATES = frozenset({"driving", "idle", "needs_user"})
ALLOWED_PARENT_PROVIDERS = frozenset({"antigravity", "claude", "codex", "omp"})
QUALIFIED_SESSION_RE = re.compile(r"\A([a-z0-9_-]{1,48}):([A-Za-z0-9._:-]{1,160})\Z")

REPLY_PREVIEW_LIMIT = 3_200
DIAGNOSTIC_PREVIEW_LIMIT = 2_048
MAX_DIAGNOSTIC_EVENTS = 8
GOAL_TEXT_LIMIT = 16_000


class SessionDriverError(ValueError):
    def __init__(self, code: str, message: str, *, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def parse_qualified_session_id(raw: str | None) -> tuple[str, str, str]:
    text = str(raw or "").strip()
    match = QUALIFIED_SESSION_RE.fullmatch(text)
    if match is None:
        raise SessionDriverError(
            "bad_session_id",
            "Session ID must be provider-qualified (provider:id).",
            status=400,
        )
    provider = match.group(1).lower()
    native_id = match.group(2)
    return f"{provider}:{native_id}", provider, native_id


def _normalize_workspace_key(project: str) -> str:
    cleaned = str(project or "").strip()
    if not cleaned:
        return ""
    try:
        return os.path.realpath(os.path.expanduser(cleaned))
    except OSError:
        return os.path.abspath(os.path.expanduser(cleaned))


class _ThreadConnOwner:
    """Per-thread sentinel whose GC triggers automatic SQLite connection cleanup."""

    __slots__ = ("__weakref__",)


def _close_sqlite_conn(
    conn: sqlite3.Connection,
    open_connections: set[sqlite3.Connection],
    connections_lock: threading.Lock,
) -> None:
    with connections_lock:
        open_connections.discard(conn)
    try:
        conn.close()
    except sqlite3.Error:
        pass


class SessionDriverStore:
    """SQLite WAL store with O(1) in-memory projection for session catalog hot paths."""

    def __init__(self, db_path: str | Path):
        resolved = Path(db_path).expanduser()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._db_path = str(resolved)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._connections_lock = threading.Lock()
        self._open_connections: set[sqlite3.Connection] = set()
        self._links_by_child: dict[str, dict[str, Any]] = {}
        self._children_by_parent: dict[str, list[str]] = {}
        self._writer_cond = threading.Condition()
        self._active_writers: dict[str, str] = {}
        self._writer_leases: dict[str, tuple[str, str, float]] = {}
        self._ensure_schema()
        self._reload_cache()

    def _get_thread_conn(self) -> sqlite3.Connection:
        try:
            current_ino = int(os.stat(self._db_path).st_ino)
        except OSError:
            current_ino = None
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        conn_ino = getattr(self._local, "conn_ino", None)
        if conn is not None and (current_ino is None or conn_ino == current_ino):
            return conn
        if conn is not None:
            self.close_thread_connection()
        conn = sqlite3.connect(self._db_path, timeout=30, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            try:
                current_ino = int(os.stat(self._db_path).st_ino)
            except OSError:
                current_ino = None
        except BaseException:
            conn.close()
            raise
        owner = _ThreadConnOwner()
        finalizer = weakref.finalize(
            owner,
            _close_sqlite_conn,
            conn,
            self._open_connections,
            self._connections_lock,
        )
        self._local.conn = conn
        self._local.conn_ino = current_ino
        self._local.conn_owner = owner
        self._local.finalizer = finalizer
        with self._connections_lock:
            self._open_connections.add(conn)
        return conn

    @contextmanager
    def _write_connection(self):
        with self._lock:
            conn = self._get_thread_conn()
            try:
                yield conn
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                raise

    def close_thread_connection(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        finalizer = getattr(self._local, "finalizer", None)
        self._local.conn = None
        self._local.conn_ino = None
        self._local.conn_owner = None
        self._local.finalizer = None
        if finalizer is not None:
            try:
                finalizer.detach()
            except Exception:
                pass
        if conn is not None:
            _close_sqlite_conn(conn, self._open_connections, self._connections_lock)

    def close(self) -> None:
        finalizer = getattr(self._local, "finalizer", None)
        self._local.conn = None
        self._local.conn_ino = None
        self._local.conn_owner = None
        self._local.finalizer = None
        if finalizer is not None:
            try:
                finalizer.detach()
            except Exception:
                pass
        with self._connections_lock:
            conns = list(self._open_connections)
            self._open_connections.clear()
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _ensure_schema(self) -> None:
        with self._write_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_driver_links (
                    child_session_id TEXT PRIMARY KEY,
                    parent_session_id TEXT NOT NULL,
                    project TEXT NOT NULL,
                    drive_state TEXT NOT NULL,
                    goal TEXT NOT NULL DEFAULT '',
                    last_delivered_gen INTEGER NOT NULL DEFAULT 0,
                    last_delivered_seq INTEGER NOT NULL DEFAULT 0,
                    escalated_question TEXT,
                    last_summary TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_session_driver_parent "
                "ON session_driver_links(parent_session_id, created_at ASC)"
            )

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "child_session_id": str(row["child_session_id"]),
            "parent_session_id": str(row["parent_session_id"]),
            "project": str(row["project"] or ""),
            "drive_state": str(row["drive_state"] or "idle"),
            "goal": str(row["goal"] or ""),
            "last_delivered_gen": int(row["last_delivered_gen"] or 0),
            "last_delivered_seq": int(row["last_delivered_seq"] or 0),
            "escalated_question": (
                str(row["escalated_question"])
                if row["escalated_question"] is not None
                else None
            ),
            "last_summary": (
                str(row["last_summary"])
                if row["last_summary"] is not None
                else None
            ),
            "created_at": float(row["created_at"] or 0.0),
            "updated_at": float(row["updated_at"] or 0.0),
        }

    def _reload_cache(self) -> None:
        with self._lock:
            conn = self._get_thread_conn()
            rows = conn.execute(
                "SELECT * FROM session_driver_links ORDER BY created_at ASC, child_session_id ASC"
            ).fetchall()
            by_child: dict[str, dict[str, Any]] = {}
            by_parent: dict[str, list[str]] = {}
            for row in rows:
                item = self._row_to_dict(row)
                child_id = item["child_session_id"]
                parent_id = item["parent_session_id"]
                by_child[child_id] = item
                by_parent.setdefault(parent_id, []).append(child_id)
            self._links_by_child = by_child
            self._children_by_parent = by_parent

    def attach(
        self,
        *,
        child_session_id: str,
        parent_session_id: str,
        project: str,
        goal: str = "",
        initial_gen: int = 0,
        initial_seq: int = 0,
        now: float | None = None,
    ) -> dict[str, Any]:
        child_id, _child_provider, _ = parse_qualified_session_id(child_session_id)
        parent_id, parent_provider, _ = parse_qualified_session_id(parent_session_id)
        if parent_provider not in ALLOWED_PARENT_PROVIDERS:
            raise SessionDriverError(
                "invalid_parent_provider",
                "Parent driver must be an Antigravity, Claude, Codex, or OMP session.",
                status=400,
            )
        if child_id == parent_id:
            raise SessionDriverError(
                "self_attach_forbidden",
                "A session cannot drive itself.",
                status=400,
            )
        cleaned_goal = str(goal or "").strip()[:GOAL_TEXT_LIMIT]
        cleaned_project = str(project or "").strip()
        ts = float(time.time() if now is None else now)

        with self._write_connection() as conn:
            if parent_id in self._links_by_child:
                raise SessionDriverError(
                    "parent_cycle_forbidden",
                    "Cannot use a driven child session as a parent.",
                    status=409,
                )
            if child_id in self._children_by_parent:
                raise SessionDriverError(
                    "parent_cycle_forbidden",
                    "Cannot attach a parent session that is already driving children as a child.",
                    status=409,
                )
            cursor = parent_id
            visited = {child_id}
            while cursor in self._links_by_child:
                if cursor in visited:
                    raise SessionDriverError(
                        "parent_cycle_forbidden",
                        "Parent-child attachment would create a cycle.",
                        status=409,
                    )
                visited.add(cursor)
                cursor = self._links_by_child[cursor]["parent_session_id"]

            existing = self._links_by_child.get(child_id)
            previous_parent_id = (
                existing["parent_session_id"]
                if (existing is not None and existing["parent_session_id"] != parent_id)
                else None
            )
            created_at = existing["created_at"] if existing is not None else ts
            effective_goal = cleaned_goal if cleaned_goal else (existing["goal"] if existing else "")
            conn.execute(
                """
                INSERT INTO session_driver_links (
                    child_session_id, parent_session_id, project, drive_state, goal,
                    last_delivered_gen, last_delivered_seq, escalated_question, last_summary,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 'driving', ?, ?, ?, NULL, NULL, ?, ?)
                ON CONFLICT(child_session_id) DO UPDATE SET
                    parent_session_id = excluded.parent_session_id,
                    project = CASE WHEN excluded.project != '' THEN excluded.project ELSE session_driver_links.project END,
                    drive_state = 'driving',
                    goal = excluded.goal,
                    last_delivered_gen = excluded.last_delivered_gen,
                    last_delivered_seq = excluded.last_delivered_seq,
                    escalated_question = NULL,
                    updated_at = excluded.updated_at
                """,
                (
                    child_id,
                    parent_id,
                    cleaned_project,
                    effective_goal,
                    max(0, int(initial_gen)),
                    max(0, int(initial_seq)),
                    created_at,
                    ts,
                ),
            )
            self._reload_cache()
            result = dict(self._links_by_child[child_id])
            result["previous_parent_session_id"] = previous_parent_id
            return result

    def rekey_session_alias(self, old_session_id: str, new_session_id: str) -> bool:
        """Promote pending/launch session IDs when a spawned session resolves its final ID."""
        old_id = str(old_session_id or "").strip()
        new_id = str(new_session_id or "").strip()
        if not old_id or not new_id or old_id == new_id:
            return False
        with self._write_connection() as conn:
            changed = False
            if old_id in self._links_by_child and new_id not in self._links_by_child:
                conn.execute(
                    "UPDATE session_driver_links SET child_session_id = ?, updated_at = ? WHERE child_session_id = ?",
                    (new_id, time.time(), old_id),
                )
                changed = True
            if old_id in self._children_by_parent:
                conn.execute(
                    "UPDATE session_driver_links SET parent_session_id = ?, updated_at = ? WHERE parent_session_id = ?",
                    (new_id, time.time(), old_id),
                )
                changed = True
            if changed:
                self._reload_cache()
            return changed

    def detach(self, child_session_id: str) -> dict[str, Any] | None:
        child_id, _, _ = parse_qualified_session_id(child_session_id)
        with self._write_connection() as conn:
            existing = self._links_by_child.get(child_id)
            if existing is None:
                return None
            conn.execute(
                "DELETE FROM session_driver_links WHERE child_session_id = ?",
                (child_id,),
            )
            self._reload_cache()
        with self._writer_cond:
            for ws_key, holder in list(self._active_writers.items()):
                if holder == child_id:
                    self._active_writers.pop(ws_key, None)
            self._writer_cond.notify_all()
        return dict(existing)

    def detach_all_for_parent(self, parent_session_id: str) -> list[dict[str, Any]]:
        parent_id, _, _ = parse_qualified_session_id(parent_session_id)
        with self._write_connection() as conn:
            child_ids = list(self._children_by_parent.get(parent_id, ()))
            detached = [
                dict(self._links_by_child[cid])
                for cid in child_ids
                if cid in self._links_by_child
            ]
            if detached:
                conn.execute(
                    "DELETE FROM session_driver_links WHERE parent_session_id = ?",
                    (parent_id,),
                )
                self._reload_cache()
        if detached:
            removed_ids = {item["child_session_id"] for item in detached}
            with self._writer_cond:
                for ws_key, holder in list(self._active_writers.items()):
                    if holder in removed_ids:
                        self._active_writers.pop(ws_key, None)
                self._writer_cond.notify_all()
        return detached

    def link_for_child(self, child_session_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._links_by_child.get(str(child_session_id or "").strip())
            return dict(item) if item is not None else None

    def children_for_parent(self, parent_session_id: str) -> list[dict[str, Any]]:
        with self._lock:
            child_ids = self._children_by_parent.get(str(parent_session_id or "").strip(), ())
            return [
                dict(self._links_by_child[cid])
                for cid in child_ids
                if cid in self._links_by_child
            ]

    def all_links(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._links_by_child.values()]

    def is_actively_driven_child(self, session_id: str) -> bool:
        """True when intermediate child notifications and Inbox outcomes should stay quiet."""
        with self._lock:
            link = self._links_by_child.get(str(session_id or "").strip())
            return bool(link is not None and link.get("drive_state") == "driving")

    def mark_state(
        self,
        child_session_id: str,
        drive_state: str,
        *,
        escalated_question: str | None = None,
        summary: str | None = None,
        goal: str | None = None,
        generation: int | None = None,
        seq: int | None = None,
    ) -> dict[str, Any]:
        child_id, _, _ = parse_qualified_session_id(child_session_id)
        state = str(drive_state or "").strip().lower()
        if state not in VALID_DRIVE_STATES:
            raise SessionDriverError(
                "invalid_drive_state",
                f"drive_state must be one of {sorted(VALID_DRIVE_STATES)}",
                status=400,
            )
        with self._write_connection() as conn:
            existing = self._links_by_child.get(child_id)
            if existing is None:
                raise SessionDriverError(
                    "driver_link_not_found",
                    f"Session {child_id} is not currently attached to an Antigravity parent.",
                    status=404,
                )
            next_gen = int(generation) if generation is not None else existing["last_delivered_gen"]
            next_seq = int(seq) if seq is not None else existing["last_delivered_seq"]
            next_goal = (
                str(goal).strip()[:GOAL_TEXT_LIMIT]
                if goal is not None
                else existing["goal"]
            )
            next_question = (
                str(escalated_question).strip()[:2048]
                if state == "needs_user" and escalated_question
                else None
            )
            next_summary = (
                str(summary).strip()[:2048]
                if summary is not None
                else existing["last_summary"]
            )
            conn.execute(
                """
                UPDATE session_driver_links
                SET drive_state = ?,
                    goal = ?,
                    last_delivered_gen = ?,
                    last_delivered_seq = ?,
                    escalated_question = ?,
                    last_summary = ?,
                    updated_at = ?
                WHERE child_session_id = ?
                """,
                (
                    state,
                    next_goal,
                    max(0, next_gen),
                    max(0, next_seq),
                    next_question,
                    next_summary,
                    time.time(),
                    child_id,
                ),
            )
            self._reload_cache()
            return dict(self._links_by_child[child_id])

    def advance_cursor(self, child_session_id: str, generation: int, seq: int) -> None:
        child_id = str(child_session_id or "").strip()
        with self._write_connection() as conn:
            existing = self._links_by_child.get(child_id)
            if existing is None:
                return
            if (
                int(generation) == existing["last_delivered_gen"]
                and int(seq) <= existing["last_delivered_seq"]
            ):
                return
            conn.execute(
                """
                UPDATE session_driver_links
                SET last_delivered_gen = ?, last_delivered_seq = ?, updated_at = ?
                WHERE child_session_id = ?
                """,
                (max(0, int(generation)), max(0, int(seq)), time.time(), child_id),
            )
            self._reload_cache()

    def projection_for_session(
        self,
        session_id: str,
        *,
        send_scope_id: str | None = None,
        broker_id: str | None = None,
    ) -> dict[str, Any]:
        """O(1) in-memory parent/child catalog metadata for `_device_catalog_session`."""
        key = str(session_id or "").strip()
        if key:
            for alias in (send_scope_id, broker_id):
                alias_id = str(alias or "").strip()
                if (
                    alias_id
                    and alias_id != key
                    and QUALIFIED_SESSION_RE.fullmatch(alias_id) is not None
                    and (alias_id in self._links_by_child or alias_id in self._children_by_parent)
                ):
                    self.rekey_session_alias(alias_id, key)
        with self._lock:
            child_link = self._links_by_child.get(key)
            if child_link is not None:
                return {
                    "parent_session_id": child_link["parent_session_id"],
                    "child_session_ids": [],
                    "drive_state": child_link["drive_state"],
                    "drive_goal": child_link["goal"] or None,
                    "drive_escalated_question": child_link["escalated_question"],
                }
            child_ids = self._children_by_parent.get(key)
            if child_ids:
                children = [
                    self._links_by_child[cid]
                    for cid in child_ids
                    if cid in self._links_by_child
                ]
                states = {c["drive_state"] for c in children}
                if "needs_user" in states:
                    agg_state = "needs_user"
                elif "driving" in states:
                    agg_state = "driving"
                else:
                    agg_state = "idle"
                primary_goal = next((c["goal"] for c in children if c.get("goal")), None)
                primary_question = next(
                    (c["escalated_question"] for c in children if c.get("escalated_question")),
                    None,
                )
                return {
                    "parent_session_id": None,
                    "child_session_ids": [c["child_session_id"] for c in children],
                    "drive_state": agg_state,
                    "drive_goal": primary_goal or None,
                    "drive_escalated_question": primary_question,
                }
        return {
            "parent_session_id": None,
            "child_session_ids": [],
            "drive_state": None,
            "drive_goal": None,
            "drive_escalated_question": None,
        }

    def _prune_expired_leases_locked(self, now_mono: float) -> None:
        for ws_key, (_holder, _lease_id, expires_mono) in list(self._writer_leases.items()):
            if expires_mono <= now_mono:
                self._writer_leases.pop(ws_key, None)

    def try_claim_writer_lease(
        self,
        project: str,
        child_session_id: str,
        lease_id: str,
        *,
        ttl_seconds: float = 45.0,
    ) -> None:
        ws_key = _normalize_workspace_key(project)
        if not ws_key or not lease_id:
            return
        now_mono = time.monotonic()
        with self._writer_cond:
            self._prune_expired_leases_locked(now_mono)
            active_holder = self._active_writers.get(ws_key)
            if active_holder is not None and active_holder != child_session_id:
                raise SessionDriverError(
                    "workspace_writer_busy",
                    f"Another driven child session ({active_holder}) is still editing {project}.",
                    status=409,
                )
            existing = self._writer_leases.get(ws_key)
            if existing is not None and existing[0] != child_session_id:
                raise SessionDriverError(
                    "workspace_writer_busy",
                    f"Another driven child session ({existing[0]}) is still editing {project}.",
                    status=409,
                )
            self._writer_leases[ws_key] = (
                child_session_id,
                lease_id,
                now_mono + max(5.0, float(ttl_seconds)),
            )

    def renew_writer_lease(
        self,
        project: str,
        child_session_id: str,
        lease_id: str,
        *,
        ttl_seconds: float = 45.0,
    ) -> None:
        ws_key = _normalize_workspace_key(project)
        if not ws_key or not lease_id:
            return
        now_mono = time.monotonic()
        with self._writer_cond:
            self._prune_expired_leases_locked(now_mono)
            existing = self._writer_leases.get(ws_key)
            if existing is None or existing[0] == child_session_id:
                self._writer_leases[ws_key] = (
                    child_session_id,
                    lease_id,
                    now_mono + max(5.0, float(ttl_seconds)),
                )

    def release_writer_lease(self, child_session_id: str, lease_id: str | None = None) -> None:
        with self._writer_cond:
            for ws_key, (holder, cur_lease, _exp) in list(self._writer_leases.items()):
                if holder == child_session_id and (not lease_id or cur_lease == lease_id):
                    self._writer_leases.pop(ws_key, None)
            self._writer_cond.notify_all()

    @contextmanager
    def acquire_project_writer(
        self,
        project: str,
        child_session_id: str,
        *,
        timeout: float = 1800.0,
    ):
        """Serialize child turns in the same workspace folder while allowing parallel worktrees."""
        ws_key = _normalize_workspace_key(project)
        if not ws_key:
            yield
            return
        deadline = time.monotonic() + max(1.0, float(timeout))
        with self._writer_cond:
            while True:
                now_mono = time.monotonic()
                self._prune_expired_leases_locked(now_mono)
                holder = self._active_writers.get(ws_key)
                leased = self._writer_leases.get(ws_key)
                blocking_holder = (
                    holder
                    if (holder is not None and holder != child_session_id)
                    else (leased[0] if (leased is not None and leased[0] != child_session_id) else None)
                )
                if blocking_holder is None:
                    self._active_writers[ws_key] = child_session_id
                    break
                remaining = deadline - now_mono
                if remaining <= 0:
                    raise SessionDriverError(
                        "workspace_writer_busy",
                        f"Another driven child session ({blocking_holder}) is still editing {project}.",
                        status=409,
                    )
                self._writer_cond.wait(timeout=min(remaining, 1.0))
        try:
            yield
        finally:
            with self._writer_cond:
                if self._active_writers.get(ws_key) == child_session_id:
                    self._active_writers.pop(ws_key, None)
                self._writer_cond.notify_all()


def _bounded_text(text: str | None, limit: int) -> tuple[str, bool]:
    value = str(text or "").strip()
    if len(value) <= limit:
        return value, False
    return value[: max(0, limit - 1)].rstrip() + "…", True


def build_balanced_child_brief(
    *,
    child_session_id: str,
    session_projection: dict[str, Any] | None,
    events: list[dict[str, Any]],
    generation: int,
    from_seq: int,
    grounded_context: str | None,
    link: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Start light with milestone + reply digest; automatically expand errors and questions."""
    latest_seq = max(
        [int(from_seq)] + [int(ev.get("seq") or 0) for ev in events if isinstance(ev, dict)]
    )
    latest_reply_text = ""
    latest_reply_seq = 0
    latest_reply_truncated = False
    files_touched: list[str] = []
    seen_files: set[str] = set()
    diagnostic_events: list[dict[str, Any]] = []
    pending_calls: dict[str, dict[str, Any]] = {}

    for ev in events:
        if not isinstance(ev, dict):
            continue
        seq = int(ev.get("seq") or 0)
        kind = str(ev.get("kind") or "")
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}

        if kind == "block_text" and str(payload.get("role") or "assistant") == "assistant":
            text = str(payload.get("text") or "").strip()
            if text:
                latest_reply_text = text
                latest_reply_seq = seq
        elif kind == "tool_call":
            call_id = str(payload.get("call_id") or f"seq-{seq}")
            name = str(payload.get("name") or "tool")
            tool_input = payload.get("input")
            pending_calls[call_id] = {"name": name, "seq": seq, "input": tool_input}
            if isinstance(tool_input, dict):
                for key in ("file_path", "path", "target_file", "TargetFile", "Path"):
                    val = tool_input.get(key)
                    if isinstance(val, str) and val.strip() and val.strip() not in seen_files:
                        seen_files.add(val.strip())
                        files_touched.append(val.strip())
        elif kind == "tool_result":
            call_id = str(payload.get("call_id") or "")
            prior = pending_calls.pop(call_id, {})
            is_error = bool(payload.get("is_error"))
            diff_text = payload.get("diff")
            if isinstance(diff_text, str) and diff_text:
                for line in diff_text.splitlines():
                    if line.startswith("+++ b/"):
                        fname = line[6:].strip()
                        if fname and fname not in seen_files:
                            seen_files.add(fname)
                            files_touched.append(fname)
            if is_error and len(diagnostic_events) < MAX_DIAGNOSTIC_EVENTS:
                preview, truncated = _bounded_text(
                    json.dumps(payload.get("content"), ensure_ascii=False)
                    if isinstance(payload.get("content"), (dict, list))
                    else str(payload.get("content") or ""),
                    DIAGNOSTIC_PREVIEW_LIMIT,
                )
                diagnostic_events.append({
                    "kind": "tool_error",
                    "tool": prior.get("name") or "tool",
                    "generation": generation,
                    "seq": seq,
                    "output_preview": preview,
                    "truncated": truncated,
                })
        elif kind == "lifecycle":
            event_type = str(payload.get("event") or payload.get("state") or "").lower()
            if ("error" in event_type or "fail" in event_type) and len(diagnostic_events) < MAX_DIAGNOSTIC_EVENTS:
                preview, truncated = _bounded_text(
                    str(payload.get("detail") or payload.get("message") or event_type),
                    DIAGNOSTIC_PREVIEW_LIMIT,
                )
                diagnostic_events.append({
                    "kind": "lifecycle_error",
                    "generation": generation,
                    "seq": seq,
                    "detail": preview,
                    "truncated": truncated,
                })

    if not latest_reply_text and session_projection:
        latest_reply_text = str(session_projection.get("last_reply_preview") or "").strip()

    bounded_reply, latest_reply_truncated = _bounded_text(latest_reply_text, REPLY_PREVIEW_LIMIT)

    attention = (
        session_projection.get("terminal_attention")
        if isinstance(session_projection, dict)
        and isinstance(session_projection.get("terminal_attention"), dict)
        else None
    )
    needs_input = bool(attention and attention.get("needs_input"))
    mode = "diagnostic" if (diagnostic_events or needs_input) else "light"

    quoted_child = shlex.quote(child_session_id)
    drill_down_cmd = (
        f"pairling child events {quoted_child} --from-seq {max(1, int(from_seq))} --limit 40"
    )

    return {
        "ok": True,
        "mode": mode,
        "child_session_id": child_session_id,
        "provider": (session_projection or {}).get("provider"),
        "model": (session_projection or {}).get("model"),
        "project": (session_projection or {}).get("project") or (link or {}).get("project"),
        "lifecycle_state": (session_projection or {}).get("lifecycle_state"),
        "state": (session_projection or {}).get("state"),
        "drive_state": (link or {}).get("drive_state"),
        "goal": (link or {}).get("goal") or None,
        "cursor": {
            "generation": int(generation),
            "from_seq": int(from_seq),
            "to_seq": int(latest_seq),
            "events_in_slice": len(events),
        },
        "grounded_context": grounded_context or "",
        "latest_reply": {
            "text": bounded_reply,
            "seq": latest_reply_seq or None,
            "truncated": latest_reply_truncated,
        },
        "files_touched": files_touched[:24],
        "pending_attention": attention if needs_input else None,
        "diagnostic_events": diagnostic_events,
        "drill_down_command": drill_down_cmd,
    }


def format_parent_kickoff_prompt(brief: dict[str, Any], *, goal: str = "") -> str:
    child_id = str(brief.get("child_session_id") or "")
    quoted_child = shlex.quote(child_id)
    provider = str(brief.get("provider") or "child").upper()
    model = str(brief.get("model") or "default")
    project = str(brief.get("project") or "")
    cleaned_goal = str(goal or "").strip()
    goal_line = (
        cleaned_goal
        if cleaned_goal
        else "Read the child session digest below, infer the active task already underway, and drive it to verified completion."
    )
    digest = str(brief.get("grounded_context") or "").strip()
    latest_reply = str((brief.get("latest_reply") or {}).get("text") or "").strip()
    attention = brief.get("pending_attention")
    diagnostics = brief.get("diagnostic_events") or []

    lines = [
        f"[Pairling Parent Driver Attached — Child `{child_id}` ({provider} · {model})]",
        f"Workspace: {project}",
        f"Goal: {goal_line}",
        "",
        "Operating contract:",
        f"1. Drive `{child_id}` turn by turn until the goal is completely finished and verified (`pairling child drive {quoted_child} --prompt \"...\"`). Keep going autonomously with no arbitrary turn limit.",
        "2. Start light: rely on the turn digest returned after each turn. Only pull raw events on demand (`"
        + str(brief.get("drill_down_command") or f"pairling child events {quoted_child}")
        + "`) when debugging a failure or inspecting exact output.",
        f"3. Single writer rule: let `{child_id}` perform file edits while you inspect diffs, run checks, and direct prompts.",
        f"4. Questions & permissions: if `{child_id}` stops on a technical question clear from the codebase and goal, answer it directly (`pairling child answer {quoted_child} --call-id <id> --answers '<json>'`). If a decision changes product behavior or is destructive, pause and escalate to the user's phone Inbox (`pairling child escalate {quoted_child} --question \"...\"`).",
        f"5. When the goal is verified and complete, run `pairling child complete {quoted_child} --summary \"...\"` and present your final summary.",
    ]
    if digest:
        lines.extend(["", "Child session milestone digest:", digest])
    if latest_reply:
        lines.extend(["", "Latest child reply:", latest_reply])
    if attention:
        lines.extend(["", "Active child question/attention:", json.dumps(attention, ensure_ascii=False)])
    if diagnostics:
        lines.extend(["", "Recent child errors:", json.dumps(diagnostics, ensure_ascii=False)])
    return "\n".join(lines)


def format_parent_steering_prompt(
    *,
    child_session_id: str,
    provider: str | None,
    model: str | None,
    text: str,
    cursor_gen: int,
    cursor_seq: int,
) -> str:
    label = f"{provider or 'child'}" + (f" · {model}" if model else "")
    return (
        f"[User Steering Note from Child Session `{child_session_id}` ({label}) at [{cursor_gen}, {cursor_seq}]]\n"
        f"{text.strip()}\n\n"
        f"Incorporate this steering instruction and continue driving `{child_session_id}` to completion."
    )
