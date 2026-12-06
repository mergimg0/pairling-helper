"""Durable, privacy-bounded cross-session milestone projection.

The canonical payload remains in the provider-neutral session event stores.
This module projects only high-signal session milestones (turns, file edits,
questions/approvals, and errors) within a rolling 14-day retention window,
plus exact session/generation/sequence locators and a grounded chronological
session-context compiler.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 1
STORAGE_SCHEMA_VERSION = "2"
PREVIEW_LIMIT = 2_048
SUMMARY_LIMIT = 320
SEARCH_LIMIT = 2_048
MAX_PAGE = 100
RETENTION_DAYS = 14
RETENTION_SECONDS = RETENTION_DAYS * 24 * 60 * 60
PRUNE_INTERVAL_SECONDS = 600.0
PENDING_CALL_LIMIT_PER_SESSION = 128

VALID_CATEGORIES = {"turn", "edit", "question", "error", "tool", "thinking"}
PROJECTED_CATEGORIES = {"turn", "edit", "question", "error"}
VALID_STATUSES = {"running", "succeeded", "failed", "unknown"}

QUESTION_TOOLS = frozenset({
    "ask", "askuserquestion", "request_user_input", "ask_question",
})
EDIT_TOOLS = frozenset({
    "apply_patch", "edit", "multiedit", "multi_edit", "write", "write_file",
    "create_file", "delete_file", "str_replace_editor", "notebookedit",
})

SENSITIVE_KEY = re.compile(
    r"(?:^|_)(?:api_?key|authorization|cookie|credential|passwd|password|private_?key|secret|token)(?:$|_)",
    re.IGNORECASE,
)
SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s]+)"
)
BEARER_HEADER_RE = re.compile(
    r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+"
)
INLINE_DATA_RE = re.compile(r"data:[^;,\s]+;base64,[A-Za-z0-9+/=]{32,}")
PATCH_FILE_RE = re.compile(
    r"^\*\*\* (?:Update|Add|Delete) File:\s*(.+)$",
    re.MULTILINE,
)
HARNESS_BLOCK_RE = re.compile(
    r"<(system-reminder|task-notification|persisted-output|command-name|"
    r"command-message|command-args|local-command-caveat|local-command-stdout|"
    r"local-command-stderr|oai-mem-citation)>.*?</\1>\s*",
    re.DOTALL,
)
FTS_TOKEN_RE = re.compile(r"[\w./:-]+", flags=re.UNICODE)

_HOME_STR = str(Path.home())


def _bounded(value: Any, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        except (TypeError, ValueError):
            value = str(value)
    if "\x00" in value:
        value = value.replace("\x00", "")
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 3)] + "..."


def _redact_text(value: str) -> str:
    if not value:
        return ""
    if _HOME_STR and _HOME_STR != "/" and _HOME_STR in value:
        value = value.replace(_HOME_STR, "~")
    value = SENSITIVE_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", value)
    value = BEARER_HEADER_RE.sub(r"\1[REDACTED]", value)
    value = INLINE_DATA_RE.sub("[inline data omitted]", value)
    return value


def _redact(value: Any, key: str = "") -> Any:
    if key and SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item, key) for item in value[:32]]
    if isinstance(value, str):
        if value.startswith("data:"):
            return f"[inline data omitted: {len(value)} chars]"
        return _redact_text(value)
    return value


def _safe_json(value: Any, limit: int = PREVIEW_LIMIT) -> str:
    try:
        text = json.dumps(_redact(value), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError):
        text = _redact_text(str(value))
    return _bounded(text, limit)


def _json_byte_count(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8", errors="replace"))
    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError):
        text = str(value)
    return len(text.encode("utf-8", errors="replace"))


def _epoch(value: Any, fallback: float) -> float:
    if isinstance(value, (int, float)) and float(value) > 0:
        return float(value)
    if isinstance(value, str) and value:
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError:
            pass
    return float(fallback)


def _activity_id(session_key: str, generation: int, identity: str) -> str:
    material = f"{session_key}\0{generation}\0{identity}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _provider_from_session(session_key: str) -> str:
    provider, separator, _native = session_key.partition(":")
    return provider.lower() if separator else "unknown"


def _project_identity(project: str | None) -> tuple[str | None, str]:
    if not project:
        return None, "Unknown project"
    normalized = str(Path(project).expanduser())
    project_id = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
    name = Path(normalized).name or normalized
    return project_id, _bounded(name, 160)


def _clean_message_text(raw_value: Any) -> str:
    if not isinstance(raw_value, str) or not raw_value:
        return ""
    cleaned = raw_value
    if "<" in cleaned:
        cleaned = HARNESS_BLOCK_RE.sub("", cleaned)
    return _redact_text(cleaned.strip())


def _first_meaningful_line(text: str, limit: int = 160) -> str:
    for raw_line in text.splitlines():
        stripped = raw_line.strip().lstrip("#*-•> ").strip()
        if stripped:
            return _bounded(stripped, limit)
    return ""


def _compact_summary(text: str, limit: int = SUMMARY_LIMIT) -> str:
    collapsed = " ".join(text.split())
    return _bounded(collapsed, limit)


def _tool_summary(name: str, value: Any) -> str:
    if isinstance(value, dict):
        for key, label in (
            ("command", "Command"), ("cmd", "Command"), ("file_path", "File"),
            ("path", "Path"), ("target", "Target"), ("cwd", "Directory"),
            ("workdir", "Directory"), ("pattern", "Pattern"),
        ):
            candidate = value.get(key)
            if candidate not in (None, ""):
                return _bounded(f"{label}: {_redact_text(str(candidate))}", SUMMARY_LIMIT)
    return _bounded(f"{name} call", SUMMARY_LIMIT)


def _output_summary(content: Any, failed: bool) -> str:
    text = _redact_text(_bounded(content, PREVIEW_LIMIT))
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if first:
        return _bounded(first, SUMMARY_LIMIT)
    return "Failed without output." if failed else "Completed."


def _extract_edit_files(input_value: Any) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()

    def add_path(raw: Any) -> None:
        if not isinstance(raw, str) or not raw.strip():
            return
        cleaned = _redact_text(raw.strip())
        base = Path(cleaned).name or cleaned
        if base and base not in seen:
            seen.add(base)
            names.append(_bounded(base, 80))

    if isinstance(input_value, dict):
        for key in ("file_path", "path", "target", "TargetFile", "Path"):
            add_path(input_value.get(key))
        edits = input_value.get("edits")
        if isinstance(edits, list):
            for entry in edits[:16]:
                if isinstance(entry, dict):
                    for key in ("file_path", "path", "target"):
                        add_path(entry.get(key))
        for patch_key in ("patch", "diff", "input"):
            patch_text = input_value.get(patch_key)
            if isinstance(patch_text, str):
                for match in PATCH_FILE_RE.findall(patch_text):
                    add_path(match)
    elif isinstance(input_value, str):
        for match in PATCH_FILE_RE.findall(input_value):
            add_path(match)
    return names


def _format_edit_title(file_names: list[str], fallback_tool: str) -> str:
    if not file_names:
        return _bounded(f"Edited with {fallback_tool}", 200)
    if len(file_names) == 1:
        return _bounded(f"Edited {file_names[0]}", 200)
    if len(file_names) == 2:
        return _bounded(f"Edited {file_names[0]}, {file_names[1]}", 200)
    extra = len(file_names) - 2
    return _bounded(f"Edited {file_names[0]}, {file_names[1]} (+{extra} more)", 200)


def _question_call_details(payload: dict[str, Any]) -> tuple[str, str]:
    questions = payload.get("questions")
    if not isinstance(questions, list):
        inp = payload.get("input")
        if isinstance(inp, dict) and isinstance(inp.get("questions"), list):
            questions = inp.get("questions")
    prompts: list[str] = []
    if isinstance(questions, list):
        for q in questions[:6]:
            if isinstance(q, dict):
                text = str(q.get("question") or q.get("prompt") or q.get("title") or "").strip()
                if text:
                    prompts.append(_redact_text(text))
    if not prompts:
        inp = payload.get("input")
        if isinstance(inp, dict):
            for key in ("question", "prompt", "message", "title"):
                candidate = inp.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    prompts.append(_redact_text(candidate.strip()))
                    break
    if prompts:
        headline = _bounded(prompts[0], 200)
        if len(prompts) > 1:
            summary = _bounded(f"{prompts[0]} (+{len(prompts) - 1} more)", SUMMARY_LIMIT)
        else:
            summary = _bounded("Waiting for answer", SUMMARY_LIMIT)
        return headline, summary
    return "Question asked", "Waiting for answer"


def _question_answer_summary(payload: dict[str, Any], failed: bool) -> str:
    if failed:
        return _output_summary(payload.get("content"), True)
    answers = payload.get("answers")
    if isinstance(answers, dict) and answers:
        parts: list[str] = []
        for k, v in list(answers.items())[:4]:
            if isinstance(v, list):
                val_text = ", ".join(str(x) for x in v if x not in (None, ""))
            else:
                val_text = str(v or "")
            val_text = _redact_text(val_text.strip())
            if val_text:
                parts.append(f"{k}: {val_text}" if len(answers) > 1 else val_text)
        if parts:
            return _bounded("Answered: " + "; ".join(parts), SUMMARY_LIMIT)
    content = payload.get("content")
    if content:
        return _output_summary(content, False)
    return "Answered"


def _diff_stats_summary(diff_text: str | None, file_names: list[str], failed: bool) -> str:
    if failed:
        return "Edit failed"
    added = 0
    removed = 0
    if isinstance(diff_text, str) and diff_text:
        for line in diff_text.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                added += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
    files_part = ", ".join(file_names[:4])
    if len(file_names) > 4:
        files_part += f" (+{len(file_names) - 4} more)"
    if added or removed:
        prefix = f"{files_part} · " if files_part else ""
        return _bounded(f"{prefix}+{added} / -{removed} lines", SUMMARY_LIMIT)
    if files_part:
        return _bounded(f"Updated {files_part}", SUMMARY_LIMIT)
    return "File edit completed"


class AgentActivityStore:
    """Bounded milestone SQLite store with pooled WAL connections and zero-poll wakeup."""

    def __init__(self, db_path: str | Path, *, retention_seconds: float = RETENTION_SECONDS):
        resolved = Path(db_path).expanduser()
        self._db_path = str(resolved)
        self._retention_seconds = max(3600.0, float(retention_seconds))
        self._lock = threading.RLock()
        self._change_cond = threading.Condition()
        self._local = threading.local()
        self._connections_lock = threading.Lock()
        self._open_connections: list[sqlite3.Connection] = []
        self._fts = False
        self._version = 0
        self._index_state = "ready"
        self._indexed_through = 0.0
        self._index_message = ""
        self._last_prune_monotonic = 0.0
        self._latest_outcomes: dict[str, dict[str, Any]] = {}
        self._pending_calls: dict[tuple[str, int], OrderedDict[str, dict[str, Any]]] = {}
        self._edit_call_targets: dict[tuple[str, int, str], str] = {}
        self._ensure_schema()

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
            with self._connections_lock:
                try:
                    self._open_connections.remove(conn)
                except ValueError:
                    pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        conn = sqlite3.connect(self._db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            current_ino = int(os.stat(self._db_path).st_ino)
        except OSError:
            current_ino = None
        self._local.conn = conn
        self._local.conn_ino = current_ino
        with self._connections_lock:
            self._open_connections.append(conn)
        return conn

    @contextmanager
    def _read_connection(self):
        conn = self._get_thread_conn()
        yield conn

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
        self._local.conn = None
        self._local.conn_ino = None
        if conn is not None:
            with self._connections_lock:
                try:
                    self._open_connections.remove(conn)
                except ValueError:
                    pass
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def close(self) -> None:
        self._local.conn = None
        self._local.conn_ino = None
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

    def _notify_version(self, version: int) -> None:
        with self._change_cond:
            if version > self._version:
                self._version = version
            self._change_cond.notify_all()

    def wait_for_change(self, after_version: int, timeout: float = 20.0) -> int:
        wait_s = max(0.0, min(float(timeout), 30.0))
        with self._change_cond:
            if self._version <= after_version and wait_s > 0.0:
                self._change_cond.wait(timeout=wait_s)
            return self._version

    @property
    def current_version(self) -> int:
        with self._change_cond:
            return self._version

    def latest_outcome(self, session_key: str) -> dict[str, Any] | None:
        outcome = self._latest_outcomes.get(session_key)
        return dict(outcome) if outcome is not None else None

    def _ensure_schema(self) -> None:
        with self._write_connection() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS agent_activity_sessions ("
                " session_key TEXT PRIMARY KEY, provider_id TEXT NOT NULL, native_id TEXT NOT NULL,"
                " project_id TEXT, project_name TEXT NOT NULL, session_title TEXT,"
                " generation INTEGER NOT NULL, indexed_seq INTEGER NOT NULL DEFAULT 0,"
                " active_turn_seq INTEGER, active_turn_at REAL, updated_at REAL NOT NULL)"
            )
            session_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(agent_activity_sessions)").fetchall()
            }
            if "session_title" not in session_cols:
                conn.execute("ALTER TABLE agent_activity_sessions ADD COLUMN session_title TEXT")
            if "active_turn_seq" not in session_cols:
                conn.execute("ALTER TABLE agent_activity_sessions ADD COLUMN active_turn_seq INTEGER")
            if "active_turn_at" not in session_cols:
                conn.execute("ALTER TABLE agent_activity_sessions ADD COLUMN active_turn_at REAL")

            conn.execute(
                "CREATE TABLE IF NOT EXISTS agent_activity_items ("
                " id TEXT PRIMARY KEY, session_key TEXT NOT NULL, generation INTEGER NOT NULL,"
                " provider_id TEXT NOT NULL, project_id TEXT, project_name TEXT NOT NULL,"
                " session_title TEXT, category TEXT NOT NULL, status TEXT NOT NULL,"
                " call_id TEXT, tool_name TEXT, call_seq INTEGER, result_seq INTEGER,"
                " target_seq INTEGER NOT NULL, occurred_at REAL NOT NULL, completed_at REAL,"
                " duration_ms INTEGER, title TEXT NOT NULL, summary TEXT,"
                " input_preview TEXT, input_bytes INTEGER, output_preview TEXT,"
                " output_bytes INTEGER, search_text TEXT NOT NULL, updated_version INTEGER NOT NULL,"
                " FOREIGN KEY(session_key) REFERENCES agent_activity_sessions(session_key) ON DELETE CASCADE)"
            )
            item_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(agent_activity_items)").fetchall()
            }
            if "session_title" not in item_cols:
                conn.execute("ALTER TABLE agent_activity_items ADD COLUMN session_title TEXT")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_time "
                "ON agent_activity_items(occurred_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_scope "
                "ON agent_activity_items(provider_id, category, occurred_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_session "
                "ON agent_activity_items(session_key, generation, target_seq ASC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_version "
                "ON agent_activity_items(updated_version ASC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_call "
                "ON agent_activity_items(session_key, generation, call_id, call_seq DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_project_time "
                "ON agent_activity_items(project_id, occurred_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS agent_activity_meta ("
                " key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT OR IGNORE INTO agent_activity_meta(key, value) VALUES"
                " ('version', '0'), ('index_state', 'ready'), ('indexed_through', '0'),"
                " ('index_message', '')"
            )
            try:
                conn.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS agent_activity_fts USING fts5("
                    " search_text, content='agent_activity_items', content_rowid='rowid')"
                )
                conn.executescript(
                    "CREATE TRIGGER IF NOT EXISTS agent_activity_ai AFTER INSERT ON agent_activity_items BEGIN "
                    " INSERT INTO agent_activity_fts(rowid, search_text) VALUES (new.rowid, new.search_text); END;"
                    "CREATE TRIGGER IF NOT EXISTS agent_activity_ad AFTER DELETE ON agent_activity_items BEGIN "
                    " INSERT INTO agent_activity_fts(agent_activity_fts, rowid, search_text)"
                    " VALUES('delete', old.rowid, old.search_text); END;"
                    "CREATE TRIGGER IF NOT EXISTS agent_activity_au AFTER UPDATE ON agent_activity_items BEGIN "
                    " INSERT INTO agent_activity_fts(agent_activity_fts, rowid, search_text)"
                    " VALUES('delete', old.rowid, old.search_text);"
                    " INSERT INTO agent_activity_fts(rowid, search_text) VALUES (new.rowid, new.search_text); END;"
                )
                self._fts = True
            except sqlite3.OperationalError:
                self._fts = False

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_activity_turn_outcomes "
                "ON agent_activity_items(category, status, occurred_at ASC)"
            )

            prior_schema = self._meta(conn, "storage_schema", "")
            if prior_schema != STORAGE_SCHEMA_VERSION:
                # Purge legacy raw tool/thinking rows once when upgrading to milestone schema v2.
                conn.execute("DELETE FROM agent_activity_items")
                conn.execute("DELETE FROM agent_activity_sessions")
                if self._fts:
                    try:
                        conn.execute("INSERT INTO agent_activity_fts(agent_activity_fts) VALUES('rebuild')")
                    except sqlite3.OperationalError:
                        pass
                next_ver = int(self._meta(conn, "version", "0") or 0) + 1
                for k, v in (
                    ("storage_schema", STORAGE_SCHEMA_VERSION),
                    ("version", str(next_ver)),
                    ("index_state", "ready"),
                    ("index_message", ""),
                ):
                    conn.execute(
                        "INSERT INTO agent_activity_meta(key, value) VALUES(?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (k, v),
                    )

            self._version = int(self._meta(conn, "version", "0") or 0)
            self._index_state = self._meta(conn, "index_state", "ready") or "ready"
            self._indexed_through = float(self._meta(conn, "indexed_through", "0") or 0.0)
            self._index_message = self._meta(conn, "index_message", "")

            for row in conn.execute(
                "SELECT session_key, summary, duration_ms, COALESCE(completed_at, occurred_at) AS ts "
                "FROM agent_activity_items "
                "WHERE category='turn' AND status='succeeded' "
                "ORDER BY occurred_at ASC"
            ).fetchall():
                if row["summary"]:
                    self._latest_outcomes[str(row["session_key"])] = {
                        "last_reply_preview": str(row["summary"]),
                        "last_turn_duration_ms": int(row["duration_ms"]) if row["duration_ms"] is not None else None,
                        "last_turn_at": float(row["ts"] or 0.0),
                    }

    @staticmethod
    def _meta(conn: sqlite3.Connection, key: str, default: str = "") -> str:
        row = conn.execute("SELECT value FROM agent_activity_meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row is not None else default

    def _allocate_version_locked(self, conn: sqlite3.Connection) -> int:
        next_val = max(self._version, int(self._meta(conn, "version", "0") or 0)) + 1
        if next_val % 500 == 0:
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.OperationalError:
                pass
        conn.execute(
            "INSERT INTO agent_activity_meta(key, value) VALUES('version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(next_val),),
        )
        return next_val

    def _maybe_prune_expired_locked(self, conn: sqlite3.Connection, *, now_epoch: float | None = None) -> int:
        mono = time.monotonic()
        if now_epoch is None and (mono - self._last_prune_monotonic) < PRUNE_INTERVAL_SECONDS:
            return 0
        self._last_prune_monotonic = mono
        cutoff = float(now_epoch if now_epoch is not None else time.time()) - self._retention_seconds
        if cutoff <= 0:
            return 0
        cursor = conn.execute(
            "DELETE FROM agent_activity_items WHERE occurred_at < ?",
            (cutoff,),
        )
        return max(0, int(cursor.rowcount or 0))

    def prune_expired(self, *, now_epoch: float | None = None) -> int:
        with self._write_connection() as conn:
            removed = self._maybe_prune_expired_locked(conn, now_epoch=now_epoch if now_epoch is not None else time.time())
            if removed > 0:
                version = self._allocate_version_locked(conn)
                self._notify_version(version)
            return removed

    def set_index_state(self, state: str, *, indexed_through: float = 0, message: str = "") -> None:
        if state not in {"ready", "backfilling", "degraded"}:
            raise ValueError("invalid activity index state")
        bounded_msg = _bounded(message, 240)
        bounded_through = max(0.0, float(indexed_through))
        with self._write_connection() as conn:
            if (
                state == self._index_state
                and bounded_msg == self._index_message
                and (bounded_through == 0.0 or abs(bounded_through - self._indexed_through) < 1.0)
            ):
                return
            version = self._allocate_version_locked(conn)
            effective_through = bounded_through if bounded_through > 0 else self._indexed_through
            values = {
                "index_state": state,
                "indexed_through": str(effective_through),
                "index_message": bounded_msg,
                "index_version": str(version),
            }
            for key, value in values.items():
                conn.execute(
                    "INSERT INTO agent_activity_meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, value),
                )
            self._index_state = state
            self._indexed_through = effective_through
            self._index_message = bounded_msg
        self._notify_version(version)

    def _register_session_locked(
        self,
        conn: sqlite3.Connection,
        session_key: str,
        *,
        provider_id: str | None = None,
        native_id: str | None = None,
        project: str | None = None,
        session_title: str | None = None,
        generation: int = 1,
    ) -> sqlite3.Row:
        provider = (provider_id or _provider_from_session(session_key)).strip().lower() or "unknown"
        native = native_id or session_key.partition(":")[2] or session_key
        project_id, project_name = _project_identity(project)
        clean_title = _bounded(_redact_text(session_title.strip()), 160) if isinstance(session_title, str) and session_title.strip() else None
        generation = max(1, int(generation))
        now = time.time()
        prior = conn.execute(
            "SELECT generation FROM agent_activity_sessions WHERE session_key=?",
            (session_key,),
        ).fetchone()
        if prior is not None and int(prior["generation"]) != generation:
            conn.execute("DELETE FROM agent_activity_items WHERE session_key=?", (session_key,))
            self._pending_calls.pop((session_key, int(prior["generation"])), None)
        conn.execute(
            "INSERT INTO agent_activity_sessions("
            " session_key, provider_id, native_id, project_id, project_name, session_title,"
            " generation, indexed_seq, active_turn_seq, active_turn_at, updated_at)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?) ON CONFLICT(session_key) DO UPDATE SET"
            " provider_id=excluded.provider_id, native_id=excluded.native_id,"
            " project_id=COALESCE(excluded.project_id, agent_activity_sessions.project_id),"
            " project_name=CASE WHEN excluded.project_id IS NULL THEN agent_activity_sessions.project_name"
            " ELSE excluded.project_name END,"
            " session_title=COALESCE(excluded.session_title, agent_activity_sessions.session_title),"
            " indexed_seq=CASE WHEN agent_activity_sessions.generation<>excluded.generation"
            " THEN 0 ELSE agent_activity_sessions.indexed_seq END,"
            " active_turn_seq=CASE WHEN agent_activity_sessions.generation<>excluded.generation"
            " THEN NULL ELSE agent_activity_sessions.active_turn_seq END,"
            " active_turn_at=CASE WHEN agent_activity_sessions.generation<>excluded.generation"
            " THEN NULL ELSE agent_activity_sessions.active_turn_at END,"
            " generation=excluded.generation, updated_at=excluded.updated_at",
            (
                session_key,
                provider,
                native,
                project_id,
                project_name,
                clean_title,
                generation,
                now,
            ),
        )
        row = conn.execute(
            "SELECT * FROM agent_activity_sessions WHERE session_key=?",
            (session_key,),
        ).fetchone()
        assert row is not None
        return row

    def register_session(
        self,
        session_key: str,
        *,
        provider_id: str | None = None,
        native_id: str | None = None,
        project: str | None = None,
        session_title: str | None = None,
        generation: int = 1,
    ) -> None:
        with self._write_connection() as conn:
            self._register_session_locked(
                conn,
                session_key,
                provider_id=provider_id,
                native_id=native_id,
                project=project,
                session_title=session_title,
                generation=generation,
            )

    def remove_session(self, session_key: str) -> None:
        version: int | None = None
        with self._write_connection() as conn:
            exists = conn.execute(
                "SELECT generation FROM agent_activity_sessions WHERE session_key=?",
                (session_key,),
            ).fetchone()
            if exists is None:
                return
            self._pending_calls.pop((session_key, int(exists["generation"])), None)
            self._latest_outcomes.pop(session_key, None)
            conn.execute(
                "DELETE FROM agent_activity_sessions WHERE session_key=?",
                (session_key,),
            )
            version = self._allocate_version_locked(conn)
        if version is not None:
            self._notify_version(version)

    def indexed_seq(self, session_key: str, generation: int) -> int:
        with self._lock, self._read_connection() as conn:
            row = conn.execute(
                "SELECT indexed_seq, generation FROM agent_activity_sessions WHERE session_key=?",
                (session_key,),
            ).fetchone()
        if row is None or int(row["generation"]) != int(generation):
            return 0
        return max(0, int(row["indexed_seq"]))

    def project_events(
        self,
        session_key: str,
        generation: int,
        events: Iterable[dict[str, Any]],
        *,
        provider_id: str | None = None,
        native_id: str | None = None,
        project: str | None = None,
        session_title: str | None = None,
    ) -> int:
        generation = max(1, int(generation))
        event_list = list(events)
        if not event_list:
            self.register_session(
                session_key,
                provider_id=provider_id,
                native_id=native_id,
                project=project,
                session_title=session_title,
                generation=generation,
            )
            return 0

        committed_version: int | None = None
        projected = 0
        with self._write_connection() as conn:
            session = self._register_session_locked(
                conn,
                session_key,
                provider_id=provider_id,
                native_id=native_id,
                project=project,
                session_title=session_title,
                generation=generation,
            )
            last_seq = max(0, int(session["indexed_seq"] or 0))
            active_turn_seq: int | None = (
                int(session["active_turn_seq"])
                if session["active_turn_seq"] is not None
                else None
            )
            active_turn_at: float | None = (
                float(session["active_turn_at"])
                if session["active_turn_at"] is not None
                else None
            )
            resolved_session_title: str | None = (
                str(session["session_title"])
                if session["session_title"]
                else None
            )
            batch_version: int | None = None

            def ensure_batch_version() -> int:
                nonlocal batch_version
                if batch_version is None:
                    batch_version = self._allocate_version_locked(conn)
                return batch_version

            cutoff = time.time() - self._retention_seconds
            pending_map = self._pending_calls.setdefault((session_key, generation), OrderedDict())
            if len(self._pending_calls) > 2048:
                oldest_pending_key = next(iter(self._pending_calls))
                if oldest_pending_key != (session_key, generation):
                    self._pending_calls.pop(oldest_pending_key, None)

            for event in event_list:
                seq = max(0, int(event.get("seq") or 0))
                if seq <= last_seq:
                    continue
                payload = event.get("payload")
                if not isinstance(payload, dict):
                    payload = {
                        k: v for k, v in event.items()
                        if k not in {"seq", "kind", "ingested_at", "raw"}
                    }
                kind = str(event.get("kind") or "")
                observed = _epoch(payload.get("ts"), float(event.get("ingested_at") or time.time()))
                within_retention = observed >= cutoff

                if kind == "block_text":
                    role = str(payload.get("role") or "").strip().lower()
                    clean_text = _clean_message_text(payload.get("text"))
                    if clean_text:
                        text_bytes = max(
                            0,
                            int(payload.get("text_bytes") or len(clean_text.encode("utf-8", errors="replace"))),
                        )
                        if role == "user":
                            active_turn_seq = seq
                            active_turn_at = observed
                            if not resolved_session_title:
                                resolved_session_title = _first_meaningful_line(clean_text, 120) or None
                            if within_retention:
                                self._upsert_turn_prompt(
                                    conn,
                                    session,
                                    generation,
                                    resolved_session_title,
                                    seq,
                                    observed,
                                    clean_text,
                                    text_bytes,
                                    ensure_batch_version(),
                                )
                                projected += 1
                        elif role == "assistant":
                            duration_ms = (
                                max(0, int((observed - active_turn_at) * 1000))
                                if active_turn_at is not None and observed >= active_turn_at
                                else None
                            )
                            summary = _compact_summary(clean_text, SUMMARY_LIMIT)
                            if summary:
                                self._latest_outcomes[session_key] = {
                                    "last_reply_preview": summary,
                                    "last_turn_duration_ms": duration_ms,
                                    "last_turn_at": observed,
                                }
                                if len(self._latest_outcomes) > 2048:
                                    oldest_outcome_key = next(iter(self._latest_outcomes))
                                    if oldest_outcome_key != session_key:
                                        self._latest_outcomes.pop(oldest_outcome_key, None)
                            if within_retention:
                                self._upsert_turn_reply(
                                    conn,
                                    session,
                                    generation,
                                    resolved_session_title,
                                    active_turn_seq,
                                    active_turn_at,
                                    seq,
                                    observed,
                                    clean_text,
                                    text_bytes,
                                    summary,
                                    duration_ms,
                                    ensure_batch_version(),
                                )
                                projected += 1

                elif kind == "tool_call":
                    name = _bounded(payload.get("name") or "Tool", 160)
                    normalized_name = name.lower().replace(" ", "_")
                    call_id = _bounded(payload.get("call_id") or f"seq-{seq}", 256)
                    if normalized_name in QUESTION_TOOLS:
                        if within_retention:
                            self._project_question_call(
                                conn,
                                session,
                                generation,
                                resolved_session_title,
                                seq,
                                observed,
                                call_id,
                                name,
                                payload,
                                ensure_batch_version(),
                            )
                            projected += 1
                    elif normalized_name in EDIT_TOOLS:
                        if within_retention:
                            self._project_edit_call(
                                conn,
                                session,
                                generation,
                                resolved_session_title,
                                active_turn_seq,
                                seq,
                                observed,
                                call_id,
                                name,
                                payload,
                                ensure_batch_version(),
                            )
                            projected += 1
                    else:
                        input_val = payload.get("input")
                        input_bytes = payload.get("input_bytes")
                        if not isinstance(input_bytes, int):
                            input_bytes = _json_byte_count(input_val)
                        pending_map[call_id] = {
                            "seq": seq,
                            "observed": observed,
                            "name": name,
                            "input_preview": _safe_json(input_val),
                            "input_bytes": max(0, int(input_bytes)),
                            "summary": _tool_summary(name, _redact(input_val)),
                        }
                        pending_map.move_to_end(call_id)
                        while len(pending_map) > PENDING_CALL_LIMIT_PER_SESSION:
                            pending_map.popitem(last=False)

                elif kind == "tool_result":
                    if within_retention:
                        wrote = self._project_tool_result(
                            conn,
                            session,
                            generation,
                            resolved_session_title,
                            seq,
                            observed,
                            payload,
                            pending_map,
                            ensure_batch_version,
                        )
                        if wrote:
                            projected += 1
                    else:
                        call_id = _bounded(payload.get("call_id") or "", 256)
                        if call_id:
                            pending_map.pop(call_id, None)

                elif kind == "lifecycle" and str(payload.get("subtype") or "").lower() in {
                    "error", "failed", "failure", "unparsed", "oversized_line",
                }:
                    if within_retention:
                        self._project_lifecycle_error(
                            conn,
                            session,
                            generation,
                            resolved_session_title,
                            seq,
                            observed,
                            payload,
                            ensure_batch_version(),
                        )
                        projected += 1

                last_seq = max(last_seq, seq)

            conn.execute(
                "UPDATE agent_activity_sessions "
                "SET indexed_seq=?, session_title=COALESCE(?, session_title), "
                "active_turn_seq=?, active_turn_at=?, updated_at=? "
                "WHERE session_key=?",
                (
                    last_seq,
                    resolved_session_title,
                    active_turn_seq,
                    active_turn_at,
                    time.time(),
                    session_key,
                ),
            )
            pruned = self._maybe_prune_expired_locked(conn)
            if pruned > 0 and batch_version is None:
                batch_version = self._allocate_version_locked(conn)
            committed_version = batch_version

        if committed_version is not None:
            self._notify_version(committed_version)
        return projected

    def _base_values(
        self,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
    ) -> dict[str, Any]:
        return {
            "session_key": str(session["session_key"]),
            "generation": generation,
            "provider_id": str(session["provider_id"]),
            "project_id": session["project_id"],
            "project_name": str(session["project_name"]),
            "session_title": session_title or session["session_title"],
        }

    @staticmethod
    def _upsert(conn: sqlite3.Connection, values: dict[str, Any], version: int) -> None:
        values["updated_version"] = version
        columns = (
            "id", "session_key", "generation", "provider_id", "project_id", "project_name",
            "session_title", "category", "status", "call_id", "tool_name", "call_seq",
            "result_seq", "target_seq", "occurred_at", "completed_at", "duration_ms",
            "title", "summary", "input_preview", "input_bytes", "output_preview",
            "output_bytes", "search_text", "updated_version",
        )
        placeholders = ",".join("?" for _ in columns)
        updates = ",".join(f"{column}=excluded.{column}" for column in columns if column != "id")
        conn.execute(
            f"INSERT INTO agent_activity_items({','.join(columns)}) VALUES({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {updates}",
            tuple(values.get(column) for column in columns),
        )

    def _upsert_turn_prompt(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        seq: int,
        observed: float,
        clean_text: str,
        text_bytes: int,
        version: int,
    ) -> None:
        session_key = str(session["session_key"])
        item_id = _activity_id(session_key, generation, f"turn:{seq}")
        headline = _first_meaningful_line(clean_text, 200) or "Prompt sent"
        input_preview = _bounded(clean_text, PREVIEW_LIMIT)
        base = self._base_values(session, generation, session_title)
        values = {
            **base,
            "id": item_id,
            "category": "turn",
            "status": "running",
            "call_id": f"turn-{seq}",
            "tool_name": None,
            "call_seq": seq,
            "result_seq": None,
            "target_seq": seq,
            "occurred_at": observed,
            "completed_at": None,
            "duration_ms": None,
            "title": headline,
            "summary": "Turn in progress",
            "input_preview": input_preview,
            "input_bytes": text_bytes,
            "output_preview": None,
            "output_bytes": None,
            "search_text": _bounded(
                " ".join(filter(None, [headline, input_preview, base["project_name"], base["session_title"]])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, version)

    def _upsert_turn_reply(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        active_turn_seq: int | None,
        active_turn_at: float | None,
        seq: int,
        observed: float,
        clean_text: str,
        text_bytes: int,
        summary: str,
        duration_ms: int | None,
        version: int,
    ) -> None:
        session_key = str(session["session_key"])
        output_preview = _bounded(clean_text, PREVIEW_LIMIT)
        base = self._base_values(session, generation, session_title)
        if active_turn_seq is not None:
            item_id = _activity_id(session_key, generation, f"turn:{active_turn_seq}")
            existing = conn.execute(
                "SELECT * FROM agent_activity_items WHERE id=?",
                (item_id,),
            ).fetchone()
            if existing is not None:
                values = {col: existing[col] for col in existing.keys()}
                values.update({
                    "session_title": base["session_title"] or existing["session_title"],
                    "status": "succeeded",
                    "result_seq": seq,
                    "target_seq": seq,
                    "occurred_at": observed,
                    "completed_at": observed,
                    "duration_ms": duration_ms,
                    "summary": summary or _first_meaningful_line(clean_text, SUMMARY_LIMIT) or "Turn completed",
                    "output_preview": output_preview,
                    "output_bytes": text_bytes,
                })
                values["search_text"] = _bounded(
                    " ".join(filter(None, [
                        str(existing["title"]),
                        str(existing["input_preview"] or ""),
                        summary,
                        output_preview,
                        base["project_name"],
                        values["session_title"],
                    ])),
                    SEARCH_LIMIT,
                )
                self._upsert(conn, values, version)
                return

        headline = (
            base["session_title"]
            or _first_meaningful_line(clean_text, 200)
            or "Turn completed"
        )
        values = {
            **base,
            "id": _activity_id(session_key, generation, f"turn:reply:{seq}"),
            "category": "turn",
            "status": "succeeded",
            "call_id": None,
            "tool_name": None,
            "call_seq": active_turn_seq,
            "result_seq": seq,
            "target_seq": seq,
            "occurred_at": observed,
            "completed_at": observed,
            "duration_ms": duration_ms,
            "title": _bounded(headline, 200),
            "summary": summary or "Turn completed",
            "input_preview": None,
            "input_bytes": None,
            "output_preview": output_preview,
            "output_bytes": text_bytes,
            "search_text": _bounded(
                " ".join(filter(None, [headline, summary, output_preview, base["project_name"], base["session_title"]])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, version)

    def _project_question_call(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        seq: int,
        observed: float,
        call_id: str,
        name: str,
        payload: dict[str, Any],
        version: int,
    ) -> None:
        headline, summary = _question_call_details(payload)
        input_value = payload.get("questions") or payload.get("input")
        input_preview = _safe_json(input_value)
        input_bytes = payload.get("input_bytes")
        if not isinstance(input_bytes, int):
            input_bytes = _json_byte_count(input_value)
        base = self._base_values(session, generation, session_title)
        values = {
            **base,
            "id": _activity_id(str(session["session_key"]), generation, f"question:{call_id}:{seq}"),
            "category": "question",
            "status": "running",
            "call_id": call_id,
            "tool_name": name,
            "call_seq": seq,
            "result_seq": None,
            "target_seq": seq,
            "occurred_at": observed,
            "completed_at": None,
            "duration_ms": None,
            "title": headline,
            "summary": summary,
            "input_preview": input_preview,
            "input_bytes": max(0, int(input_bytes)),
            "output_preview": None,
            "output_bytes": None,
            "search_text": _bounded(
                " ".join(filter(None, [name, headline, summary, input_preview, base["project_name"], base["session_title"]])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, version)

    def _project_edit_call(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        active_turn_seq: int | None,
        seq: int,
        observed: float,
        call_id: str,
        name: str,
        payload: dict[str, Any],
        version: int,
    ) -> None:
        session_key = str(session["session_key"])
        input_value = payload.get("input")
        file_names = _extract_edit_files(input_value)
        input_preview = _safe_json(input_value)
        input_bytes = payload.get("input_bytes")
        if not isinstance(input_bytes, int):
            input_bytes = _json_byte_count(input_value)
        base = self._base_values(session, generation, session_title)

        identity = f"turn-edits:{active_turn_seq}" if active_turn_seq is not None else f"edit:{call_id}:{seq}"
        item_id = _activity_id(session_key, generation, identity)
        self._edit_call_targets[(session_key, generation, call_id)] = item_id
        if len(self._edit_call_targets) > 4096:
            self._edit_call_targets.pop(next(iter(self._edit_call_targets)), None)

        existing = conn.execute(
            "SELECT * FROM agent_activity_items WHERE id=?",
            (item_id,),
        ).fetchone() if active_turn_seq is not None else None

        if existing is not None:
            prior_files: list[str] = []
            prior_summary = str(existing["summary"] or "")
            for existing_name in file_names:
                if existing_name not in prior_files:
                    prior_files.append(existing_name)
            # Extract previously recorded filenames from title if present.
            prior_title = str(existing["title"] or "")
            if prior_title.startswith("Edited ") and not prior_title.startswith("Edited with "):
                raw_part = prior_title[len("Edited "):].split(" (+")[0]
                for token in raw_part.split(","):
                    cleaned_tok = token.strip()
                    if cleaned_tok and cleaned_tok not in prior_files:
                        prior_files.insert(0, cleaned_tok)
            merged_title = _format_edit_title(prior_files, name)
            merged_summary = _bounded(
                ", ".join(prior_files[:5]) if prior_files else (prior_summary or _tool_summary(name, _redact(input_value))),
                SUMMARY_LIMIT,
            )
            values = {col: existing[col] for col in existing.keys()}
            values.update({
                "session_title": base["session_title"] or existing["session_title"],
                "call_id": call_id,
                "tool_name": name,
                "target_seq": seq,
                "occurred_at": observed,
                "title": merged_title,
                "summary": merged_summary,
                "input_bytes": int(existing["input_bytes"] or 0) + max(0, int(input_bytes)),
            })
            values["search_text"] = _bounded(
                " ".join(filter(None, [str(existing["search_text"]), merged_title, input_preview])),
                SEARCH_LIMIT,
            )
            self._upsert(conn, values, version)
            return

        title = _format_edit_title(file_names, name)
        summary = _tool_summary(name, _redact(input_value))
        values = {
            **base,
            "id": item_id,
            "category": "edit",
            "status": "running",
            "call_id": call_id,
            "tool_name": name,
            "call_seq": seq,
            "result_seq": None,
            "target_seq": seq,
            "occurred_at": observed,
            "completed_at": None,
            "duration_ms": None,
            "title": title,
            "summary": summary,
            "input_preview": input_preview,
            "input_bytes": max(0, int(input_bytes)),
            "output_preview": None,
            "output_bytes": None,
            "search_text": _bounded(
                " ".join(filter(None, [name, title, summary, input_preview, base["project_name"], base["session_title"]])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, version)

    def _project_tool_result(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        seq: int,
        observed: float,
        payload: dict[str, Any],
        pending_map: OrderedDict[str, dict[str, Any]],
        ensure_version,
    ) -> bool:
        session_key = str(session["session_key"])
        call_id = _bounded(payload.get("call_id") or "", 256)
        failed = bool(payload.get("is_error"))
        content = payload.get("content")
        diff_text = payload.get("diff") if isinstance(payload.get("diff"), str) else None
        effective_output = diff_text if diff_text else str(content or "")
        output_preview = _bounded(_redact_text(effective_output), PREVIEW_LIMIT)
        output_bytes = payload.get("content_bytes")
        if not isinstance(output_bytes, int):
            output_bytes = len(effective_output.encode("utf-8", errors="replace"))

        call = None
        if call_id:
            mapped_item_id = self._edit_call_targets.pop((session_key, generation, call_id), None)
            if mapped_item_id:
                call = conn.execute(
                    "SELECT * FROM agent_activity_items WHERE id=?",
                    (mapped_item_id,),
                ).fetchone()
            if call is None:
                call = conn.execute(
                    "SELECT * FROM agent_activity_items "
                    "WHERE session_key=? AND generation=? AND call_id=? "
                    "ORDER BY call_seq DESC LIMIT 1",
                    (session_key, generation, call_id),
                ).fetchone()

        if call is not None:
            occurred = float(call["occurred_at"])
            duration = max(0, int((observed - occurred) * 1000))
            category = str(call["category"])
            if category == "question":
                summary = _question_answer_summary(payload, failed)
            elif category == "edit":
                file_names: list[str] = []
                prior_title = str(call["title"] or "")
                if prior_title.startswith("Edited ") and not prior_title.startswith("Edited with "):
                    raw_part = prior_title[len("Edited "):].split(" (+")[0]
                    file_names = [tok.strip() for tok in raw_part.split(",") if tok.strip()]
                summary = (
                    _output_summary(content, True)
                    if failed
                    else _diff_stats_summary(diff_text, file_names, False)
                )
            else:
                summary = _output_summary(content, failed)

            prior_output = str(call["output_preview"] or "")
            merged_output = (
                _bounded(prior_output + "\n\n" + output_preview, PREVIEW_LIMIT)
                if prior_output and output_preview and category == "edit"
                else output_preview
            )
            next_status = "failed" if (failed or str(call["status"]) == "failed") else "succeeded"
            values = {column: call[column] for column in call.keys()}
            values.update({
                "session_title": session_title or call["session_title"],
                "status": next_status,
                "result_seq": seq,
                "target_seq": int(call["call_seq"] or seq),
                "completed_at": observed,
                "duration_ms": duration,
                "summary": summary,
                "output_preview": merged_output,
                "output_bytes": max(0, int(call["output_bytes"] or 0)) + max(0, int(output_bytes))
                if category == "edit" and call["output_bytes"] is not None
                else max(0, int(output_bytes)),
            })
            values["search_text"] = _bounded(
                " ".join(filter(None, [str(call["search_text"]), summary, output_preview])),
                SEARCH_LIMIT,
            )
            self._upsert(conn, values, ensure_version())
            return True

        stashed = pending_map.pop(call_id, None) if call_id else None
        if not failed:
            # Succeeded read/exec/shell tool calls are deliberately not indexed.
            return False

        base = self._base_values(session, generation, session_title)
        tool_name = stashed["name"] if stashed else None
        call_seq = stashed["seq"] if stashed else None
        started_at = float(stashed["observed"]) if stashed else observed
        duration = max(0, int((observed - started_at) * 1000)) if stashed else None
        title = _bounded(f"{tool_name} failed" if tool_name else "Tool failed", 200)
        summary = _output_summary(content, True)
        input_preview = stashed["input_preview"] if stashed else None
        input_bytes = stashed["input_bytes"] if stashed else None
        values = {
            **base,
            "id": _activity_id(session_key, generation, f"tool-error:{call_id or seq}:{seq}"),
            "category": "error",
            "status": "failed",
            "call_id": call_id or None,
            "tool_name": tool_name,
            "call_seq": call_seq,
            "result_seq": seq,
            "target_seq": call_seq or seq,
            "occurred_at": observed,
            "completed_at": observed,
            "duration_ms": duration,
            "title": title,
            "summary": summary,
            "input_preview": input_preview,
            "input_bytes": input_bytes,
            "output_preview": output_preview,
            "output_bytes": max(0, int(output_bytes)),
            "search_text": _bounded(
                " ".join(filter(None, [
                    title,
                    summary,
                    input_preview or "",
                    output_preview,
                    base["project_name"],
                    base["session_title"],
                ])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, ensure_version())
        return True

    def _project_lifecycle_error(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        generation: int,
        session_title: str | None,
        seq: int,
        observed: float,
        payload: dict[str, Any],
        version: int,
    ) -> None:
        subtype = _bounded(payload.get("subtype") or "error", 120)
        summary = _bounded(_redact_text(str(payload.get("text") or payload.get("content") or "")), SUMMARY_LIMIT)
        base = self._base_values(session, generation, session_title)
        title = _bounded(subtype.replace("_", " ").title(), 200)
        values = {
            **base,
            "id": _activity_id(str(session["session_key"]), generation, f"error:{seq}"),
            "category": "error",
            "status": "failed",
            "call_id": None,
            "tool_name": None,
            "call_seq": None,
            "result_seq": None,
            "target_seq": seq,
            "occurred_at": observed,
            "completed_at": observed,
            "duration_ms": None,
            "title": title,
            "summary": summary,
            "input_preview": None,
            "input_bytes": None,
            "output_preview": None,
            "output_bytes": None,
            "search_text": _bounded(
                " ".join(filter(None, [subtype, summary, base["project_name"], base["session_title"]])),
                SEARCH_LIMIT,
            ),
        }
        self._upsert(conn, values, version)

    @staticmethod
    def _encode_cursor(occurred_at: float, item_id: str) -> str:
        raw = json.dumps([float(occurred_at), item_id], separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    @staticmethod
    def _decode_cursor(cursor: str | None) -> tuple[float, str] | None:
        if not cursor:
            return None
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            value = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            if not isinstance(value, list) or len(value) != 2:
                raise ValueError
            return float(value[0]), str(value[1])
        except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError, base64.binascii.Error) as exc:
            raise ValueError("invalid activity cursor") from exc

    @staticmethod
    def _fts_query(query: str) -> str:
        tokens = FTS_TOKEN_RE.findall(query)[:12]
        return " AND ".join('"' + token.replace('"', '""') + '"' for token in tokens)

    def compile_session_context(self, session_key: str, *, max_chars: int = 12_000) -> str:
        """Compile a connected, chronological, sequence-grounded narrative of a session."""
        max_chars = max(512, min(int(max_chars), 64_000))
        with self._lock, self._read_connection() as conn:
            session_row = conn.execute(
                "SELECT * FROM agent_activity_sessions WHERE session_key=?",
                (session_key,),
            ).fetchone()
            rows = conn.execute(
                "SELECT * FROM agent_activity_items WHERE session_key=? "
                "ORDER BY occurred_at ASC, target_seq ASC, id ASC LIMIT 250",
                (session_key,),
            ).fetchall()

        if not rows and session_row is None:
            return ""

        provider = str(session_row["provider_id"] if session_row else _provider_from_session(session_key))
        project_name = str(session_row["project_name"] if session_row else "Unknown project")
        generation = int(session_row["generation"] if session_row else (rows[0]["generation"] if rows else 1))
        title = (
            str(session_row["session_title"])
            if session_row and session_row["session_title"]
            else (str(rows[0]["session_title"]) if rows and rows[0]["session_title"] else session_key)
        )

        header_lines = [
            f"Session: {title} ({session_key})",
            f"Provider: {provider} | Project: {project_name} | Generation: {generation}",
            f"Milestones: {len(rows)}",
            "",
        ]
        lines: list[str] = list(header_lines)
        used = sum(len(line) + 1 for line in lines)

        for row in rows:
            ts = datetime.fromtimestamp(float(row["occurred_at"]), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            cat = str(row["category"])
            status = str(row["status"])
            call_seq = row["call_seq"]
            res_seq = row["result_seq"]
            target_seq = int(row["target_seq"])
            if call_seq is not None and res_seq is not None and int(call_seq) != int(res_seq):
                locator = f"gen {generation}, seq {call_seq}->{res_seq}"
            else:
                locator = f"gen {generation}, seq {target_seq}"

            entry_parts: list[str] = []
            if cat == "turn":
                prompt_text = _compact_summary(str(row["input_preview"] or row["title"] or ""), 280)
                reply_text = _compact_summary(str(row["output_preview"] or row["summary"] or ""), 420)
                if prompt_text:
                    entry_parts.append(f"[{ts} | {locator}] Prompt: {prompt_text}")
                if status == "succeeded" and reply_text:
                    dur = f" ({int(row['duration_ms']) / 1000:.1f}s)" if row["duration_ms"] is not None else ""
                    entry_parts.append(f"  Outcome{dur}: {reply_text}")
                elif status == "running":
                    entry_parts.append("  Outcome: Turn in progress")
            elif cat == "edit":
                summary = _compact_summary(str(row["summary"] or ""), 240)
                entry_parts.append(
                    f"[{ts} | {locator}] {row['title']}" + (f" — {summary}" if summary else "")
                )
            elif cat == "question":
                ans = _compact_summary(str(row["summary"] or ""), 240)
                entry_parts.append(
                    f"[{ts} | {locator}] Question: {row['title']}" + (f" ({ans})" if ans else "")
                )
            else:
                summary = _compact_summary(str(row["summary"] or row["output_preview"] or ""), 280)
                entry_parts.append(
                    f"[{ts} | {locator}] Error ({row['title']}): {summary}"
                )

            block = "\n".join(entry_parts)
            if used + len(block) + 1 > max_chars:
                lines.append("... [earlier or trailing milestones omitted to stay within context budget]")
                break
            lines.append(block)
            used += len(block) + 1

        return "\n".join(lines).strip()

    def query(
        self,
        *,
        before: str | None = None,
        limit: int = 50,
        since: float = 0,
        provider: str | None = None,
        category: str | None = None,
        project_id: str | None = None,
        session_key: str | None = None,
        search: str | None = None,
        include_context: bool = False,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), MAX_PAGE))
        if category and category not in VALID_CATEGORIES and category != "all":
            raise ValueError("invalid activity category")
        cursor = self._decode_cursor(before)
        retention_floor = max(0.0, time.time() - self._retention_seconds)
        effective_since = max(retention_floor, float(since)) if since > 0 else 0.0
        clauses = ["i.occurred_at>=?"]
        args: list[Any] = [effective_since]
        if cursor:
            clauses.append("(i.occurred_at<? OR (i.occurred_at=? AND i.id<?))")
            args.extend([cursor[0], cursor[0], cursor[1]])
        if provider and provider != "all":
            clauses.append("i.provider_id=?")
            args.append(provider.strip().lower())
        if category and category != "all":
            if category == "error":
                clauses.append("(i.category='error' OR i.status='failed')")
            else:
                clauses.append("i.category=?")
                args.append(category)
        if project_id:
            clauses.append("i.project_id=?")
            args.append(project_id)
        if session_key:
            clauses.append("i.session_key=?")
            args.append(session_key.strip())
        join = ""
        query_text = (search or "").strip()
        if query_text:
            fts = self._fts_query(query_text)
            if self._fts and fts:
                join = " JOIN agent_activity_fts f ON f.rowid=i.rowid"
                clauses.append("f.search_text MATCH ?")
                args.append(fts)
            else:
                clauses.append("LOWER(i.search_text) LIKE ?")
                args.append("%" + query_text.lower()[:256] + "%")
        sql = (
            "SELECT i.* FROM agent_activity_items i" + join + " WHERE "
            + " AND ".join(clauses)
            + " ORDER BY i.occurred_at DESC, i.id DESC LIMIT ?"
        )
        args.append(limit + 1)
        with self._lock, self._read_connection() as conn:
            rows = conn.execute(sql, tuple(args)).fetchall()
            state = self._index_state
            indexed_through = self._indexed_through
            message = self._index_message
            version = self._version
        has_more = len(rows) > limit
        visible = rows[:limit]
        items = [self._item(row) for row in visible]
        next_cursor = (
            self._encode_cursor(float(visible[-1]["occurred_at"]), str(visible[-1]["id"]))
            if has_more and visible else None
        )
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "index_state": state,
            "indexed_through": indexed_through,
            "index_message": message or None,
            "version": version,
        }
        if include_context and session_key:
            payload["grounded_context"] = self.compile_session_context(session_key.strip())
        return payload

    def changes_after(self, version: int, limit: int = 100) -> dict[str, Any]:
        target = max(0, int(version))
        with self._change_cond:
            current_mem = self._version
            state_mem = self._index_state
            through_mem = self._indexed_through
        if target >= current_mem:
            return {
                "schema_version": SCHEMA_VERSION,
                "items": [],
                "version": current_mem,
                "index_state": state_mem,
                "indexed_through": through_mem,
            }
        with self._lock, self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_activity_items WHERE updated_version>? "
                "ORDER BY updated_version ASC LIMIT ?",
                (target, max(1, min(int(limit), MAX_PAGE))),
            ).fetchall()
            current = self._version
            state = self._index_state
            indexed_through = self._indexed_through
        return {
            "schema_version": SCHEMA_VERSION,
            "items": [self._item(row) for row in rows],
            "version": current,
            "index_state": state,
            "indexed_through": indexed_through,
        }

    @staticmethod
    def _descriptor(
        row: sqlite3.Row,
        prefix: str,
        seq: int | None,
        field: str,
    ) -> dict | None:
        preview = row[f"{prefix}_preview"]
        byte_count = row[f"{prefix}_bytes"]
        if seq is None or (preview is None and byte_count is None):
            return None
        return {
            "sequence": int(seq),
            "field": field,
            "bytes": max(0, int(byte_count or 0)),
            "preview": str(preview or ""),
            "full_content_available": True,
        }

    @classmethod
    def _item(cls, row: sqlite3.Row) -> dict[str, Any]:
        category = str(row["category"])
        input_field = "text" if category == "turn" else "input"
        output_sequence = row["result_seq"]
        output_field = "content"
        if category == "turn":
            output_field = "text"
        elif category == "thinking":
            output_sequence = row["target_seq"]
            output_field = "text"
        return {
            "id": str(row["id"]),
            "provider_id": str(row["provider_id"]),
            "session_id": str(row["session_key"]),
            "session_title": row["session_title"],
            "generation": int(row["generation"]),
            "category": category,
            "status": str(row["status"]),
            "call_sequence": int(row["call_seq"])
                if row["call_seq"] is not None else None,
            "result_sequence": int(row["result_seq"])
                if row["result_seq"] is not None else None,
            "target_sequence": int(row["target_seq"]),
            "occurred_at": float(row["occurred_at"]),
            "completed_at": float(row["completed_at"])
                if row["completed_at"] is not None else None,
            "duration_ms": int(row["duration_ms"])
                if row["duration_ms"] is not None else None,
            "project_id": row["project_id"],
            "project_name": str(row["project_name"]),
            "tool_name": row["tool_name"],
            "title": str(row["title"]),
            "summary": row["summary"],
            "input": cls._descriptor(
                row,
                "input",
                row["call_seq"],
                input_field,
            ),
            "output": cls._descriptor(
                row,
                "output",
                output_sequence,
                output_field,
            ),
        }
