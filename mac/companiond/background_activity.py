"""Live background process, async task, and sub-agent discovery for Pairling.

Inspects structured provider state (Antigravity, OMP, Claude Code, Codex) and
in-process macOS libproc descendant process trees (via ``process_table``) to
answer three operational questions with zero subprocess forks on hot paths:

1. Is an apparently idle session actually waiting on ephemeral background work
   (a running sub-agent or async command)?
2. What child sub-agent transcripts and bounded task logs belong to this
   session, so iPhone/iPad can navigate into a sub-agent or tail live output?
3. Is a requested stop PID a verified live descendant owned by this session?
"""

from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import stat
import threading
import time
from collections import OrderedDict
from collections.abc import Generator, Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import process_table
from daemon_infra import SingleflightGate

SCHEMA_VERSION = 1
SUBAGENT_SEPARATOR = "__subagent__"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_SAFE_SUBAGENT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_WHITESPACE_RE = re.compile(r"\s+")
_AGY_UUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.IGNORECASE)
_AGY_TASK_ID_RE = re.compile(r"task id:\s*[^\s\"]*/(task-[A-Za-z0-9_-]+)", re.IGNORECASE)
_AGY_TASK_LOG_RE = re.compile(r"/(task-[A-Za-z0-9_-]+)\.log")
_AGY_SENDER_RE = re.compile(
    r"sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/(task-[A-Za-z0-9_-]+))?",
    re.IGNORECASE,
)
_AGY_EXIT_FAIL_RE = re.compile(r"Command exited with code [1-9]")
_CODEX_AGENT_ID_RE = re.compile(r'"(?:agent_id|child_session_id|thread_id)"\s*:\s*"([0-9a-f-]{36})"', re.IGNORECASE)
_CODEX_COMPLETED_RE = re.compile(r'"status"\s*:\s*"completed"')

# Short-lived TTL cache + singleflight for compact catalog summaries.
_SUMMARY_CACHE_LOCK = threading.Lock()
_SUMMARY_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_SUMMARY_CACHE_TTL_SECONDS, _SUMMARY_CACHE_MAX_ENTRIES = 2.0, 512
_SUMMARY_SINGLEFLIGHT: SingleflightGate[str] = SingleflightGate()

# Per-file stat-keyed cache for transcript scans and child JSONL tails.
_TRANSCRIPT_SCAN_LOCK = threading.Lock()
_TRANSCRIPT_SCAN_CACHE: OrderedDict[str, tuple[tuple[int, int, int], Any]] = OrderedDict()
_TRANSCRIPT_SCAN_MAX_ENTRIES = 1024

# Cached ~/.codex/sessions UUID -> Path rollout index keyed by root mtime + TTL.
_CODEX_ROLLOUT_INDEX_LOCK = threading.Lock()
_CODEX_ROLLOUT_INDEX_CACHE: dict[str, dict[str, Any]] = {}
_CODEX_ROLLOUT_INDEX_TTL_SECONDS, _CODEX_ROLLOUT_INDEX_MAX_ROOTS = 5.0, 16

# Stat-keyed cache for Antigravity conversation_summaries.db targeted lookups.
_AGY_SUMMARY_CACHE_LOCK = threading.Lock()
_AGY_SUMMARY_CACHE: dict[str, dict[str, Any]] = {}
_AGY_SUMMARY_CACHE_MAX_DBS = 16

# Per-catalog-pass lazy snapshot scope + short standalone TTL cache (1.5s).
_PROC_SNAPSHOT_LOCAL = threading.local()
_PROC_SNAPSHOT_CACHE_LOCK = threading.Lock()
_PROC_SNAPSHOT_TTL_SECONDS = 1.5
_PROC_SNAPSHOT_CACHE: dict[str, Any] = {"fn_id": 0, "ts": 0.0, "snapshot": None}
_PROC_SNAPSHOT_SINGLEFLIGHT: SingleflightGate[int] = SingleflightGate()


class ProcSnapshotScope:
    """Lazy per-catalog-pass UID process snapshot holder (at most one sysctl per pass)."""

    __slots__ = ("_loaded", "_snapshot")
    _loaded: bool
    _snapshot: dict[int, dict[str, object]] | None

    def __init__(self, preloaded: Mapping[int, Mapping[str, object]] | None = None) -> None:
        self._loaded = preloaded is not None
        self._snapshot = (
            {int(pid): dict(row) for pid, row in preloaded.items()} if preloaded is not None else None
        )

    @property
    def has_snapshot(self) -> bool:
        return self._loaded and self._snapshot is not None

    @property
    def snapshot(self) -> dict[int, dict[str, object]] | None:  # allow-wire-dict
        return self._snapshot

    def seed(self, snapshot: Mapping[int, Mapping[str, object]]) -> None:
        self._snapshot = {int(pid): dict(row) for pid, row in snapshot.items()}
        self._loaded = True
        _store_standalone_proc_snapshot(self._snapshot)

    def get(self) -> dict[int, dict[str, object]]:  # allow-wire-dict
        if not self._loaded:
            raw = process_table.proc_snapshot_for_uid() or {}
            self._snapshot = {int(pid): dict(row) for pid, row in raw.items()}
            self._loaded = True
            _store_standalone_proc_snapshot(self._snapshot)
        return self._snapshot if self._snapshot is not None else {}


def _store_standalone_proc_snapshot(snapshot: dict[int, dict[str, object]]) -> None:  # allow-wire-dict
    with _PROC_SNAPSHOT_CACHE_LOCK:
        _PROC_SNAPSHOT_CACHE["fn_id"] = id(process_table.proc_snapshot_for_uid)
        _PROC_SNAPSHOT_CACHE["ts"] = time.monotonic()
        _PROC_SNAPSHOT_CACHE["snapshot"] = snapshot


def _cached_standalone_proc_snapshot(fn_id: int) -> Mapping[int, Mapping[str, object]] | None:
    now_mono = time.monotonic()
    with _PROC_SNAPSHOT_CACHE_LOCK:
        cached = _PROC_SNAPSHOT_CACHE.get("snapshot")
        if (
            cached is not None
            and _PROC_SNAPSHOT_CACHE.get("fn_id") == fn_id
            and 0.0 <= (now_mono - float(_PROC_SNAPSHOT_CACHE.get("ts") or 0.0)) < _PROC_SNAPSHOT_TTL_SECONDS
        ):
            return cached
    return None


def active_proc_snapshot_scope() -> ProcSnapshotScope | None:
    """Return the active thread-local catalog process-snapshot scope, if any."""
    scope = getattr(_PROC_SNAPSHOT_LOCAL, "scope", None)
    return scope if isinstance(scope, ProcSnapshotScope) else None


@contextmanager
def proc_snapshot_scope(
    preloaded: Mapping[int, Mapping[str, object]] | None = None,
) -> Generator[ProcSnapshotScope, None, None]:
    """Share one lazy UID process snapshot across an entire catalog build pass."""
    existing = active_proc_snapshot_scope()
    if existing is not None:
        if preloaded is not None and not existing.has_snapshot:
            existing.seed(preloaded)
        yield existing
        return
    scope = ProcSnapshotScope(preloaded)
    _PROC_SNAPSHOT_LOCAL.scope = scope
    try:
        yield scope
    finally:
        _PROC_SNAPSHOT_LOCAL.scope = None


def _resolve_proc_snapshot(
    explicit: Mapping[int, Mapping[str, object]] | None,
) -> Mapping[int, Mapping[str, object]]:
    if explicit is not None:
        return explicit
    scope = active_proc_snapshot_scope()
    if scope is not None:
        return scope.get()
    fn = process_table.proc_snapshot_for_uid
    fn_id = id(fn)
    hit = _cached_standalone_proc_snapshot(fn_id)
    if hit is not None:
        return hit
    with _PROC_SNAPSHOT_SINGLEFLIGHT.acquire(fn_id):
        hit = _cached_standalone_proc_snapshot(fn_id)
        if hit is not None:
            return hit
        snap = fn() or {}
        _store_standalone_proc_snapshot(snap)
        return snap


def _get_transcript_scan_cache(cache_key: str, sig: tuple[int, int, int]) -> tuple[bool, Any]:
    with _TRANSCRIPT_SCAN_LOCK:
        cached = _TRANSCRIPT_SCAN_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            _TRANSCRIPT_SCAN_CACHE.move_to_end(cache_key)
            return True, cached[1]
    return False, None


def _put_transcript_scan_cache(cache_key: str, sig: tuple[int, int, int], value: Any) -> None:
    with _TRANSCRIPT_SCAN_LOCK:
        _TRANSCRIPT_SCAN_CACHE[cache_key] = (sig, value)
        _TRANSCRIPT_SCAN_CACHE.move_to_end(cache_key)
        while len(_TRANSCRIPT_SCAN_CACHE) > _TRANSCRIPT_SCAN_MAX_ENTRIES:
            _TRANSCRIPT_SCAN_CACHE.popitem(last=False)


def clear_background_activity_caches() -> None:
    """Clear all in-process background-activity caches."""
    with _SUMMARY_CACHE_LOCK:
        _SUMMARY_CACHE.clear()
    with _TRANSCRIPT_SCAN_LOCK:
        _TRANSCRIPT_SCAN_CACHE.clear()
    with _CODEX_ROLLOUT_INDEX_LOCK:
        _CODEX_ROLLOUT_INDEX_CACHE.clear()
    with _AGY_SUMMARY_CACHE_LOCK:
        _AGY_SUMMARY_CACHE.clear()
    with _PROC_SNAPSHOT_CACHE_LOCK:
        _PROC_SNAPSHOT_CACHE.update({"fn_id": 0, "ts": 0.0, "snapshot": None})


# Shell / CLI wrapper names filtered out of the OS descendant process list so
# users only see real running work (tests, builds, servers, scripts).
_WRAPPER_BASENAMES = frozenset({
    "sh", "zsh", "bash", "dash", "fish", "csh", "tcsh", "login", "script", "env",
    "claude", "codex", "omp", "agy", "antigravity", "gemini", "opencode", "copilot",
    "droid", "grok", "hermes", "kimi", "qwen", "caffeinate", "cat", "tee",
})

# Patterns that reliably identify long-lived dev servers / watchers / daemons
# rather than finite turn-blocking jobs.
_DAEMON_COMMAND_RE = re.compile(
    r"(?i)(?:"
    r"\bvite\b|\bnext\s+dev\b|\bastro\s+dev\b|\bnuxt\s+dev\b|\bwebpack.*--watch\b"
    r"|\besbuild.*--watch\b|\btsc\b.*--watch\b|\bnodemon\b|\bair\b|\bwachman\b"
    r"|\bcloudflared\b|\bngrok\b|\btail\s+-f\b|\bhttp\.server\b|\buvicorn\b"
    r"|\bgunicorn\b|\brails\s+server\b|\bflask\s+run\b|\bstorybook\b"
    r"|\bwrangler\s+dev\b|\bssh\b.*\s-N\b"
    r")"
)

_ACTIVE_RUNNING_STALE_SECONDS = 90.0
_RECENT_SUBAGENT_ACTIVE_SECONDS = 45.0
_MAX_LOG_READ_BYTES = 65536
_DEFAULT_LOG_READ_BYTES = 16384


def parse_subagent_native_id(native_id: str) -> tuple[str, str] | None:
    """Split `<parent_native_id>__subagent__<child_name>` when present."""
    raw = str(native_id or "").strip()
    if SUBAGENT_SEPARATOR not in raw:
        return None
    parent_id, encoded_child = raw.split(SUBAGENT_SEPARATOR, 1)
    parent_id = parent_id.strip()
    child_name = encoded_child.strip().replace("--dot--", ".")
    if not parent_id or not _SAFE_SUBAGENT_NAME_RE.fullmatch(child_name):
        return None
    if ".." in child_name or "/" in child_name or "\\" in child_name:
        return None
    return parent_id, child_name


def build_subagent_session_id(provider: str, parent_native_id: str, child_name: str) -> str:
    """Build a qualified session ID for a provider sub-agent transcript."""
    clean_provider = str(provider or "").strip().lower()
    clean_parent = str(parent_native_id or "").strip()
    clean_child = str(child_name or "").strip()
    if clean_provider in {"antigravity", "codex"} and _UUID_RE.fullmatch(clean_child):
        return f"{clean_provider}:{clean_child}"
    safe_child = clean_child.replace(".", "--dot--")
    return f"{clean_provider}:{clean_parent}{SUBAGENT_SEPARATOR}{safe_child}"


def resolve_subagent_transcript_path(
    provider: str, native_id: str, *, parent_transcript_path: Path | None = None, home: Path | None = None,
) -> Path | None:
    """Resolve a synthetic sub-agent native_id to its real JSONL file on disk."""
    parsed = parse_subagent_native_id(native_id)
    if parsed is None:
        return None
    parent_native_id, child_name = parsed
    resolved_home = (home or Path.home()).expanduser()
    if provider == "omp":
        omp_root = _resolve_dir(resolved_home / ".omp" / "agent" / "sessions")
        sibling_dir = _omp_sibling_dir(parent_native_id, parent_transcript_path, omp_root) if omp_root else None
        return _resolve_contained_file(sibling_dir / f"{child_name}.jsonl", omp_root) if (omp_root and sibling_dir) else None
    if provider == "claude":
        claude_root = _resolve_dir(resolved_home / ".claude" / "projects")
        subagents_dir = _claude_subagents_dir(parent_native_id, parent_transcript_path, claude_root) if claude_root else None
        if claude_root is None or subagents_dir is None:
            return None
        for filename in (f"{child_name}.jsonl", f"agent-{child_name}.jsonl"):
            found = _resolve_contained_file(subagents_dir / filename, claude_root)
            if found is not None:
                return found
    return None


def _resolve_dir(path: Path) -> Path | None:
    try:
        resolved = path.expanduser().resolve(strict=True)
        return resolved if resolved.is_dir() else None
    except (OSError, RuntimeError):
        return None


def _resolve_contained_file(candidate: Path, allowed_root: Path) -> Path | None:
    try:
        resolved = candidate.resolve(strict=True)
        return resolved if (resolved.is_file() and resolved.is_relative_to(allowed_root)) else None
    except (OSError, RuntimeError):
        return None


def _omp_sibling_dir(parent_native_id: str, parent_transcript_path: Path | None, omp_root: Path) -> Path | None:
    if parent_transcript_path is not None:
        resolved = _resolve_dir(parent_transcript_path.with_suffix(""))
        if resolved is not None and resolved.is_relative_to(omp_root):
            return resolved
    if not parent_native_id:
        return None
    try:
        for proj_entry in os.scandir(omp_root):
            if not proj_entry.is_dir(follow_symlinks=False):
                continue
            for item in os.scandir(proj_entry.path):
                if item.is_dir(follow_symlinks=False) and item.name.endswith(f"_{parent_native_id}"):
                    resolved = _resolve_dir(Path(item.path))
                    if resolved is not None and resolved.is_relative_to(omp_root):
                        return resolved
    except OSError:
        return None
    return None


def _claude_subagents_dir(parent_native_id: str, parent_transcript_path: Path | None, claude_root: Path) -> Path | None:
    if parent_transcript_path is not None:
        resolved = _resolve_dir(parent_transcript_path.with_suffix("") / "subagents")
        if resolved is not None and resolved.is_relative_to(claude_root):
            return resolved
    if not parent_native_id:
        return None
    try:
        for proj_entry in os.scandir(claude_root):
            if not proj_entry.is_dir(follow_symlinks=False):
                continue
            resolved = _resolve_dir(Path(proj_entry.path) / parent_native_id / "subagents")
            if resolved is not None and resolved.is_relative_to(claude_root):
                return resolved
    except OSError:
        return None
    return None


def _read_tail_bytes(path: Path, max_bytes: int) -> tuple[bytes, int]:
    try:
        st = path.stat()
        total = int(st.st_size)
        if total <= 0:
            return b"", 0
        read_len = min(total, max(1, int(max_bytes)))
        with path.open("rb") as handle:
            if total > read_len:
                handle.seek(total - read_len)
            data = handle.read(read_len)
        return data, total
    except OSError:
        return b"", 0


def _stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            return None
        return (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def _bounded_str(value: Any, limit: int = 160) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return _WHITESPACE_RE.sub(" ", text)[:limit]


def _command_label(command: str, fallback: str = "Background process") -> str:
    raw = str(command or "").strip()
    if not raw:
        return fallback
    tokens = raw.split()
    if not tokens:
        return fallback
    exe = os.path.basename(tokens[0])
    if exe in {"python", "python3", "node", "bun", "ruby", "perl", "uv", "npx", "go", "cargo", "swift", "xcodebuild", "npm", "pnpm", "yarn", "bash", "zsh", "sh"}:
        snippet = " ".join([exe, *tokens[1:4]])
        return _bounded_str(snippet, 72) or fallback
    return _bounded_str(exe if len(tokens) == 1 else f"{exe} {' '.join(tokens[1:3])}", 72) or fallback


def _is_daemon_command(command: str) -> bool:
    return bool(_DAEMON_COMMAND_RE.search(command or ""))


def _antigravity_db_sig(db_path: Path) -> tuple[tuple[int, int, int], tuple[int, int, int] | None] | None:
    main_sig = _stat_sig(db_path)
    if main_sig is None:
        return None
    wal_sig = _stat_sig(Path(f"{db_path}-wal"))
    return (main_sig, wal_sig)


def _antigravity_summary_states(
    home: Path,
    conversation_ids: Iterable[str] | None = None,
) -> dict[str, dict[str, Any]]:
    db_path = home / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    db_sig = _antigravity_db_sig(db_path)
    if db_sig is None:
        return {}
    wanted: list[str] | None = None
    if conversation_ids is not None:
        wanted = list(dict.fromkeys(str(cid).strip() for cid in conversation_ids if str(cid or "").strip()))
        if not wanted:
            return {}

    cache_key = str(db_path)
    id_col: str | None = None
    select_cols: list[str] | None = None
    to_fetch: list[str] = []
    with _AGY_SUMMARY_CACHE_LOCK:
        entry = _AGY_SUMMARY_CACHE.get(cache_key)
        if entry is not None and entry["sig"] == db_sig:
            if wanted is None:
                if entry["full_loaded"]:
                    return dict(entry["rows"])
            else:
                rows_map: dict[str, dict[str, Any]] = entry["rows"]
                missing_set: set[str] = entry["missing"]
                if entry["full_loaded"]:
                    return {cid: rows_map[cid] for cid in wanted if cid in rows_map}
                to_fetch = [cid for cid in wanted if cid not in rows_map and cid not in missing_set]
                if not to_fetch:
                    return {cid: rows_map[cid] for cid in wanted if cid in rows_map}
                id_col = entry["id_col"]
                select_cols = entry["select_cols"]
        else:
            entry = None
            if wanted is not None:
                to_fetch = list(wanted)

    fetched: dict[str, dict[str, Any]] = {}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.5)
        try:
            if not id_col or not select_cols:
                cols = [row[1] for row in conn.execute("PRAGMA table_info(conversations)").fetchall()]
                if not cols:
                    return {}
                id_col = "id" if "id" in cols else ("conversation_id" if "conversation_id" in cols else "")
                if not id_col:
                    return {}
                select_cols = [id_col] + [
                    n for n in ("title", "is_running", "status", "updated_at", "created_at") if n in cols
                ]
            col_sql = ", ".join(select_cols)
            batches = [None] if wanted is None else [to_fetch[i : i + 400] for i in range(0, len(to_fetch), 400)]
            for chunk in batches:
                if chunk is None:
                    raw_rows = conn.execute(f"SELECT {col_sql} FROM conversations").fetchall()  # noqa: S608
                else:
                    ph = ",".join("?" for _ in chunk)
                    raw_rows = conn.execute(
                        f"SELECT {col_sql} FROM conversations WHERE {id_col} IN ({ph})", chunk,  # noqa: S608
                    ).fetchall()
                for row in raw_rows:
                    rec = dict(zip(select_cols, row, strict=False))
                    cid = str(rec.get(id_col) or "").strip()
                    if cid:
                        fetched[cid] = rec
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return {}

    with _AGY_SUMMARY_CACHE_LOCK:
        cur = _AGY_SUMMARY_CACHE.get(cache_key)
        if cur is None or cur["sig"] != db_sig:
            if len(_AGY_SUMMARY_CACHE) >= _AGY_SUMMARY_CACHE_MAX_DBS:
                _AGY_SUMMARY_CACHE.pop(next(iter(_AGY_SUMMARY_CACHE)), None)
            cur = {
                "sig": db_sig, "id_col": id_col, "select_cols": select_cols,
                "rows": {}, "missing": set(), "full_loaded": False,
            }
            _AGY_SUMMARY_CACHE[cache_key] = cur
        cur["rows"].update(fetched)
        if wanted is None:
            cur["full_loaded"] = True
            return dict(cur["rows"])
        cur["missing"].update(cid for cid in to_fetch if cid not in fetched)
        return {cid: cur["rows"][cid] for cid in wanted if cid in cur["rows"]}


def _scan_antigravity_transcript(transcript: Path) -> dict[str, Any]:
    sig = _stat_sig(transcript)
    if sig is None:
        return {"subagents": {}, "tasks": {}, "completed_senders": set(), "completed_tasks": {}}
    cache_key = f"agy:{transcript}"
    hit, cached = _get_transcript_scan_cache(cache_key, sig)
    if hit:
        return cached

    subagents: dict[str, dict[str, Any]] = {}
    tasks: dict[str, dict[str, Any]] = {}
    completed_senders: set[str] = set()
    completed_tasks: dict[str, dict[str, Any]] = {}
    pending_calls: dict[str, dict[str, Any]] = {}

    data, total_size = _read_tail_bytes(transcript, 2 * 1024 * 1024)
    if total_size > len(data):
        newline_idx = data.find(b"\n")
        if newline_idx >= 0:
            data = data[newline_idx + 1 :]

    for raw_line in data.splitlines():
        if not any(
            tok in raw_line
            for tok in (b"invoke_subagent", b"run_command", b"background task", b"SYSTEM_MESSAGE", b"manage_task", b"manage_subagents", b"task-")
        ):
            continue
        try:
            obj = json.loads(raw_line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(obj, dict):
            continue
        ts = _extract_epoch_timestamp(obj)
        calls, responses, text_blobs = _extract_agy_record_parts(obj)
        for call in calls:
            name = str(call.get("name") or "").strip()
            call_id = str(call.get("id") or call.get("call_id") or "").strip()
            args = call.get("args") if isinstance(call.get("args"), dict) else {}
            if name == "invoke_subagent":
                pending_calls[call_id] = {
                    "kind": "subagent", "role": _bounded_str(args.get("Role") or args.get("TypeName") or "Sub-agent", 80),
                    "type_name": _bounded_str(args.get("TypeName") or "", 40),
                    "prompt": _bounded_str(args.get("Prompt") or "", 160), "started_at": ts,
                }
            elif name == "run_command":
                pending_calls[call_id] = {
                    "kind": "command", "label": _bounded_str(args.get("toolSummary") or "", 80),
                    "command": _bounded_str(args.get("CommandLine") or "", 240),
                    "is_daemon": bool(args.get("IsDaemon", False)), "started_at": ts,
                }
            elif name == "manage_task" and str(args.get("Action") or "").lower() == "kill":
                tid = str(args.get("TaskId") or "").strip()
                if tid:
                    completed_tasks[tid.rsplit("/", 1)[-1]] = {"status": "stopped", "finished_at": ts}
            elif name == "manage_subagents" and str(args.get("Action") or "").lower() in {"kill", "kill_all"}:
                cids = args.get("ConversationIds") if isinstance(args.get("ConversationIds"), list) else []
                completed_senders.update(cid.strip() for cid in cids if isinstance(cid, str) and cid.strip())

        for resp in responses:
            call_id = str(resp.get("id") or resp.get("call_id") or "").strip()
            name = str(resp.get("name") or "").strip()
            out_text = _stringify_content(resp.get("response") or resp.get("output") or resp.get("result") or "")
            meta = pending_calls.get(call_id)
            if name == "invoke_subagent" or (meta and meta.get("kind") == "subagent"):
                cid_match = _AGY_UUID_RE.search(out_text)
                if cid_match:
                    child_cid = cid_match.group(1)
                    subagents[child_cid] = {
                        "child_cid": child_cid, "role": (meta or {}).get("role") or "Sub-agent",
                        "type_name": (meta or {}).get("type_name") or "",
                        "prompt": (meta or {}).get("prompt") or "",
                        "started_at": (meta or {}).get("started_at") or ts,
                    }
            elif name == "run_command" or (meta and meta.get("kind") == "command"):
                task_match = _AGY_TASK_ID_RE.search(out_text) or _AGY_TASK_LOG_RE.search(out_text)
                if task_match:
                    task_short = task_match.group(1)
                    tasks[task_short] = {
                        "task_id": task_short,
                        "label": (meta or {}).get("label") or _command_label((meta or {}).get("command", "")),
                        "command": (meta or {}).get("command") or "",
                        "is_daemon": bool((meta or {}).get("is_daemon", False)),
                        "started_at": (meta or {}).get("started_at") or ts,
                    }

        for blob in text_blobs:
            for sender_match in _AGY_SENDER_RE.finditer(blob):
                sender_cid, sender_task = sender_match.group(1), sender_match.group(2)
                if sender_task:
                    if "finished with result" in blob or "Command exited with code" in blob:
                        completed_tasks[sender_task] = {
                            "status": "failed" if _AGY_EXIT_FAIL_RE.search(blob) else "completed",
                            "finished_at": ts,
                        }
                else:
                    completed_senders.add(sender_cid)

    result = {
        "subagents": subagents, "tasks": tasks,
        "completed_senders": completed_senders, "completed_tasks": completed_tasks,
    }
    _put_transcript_scan_cache(cache_key, sig, result)
    return result


def _extract_epoch_timestamp(obj: dict[str, Any]) -> float | None:
    for key in ("timestamp", "ts", "created_at", "time"):
        val = obj.get(key)
        if isinstance(val, (int, float)) and val > 1_000_000_000:
            return float(val) if val < 10_000_000_000 else float(val) / 1000.0
        if isinstance(val, str) and val.strip():
            try:
                from datetime import datetime
                parsed = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
                return parsed.timestamp()
            except ValueError:
                continue
    return None


def _stringify_content(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        parts = []
        for k in ("output", "result", "text", "content", "message", "conversationId", "conversation_id"):
            if k in value:
                parts.append(_stringify_content(value[k]))
        return "\n".join(p for p in parts if p) if parts else json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "\n".join(_stringify_content(item) for item in value)
    return str(value or "")


def _extract_agy_record_parts(obj: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    calls: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    texts: list[str] = []

    def _visit_part(part: Any) -> None:
        if isinstance(part, str):
            if part:
                texts.append(part)
            return
        if not isinstance(part, dict):
            return
        if isinstance(part.get("text"), str) and part["text"]:
            texts.append(part["text"])
        if isinstance(part.get("functionCall"), dict):
            fc = part["functionCall"]
            calls.append({"id": fc.get("id") or part.get("id") or "", "name": fc.get("name") or "", "args": fc.get("args") if isinstance(fc.get("args"), dict) else {}})
        elif part.get("type") in {"tool_use", "toolCall", "tool_call"}:
            calls.append({"id": part.get("id") or part.get("call_id") or "", "name": part.get("name") or "", "args": part.get("input") or part.get("arguments") or part.get("args") or {}})
        if isinstance(part.get("functionResponse"), dict):
            fr = part["functionResponse"]
            responses.append({"id": fr.get("id") or part.get("id") or "", "name": fr.get("name") or "", "response": fr.get("response") or {}})
        elif part.get("type") in {"tool_result", "toolResult"}:
            responses.append({"id": part.get("tool_use_id") or part.get("toolCallId") or part.get("id") or "", "name": part.get("name") or part.get("toolName") or "", "response": part.get("content") or part.get("output") or ""})

    if isinstance(obj.get("parts"), list):
        for p in obj["parts"]:
            _visit_part(p)
    if isinstance(obj.get("content"), list):
        for p in obj["content"]:
            _visit_part(p)
    elif isinstance(obj.get("content"), str):
        texts.append(obj["content"])
    if isinstance(obj.get("message"), dict):
        msg = obj["message"]
        if isinstance(msg.get("content"), list):
            for p in msg["content"]:
                _visit_part(p)
        elif isinstance(msg.get("content"), str):
            texts.append(msg["content"])
    if obj.get("type") == "tool_call":
        calls.append({"id": obj.get("call_id") or obj.get("id") or "", "name": obj.get("name") or "", "args": obj.get("args") or obj.get("input") or {}})
    elif obj.get("type") == "tool_result":
        responses.append({"id": obj.get("call_id") or obj.get("id") or "", "name": obj.get("name") or "", "response": obj.get("output") or obj.get("result") or ""})
    return calls, responses, texts


def _latest_step_from_jsonl(path: Path) -> tuple[str | None, bool]:
    """Return (latest_step_label, looks_actively_running_from_tail), stat-cached."""
    sig = _stat_sig(path)
    if sig is None:
        return None, False
    cache_key = f"tail:{path}"
    hit, cached = _get_transcript_scan_cache(cache_key, sig)
    if hit:
        return cached
    data, _ = _read_tail_bytes(path, 32768)
    if not data:
        return None, False
    lines = data.splitlines()
    last_step: str | None = None
    last_role_open = False
    for raw_line in reversed(lines[-20:]):
        try:
            obj = json.loads(raw_line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "message" and isinstance(obj.get("message"), dict):
            msg = obj["message"]
            role, stop_reason = msg.get("role"), msg.get("stopReason")
            if role in {"user", "toolResult"} or stop_reason == "toolUse":
                last_role_open = True
            elif role == "assistant":
                last_role_open = False
            content = msg.get("content")
            if isinstance(content, list):
                for block in reversed(content):
                    if isinstance(block, dict) and block.get("type") == "toolCall":
                        tool_name = _bounded_str(block.get("name") or "", 60)
                        if tool_name:
                            last_step = f"Running {tool_name}"
                            break
                    elif isinstance(block, dict) and block.get("type") == "text":
                        snippet = _bounded_str(block.get("text") or "", 90)
                        if snippet:
                            last_step = snippet
                            break
            if last_step:
                break
        calls, _responses, texts = _extract_agy_record_parts(obj)
        if calls:
            tool_name = _bounded_str(calls[-1].get("name") or "", 60)
            if tool_name:
                last_step, last_role_open = f"Running {tool_name}", True
                break
        if texts:
            snippet = _bounded_str(texts[-1], 90)
            if snippet and not snippet.startswith("<SYSTEM_MESSAGE>"):
                last_step = snippet
                break
    res = (last_step, last_role_open)
    _put_transcript_scan_cache(cache_key, sig, res)
    return res


def _collect_antigravity_activity(
    native_id: str, parent_session_id: str, *, home: Path, now: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    subagents: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []
    if not _UUID_RE.fullmatch(native_id or ""):
        return subagents, processes, daemons
    brain_root = _resolve_dir(home / ".gemini" / "antigravity-cli" / "brain")
    conv_dir = _resolve_dir(brain_root / native_id) if brain_root is not None else None
    if brain_root is None or conv_dir is None or not conv_dir.is_relative_to(brain_root):
        return subagents, processes, daemons
    transcript = next(
        (c for n in ("transcript.jsonl", "transcript_full.jsonl") if (c := _resolve_contained_file(conv_dir / ".system_generated" / "logs" / n, brain_root)) is not None),
        None,
    )
    scanned = _scan_antigravity_transcript(transcript) if transcript is not None else {
        "subagents": {}, "tasks": {}, "completed_senders": set(), "completed_tasks": {},
    }
    child_cids = list(scanned["subagents"].keys())
    summaries = _antigravity_summary_states(home, conversation_ids=child_cids) if child_cids else {}
    for child_cid, meta in scanned["subagents"].items():
        child_transcript = next(
            (c for n in ("transcript.jsonl", "transcript_full.jsonl") if (c := _resolve_contained_file(brain_root / child_cid / ".system_generated" / "logs" / n, brain_root)) is not None),
            None,
        )
        summary_row = summaries.get(child_cid) or {}
        is_completed_in_parent = child_cid in scanned["completed_senders"]
        db_running = bool(summary_row.get("is_running")) or str(summary_row.get("status") or "").lower() in {"running", "active", "in_progress"}
        child_mtime, latest_step, tail_open = None, None, False
        if child_transcript is not None:
            try:
                child_mtime = float(child_transcript.stat().st_mtime)
            except OSError:
                child_mtime = None
            latest_step, tail_open = _latest_step_from_jsonl(child_transcript)
        if is_completed_in_parent and not db_running:
            status = "completed"
        elif db_running or (not is_completed_in_parent and ((child_mtime is not None and (now - child_mtime) < _ACTIVE_RUNNING_STALE_SECONDS) or tail_open or (meta.get("started_at") and (now - float(meta["started_at"])) < _RECENT_SUBAGENT_ACTIVE_SECONDS))):
            status = "running"
        else:
            status = "completed"
        started_at = meta.get("started_at") or child_mtime or now
        title = _bounded_str(meta.get("role") or summary_row.get("title") or "Sub-agent", 80)
        subagents.append({
            "id": f"sub_agy_{child_cid}", "child_session_id": f"antigravity:{child_cid}",
            "parent_session_id": parent_session_id, "provider": "antigravity",
            "title": title, "role": _bounded_str(meta.get("type_name") or meta.get("role") or "subagent", 48),
            "status": status, "started_at": float(started_at), "updated_at": float(child_mtime or started_at),
            "latest_step": latest_step or (_bounded_str(meta.get("prompt"), 90) or None),
            "can_open_transcript": child_transcript is not None, "can_stop": False, "stop_pid": None, "log_id": None,
        })
    tasks_dir = _resolve_dir(conv_dir / ".system_generated" / "tasks")
    task_files: dict[str, Path] = {}
    if tasks_dir is not None:
        try:
            for entry in os.scandir(tasks_dir):
                if entry.is_file(follow_symlinks=False) and entry.name.endswith(".log") and _SAFE_TASK_ID_RE.fullmatch(entry.name[:-4]):
                    task_files[entry.name[:-4]] = Path(entry.path)
        except OSError:
            pass
    for task_id in sorted(set(scanned["tasks"].keys()) | set(task_files.keys())):
        tmeta, tpath, done_info = scanned["tasks"].get(task_id) or {}, task_files.get(task_id), scanned["completed_tasks"].get(task_id)
        mtime = None
        if tpath is not None:
            try:
                mtime = float(tpath.stat().st_mtime)
            except OSError:
                mtime = None
        if done_info is not None:
            status = str(done_info.get("status") or "completed")
        elif task_id in scanned["tasks"]:
            started = float(tmeta.get("started_at") or mtime or now)
            status = "running" if ((mtime is not None and (now - mtime) < 300.0) or (now - started) < 300.0) else "completed"
        else:
            status = "running" if (mtime is not None and (now - mtime) < 15.0) else "completed"
        if status != "running" and mtime is not None and (now - mtime) > 600.0:
            continue
        cmd = str(tmeta.get("command") or "")
        is_daemon = bool(tmeta.get("is_daemon", False)) or _is_daemon_command(cmd)
        item = {
            "id": f"task_{task_id}", "kind": "task",
            "label": _bounded_str(tmeta.get("label") or _command_label(cmd, fallback=task_id), 80),
            "command": _bounded_str(cmd or task_id, 240), "pid": None, "ppid": None,
            "status": status, "is_daemon": is_daemon,
            "started_at": float(tmeta.get("started_at") or mtime or now),
            "updated_at": float(mtime or tmeta.get("started_at") or now),
            "state": "R" if status == "running" else "Z", "can_tail_log": tpath is not None,
            "log_id": f"agy:{native_id}:{task_id}" if tpath is not None else None, "can_stop": False,
        }
        (daemons if is_daemon else processes).append(item)
    return subagents, processes, daemons


def _collect_omp_activity(
    native_id: str,
    parent_session_id: str,
    *,
    parent_transcript_path: Path | None,
    home: Path,
    now: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    subagents: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []

    omp_root = _resolve_dir(home / ".omp" / "agent" / "sessions")
    if omp_root is None:
        return subagents, processes, daemons
    sibling_dir = _omp_sibling_dir(native_id, parent_transcript_path, omp_root)
    if sibling_dir is None:
        return subagents, processes, daemons

    try:
        entries = list(os.scandir(sibling_dir))
    except OSError:
        return subagents, processes, daemons

    jsonl_candidates: list[tuple[float, float, str, Path]] = []
    for entry in entries:
        if not entry.is_file(follow_symlinks=False):
            continue
        name = entry.name
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        mtime = float(st.st_mtime)
        birthtime = float(getattr(st, "st_birthtime", mtime) or mtime)
        path = Path(entry.path)

        if name.endswith(".jsonl"):
            stem = name[:-6]
            if _SAFE_SUBAGENT_NAME_RE.fullmatch(stem):
                jsonl_candidates.append((mtime, birthtime, stem, path))
        elif name.endswith((".bash.log", ".eval.log")):
            if (now - mtime) > 600.0:
                continue
            stem = name[:-4]
            if not _SAFE_TASK_ID_RE.fullmatch(stem):
                continue
            is_running = (now - mtime) < 15.0
            processes.append({
                "id": f"task_omp_{stem}", "kind": "task",
                "label": _bounded_str(stem.replace(".", " "), 80),
                "command": _bounded_str(name, 240), "pid": None, "ppid": None,
                "status": "running" if is_running else "completed", "is_daemon": False,
                "started_at": birthtime, "updated_at": mtime,
                "state": "R" if is_running else "Z", "can_tail_log": True,
                "log_id": f"omp:{native_id}:{name}", "can_stop": False,
            })

    jsonl_candidates.sort(key=lambda item: -item[0])
    for mtime, birthtime, stem, path in jsonl_candidates[:24]:
        latest_step, tail_open = _latest_step_from_jsonl(path)
        is_running = (tail_open and (now - mtime) < 120.0) or ((now - mtime) < 12.0)
        display_title = stem.lstrip("_").replace(".", " ").replace("_", " ").strip() or stem
        subagents.append({
            "id": f"sub_omp_{stem}",
            "child_session_id": build_subagent_session_id("omp", native_id, stem),
            "parent_session_id": parent_session_id, "provider": "omp",
            "title": _bounded_str(display_title, 80),
            "role": "advisor" if stem.startswith("__advisor") else "subagent",
            "status": "running" if is_running else "completed",
            "started_at": birthtime, "updated_at": mtime, "latest_step": latest_step,
            "can_open_transcript": True, "can_stop": False, "stop_pid": None, "log_id": None,
        })

    subagents.sort(key=lambda s: (0 if s["status"] == "running" else 1, -s["updated_at"]))
    processes.sort(key=lambda p: (0 if p["status"] == "running" else 1, -p["updated_at"]))
    return subagents[:24], processes[:16], daemons


def _collect_claude_activity(
    native_id: str,
    parent_session_id: str,
    *,
    parent_transcript_path: Path | None,
    home: Path,
    now: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    subagents: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []

    claude_root = _resolve_dir(home / ".claude" / "projects")
    if claude_root is None:
        return subagents, processes, daemons
    sub_dir = _claude_subagents_dir(native_id, parent_transcript_path, claude_root)
    if sub_dir is None:
        return subagents, processes, daemons

    try:
        entries = list(os.scandir(sub_dir))
    except OSError:
        return subagents, processes, daemons

    jsonl_candidates: list[tuple[float, float, str, Path]] = []
    for entry in entries:
        if not entry.is_file(follow_symlinks=False) or not entry.name.endswith(".jsonl"):
            continue
        stem = entry.name[:-6]
        if not _SAFE_SUBAGENT_NAME_RE.fullmatch(stem):
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        mtime = float(st.st_mtime)
        birthtime = float(getattr(st, "st_birthtime", mtime) or mtime)
        jsonl_candidates.append((mtime, birthtime, stem, Path(entry.path)))

    jsonl_candidates.sort(key=lambda item: -item[0])
    for mtime, birthtime, stem, path in jsonl_candidates[:24]:
        latest_step, tail_open = _latest_step_from_jsonl(path)
        is_running = (tail_open and (now - mtime) < 120.0) or ((now - mtime) < 12.0)
        label = stem[6:] if stem.startswith("agent-") else stem
        subagents.append({
            "id": f"sub_claude_{stem}",
            "child_session_id": build_subagent_session_id("claude", native_id, stem),
            "parent_session_id": parent_session_id, "provider": "claude",
            "title": _bounded_str(f"Agent {label}", 80), "role": "subagent",
            "status": "running" if is_running else "completed",
            "started_at": birthtime, "updated_at": mtime, "latest_step": latest_step,
            "can_open_transcript": True, "can_stop": False, "stop_pid": None, "log_id": None,
        })

    subagents.sort(key=lambda s: (0 if s["status"] == "running" else 1, -s["updated_at"]))
    return subagents[:24], processes, daemons


def _scan_codex_transcript(transcript: Path, native_id: str) -> dict[str, Any]:  # allow-wire-dict
    sig = _stat_sig(transcript)
    if sig is None:
        return {"spawned": {}, "finished": set()}
    cache_key = f"codex:{transcript}:{native_id}"
    hit, cached = _get_transcript_scan_cache(cache_key, sig)
    if hit:
        return cached

    data, total_size = _read_tail_bytes(transcript, 1024 * 1024)
    if total_size > len(data):
        nl = data.find(b"\n")
        if nl >= 0:
            data = data[nl + 1 :]

    spawned: dict[str, dict[str, Any]] = {}
    finished: set[str] = set()
    for raw_line in data.splitlines():
        if not any(t in raw_line for t in (b"spawn_agent", b"agent_id", b"close_agent", b"child_session_id", b"thread_id")):
            continue
        line_text = raw_line.decode("utf-8", errors="replace")
        matches = list(_CODEX_AGENT_ID_RE.finditer(line_text))
        if not matches:
            continue
        try:
            obj = json.loads(raw_line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(obj, dict):
            continue
        ts = _extract_epoch_timestamp(obj)
        is_close = ("close_agent" in line_text) or bool(_CODEX_COMPLETED_RE.search(line_text))
        for m in matches:
            cid = m.group(1)
            if cid == native_id:
                continue
            if is_close:
                finished.add(cid)
            elif cid not in spawned:
                spawned[cid] = {"child_cid": cid, "title": f"Codex agent {cid[:8]}", "started_at": ts}

    result = {"spawned": spawned, "finished": finished}
    _put_transcript_scan_cache(cache_key, sig, result)
    return result


def _collect_codex_activity(
    native_id: str,
    parent_session_id: str,
    *,
    parent_transcript_path: Path | None,
    home: Path,
    now: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    subagents: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []

    if parent_transcript_path is None:
        return subagents, processes, daemons
    scanned = _scan_codex_transcript(parent_transcript_path, native_id)
    spawned: dict[str, dict[str, Any]] = scanned["spawned"]
    finished: set[str] = scanned["finished"]
    if not spawned:
        return subagents, processes, daemons

    sessions_root = _resolve_dir(home / ".codex" / "sessions")
    items = list(spawned.items())
    if len(items) > 24:
        items.sort(
            key=lambda kv: (0 if kv[0] not in finished else 1, -float(kv[1].get("started_at") or 0.0)),
        )
        items = items[:24]
    for cid, meta in items:
        child_path = _find_codex_rollout(cid, sessions_root) if sessions_root else None
        mtime = None
        latest_step = None
        if child_path is not None:
            try:
                mtime = float(child_path.stat().st_mtime)
            except OSError:
                mtime = None
            latest_step, _ = _latest_step_from_jsonl(child_path)
        started_at = float(meta["started_at"] if meta["started_at"] is not None else now)
        is_running = (cid not in finished) and (
            (mtime is not None and (now - mtime) < _ACTIVE_RUNNING_STALE_SECONDS)
            or (now - started_at) < _RECENT_SUBAGENT_ACTIVE_SECONDS
        )
        subagents.append({
            "id": f"sub_codex_{cid}", "child_session_id": f"codex:{cid}",
            "parent_session_id": parent_session_id, "provider": "codex",
            "title": meta["title"], "role": "subagent",
            "status": "running" if is_running else "completed",
            "started_at": started_at, "updated_at": float(mtime or started_at),
            "latest_step": latest_step, "can_open_transcript": child_path is not None,
            "can_stop": False, "stop_pid": None, "log_id": None,
        })

    return subagents[:24], processes, daemons


def _build_codex_rollout_index(sessions_root: Path, root_mtime_ns: int) -> dict[str, Any]:  # allow-wire-dict
    raw_index: dict[str, Path] = {}
    newest_dir: Path | None = None
    newest_dir_mtime_ns = -1
    try:
        for root_dir, _dirs, files in os.walk(sessions_root):
            dir_path = Path(root_dir)
            if files:
                try:
                    dm = int(dir_path.stat().st_mtime_ns)
                    if dm > newest_dir_mtime_ns:
                        newest_dir_mtime_ns, newest_dir = dm, dir_path
                except OSError:
                    pass
            for fname in files:
                if len(fname) >= 43 and fname.endswith(".jsonl") and fname[-43] == "-":
                    cand_uuid = fname[-42:-6]
                    if _UUID_RE.fullmatch(cand_uuid):
                        raw_index[cand_uuid.lower()] = dir_path / fname
    except OSError:
        pass
    return {
        "built_mono": time.monotonic(), "root_mtime_ns": root_mtime_ns,
        "newest_dir": newest_dir, "newest_dir_mtime_ns": newest_dir_mtime_ns,
        "raw": raw_index, "resolved": {},
    }


def _find_codex_rollout(native_id: str, sessions_root: Path) -> Path | None:
    if not _UUID_RE.fullmatch(native_id):
        return None
    try:
        root_mtime_ns = int(sessions_root.stat().st_mtime_ns)
    except OSError:
        return None
    root_key, cid_key, now_mono = str(sessions_root), native_id.lower(), time.monotonic()

    with _CODEX_ROLLOUT_INDEX_LOCK:
        entry = _CODEX_ROLLOUT_INDEX_CACHE.get(root_key)
        stale = (
            entry is None
            or entry["root_mtime_ns"] != root_mtime_ns
            or (now_mono - float(entry["built_mono"])) >= _CODEX_ROLLOUT_INDEX_TTL_SECONDS
        )
        if not stale and entry is not None:
            if cid_key in entry["resolved"]:
                return entry["resolved"][cid_key]
            raw_hit = entry["raw"].get(cid_key)
            if raw_hit is not None:
                resolved_path = _resolve_contained_file(raw_hit, sessions_root)
                if resolved_path is not None:
                    entry["resolved"][cid_key] = resolved_path
                    return resolved_path
                stale = True
            else:
                newest_dir = entry.get("newest_dir")
                if newest_dir is not None:
                    try:
                        stale = int(newest_dir.stat().st_mtime_ns) != int(entry["newest_dir_mtime_ns"])
                    except OSError:
                        stale = True
                if not stale:
                    return None

    rebuilt = _build_codex_rollout_index(sessions_root, root_mtime_ns)
    raw_hit = rebuilt["raw"].get(cid_key)
    resolved_path = _resolve_contained_file(raw_hit, sessions_root) if raw_hit is not None else None
    if resolved_path is not None:
        rebuilt["resolved"][cid_key] = resolved_path
    with _CODEX_ROLLOUT_INDEX_LOCK:
        if len(_CODEX_ROLLOUT_INDEX_CACHE) >= _CODEX_ROLLOUT_INDEX_MAX_ROOTS:
            _CODEX_ROLLOUT_INDEX_CACHE.pop(next(iter(_CODEX_ROLLOUT_INDEX_CACHE)), None)
        _CODEX_ROLLOUT_INDEX_CACHE[root_key] = rebuilt
    return resolved_path


def _collect_os_descendant_processes(
    root_pid: int | None, *, session_id: str, now: float,
    snapshot: Mapping[int, Mapping[str, Any]] | None = None,
    include_open_logs: bool = True, home: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Walk verified live descendant PIDs under root_pid via libproc (zero fork)."""
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []
    if not root_pid or int(root_pid) <= 1:
        return processes, daemons
    root = int(root_pid)
    descendants = process_table.proc_descendant_pids(root)
    if not descendants or len(descendants) <= 1:
        return processes, daemons
    snap = _resolve_proc_snapshot(snapshot)
    allowed_log_prefixes: tuple[str, ...] = ()
    if include_open_logs:
        resolved_home = (home or Path.home()).expanduser()
        allowed_log_prefixes = ("/tmp/", "/private/tmp/", str(resolved_home / ".gemini") + "/", str(resolved_home / ".omp") + "/")
    for pid in descendants[1:]:
        if pid <= 1 or pid == root:
            continue
        row = snap.get(pid)
        state = str((row or {}).get("state") or "")
        if state == "Z":
            continue
        command = str((row or {}).get("command") or "").strip() or (process_table.proc_command(pid) or "")
        if not command:
            continue
        basename = os.path.basename(command.split(None, 1)[0]).lower().lstrip("-")
        if basename in _WRAPPER_BASENAMES or "pairling-connectd" in command or "pty_broker_service.py" in command:
            continue
        started_at = float((row or {}).get("started_at") or 0.0)
        if started_at <= 0:
            bsd = process_table.proc_bsdinfo(pid)
            started_at = bsd[1] if bsd else now
        ppid = int((row or {}).get("ppid") or 0)
        is_daemon = _is_daemon_command(command)
        open_log_id = None
        if include_open_logs:
            for lp in process_table.proc_open_vnode_paths(pid, suffix=".log") or []:
                if lp.startswith(allowed_log_prefixes):
                    open_log_id = f"pid:{pid}"
                    break
        item = {
            "id": f"proc_pid_{pid}", "kind": "process", "label": _command_label(command),
            "command": _bounded_str(command, 240), "pid": pid, "ppid": ppid if ppid > 0 else None,
            "status": "running", "is_daemon": is_daemon, "started_at": started_at, "updated_at": now,
            "state": state or "R", "can_tail_log": open_log_id is not None, "log_id": open_log_id, "can_stop": True,
        }
        (daemons if is_daemon else processes).append(item)
    return processes, daemons


def collect_session_background_activity(
    *, session_id: str, provider: str, native_id: str, root_pid: int | None = None,
    parent_transcript_path: Path | None = None, turn_state: str | None = None,
    home: Path | None = None, now: float | None = None,
    proc_snapshot: Mapping[int, Mapping[str, Any]] | None = None, include_open_logs: bool = True,
) -> dict[str, Any]:
    """Build the full `/session-activity` snapshot for one session."""
    resolved_home = (home or Path.home()).expanduser()
    ts_now = float(now if now is not None else time.time())
    clean_provider = str(provider or "").strip().lower()
    subagents: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []
    if clean_provider == "antigravity":
        subagents, processes, daemons = _collect_antigravity_activity(native_id, session_id, home=resolved_home, now=ts_now)
    elif clean_provider == "omp":
        subagents, processes, daemons = _collect_omp_activity(native_id, session_id, parent_transcript_path=parent_transcript_path, home=resolved_home, now=ts_now)
    elif clean_provider == "claude":
        subagents, processes, daemons = _collect_claude_activity(native_id, session_id, parent_transcript_path=parent_transcript_path, home=resolved_home, now=ts_now)
    elif clean_provider == "codex":
        subagents, processes, daemons = _collect_codex_activity(native_id, session_id, parent_transcript_path=parent_transcript_path, home=resolved_home, now=ts_now)
    os_procs, os_daemons = _collect_os_descendant_processes(
        root_pid, session_id=session_id, now=ts_now, snapshot=proc_snapshot,
        include_open_logs=include_open_logs, home=resolved_home,
    )
    matched_os_pids: set[int] = set()
    for task in processes:
        if task.get("status") != "running" or task.get("pid") is not None:
            continue
        tcmd = str(task.get("command") or "").strip().lower()
        if not tcmd:
            continue
        for op in os_procs:
            ocmd = str(op.get("command") or "").strip().lower()
            if ocmd and (ocmd in tcmd or tcmd[:32] in ocmd):
                task["pid"], task["ppid"], task["can_stop"] = op["pid"], op["ppid"], True
                matched_os_pids.add(int(op["pid"]))
                break
    processes.extend(op for op in os_procs if int(op["pid"]) not in matched_os_pids)
    daemons.extend(os_daemons)
    running_subagents = [s for s in subagents if s.get("status") == "running"]
    running_processes = [p for p in processes if p.get("status") == "running"]
    running_daemons = [d for d in daemons if d.get("status") == "running"]
    active_sub_count, active_proc_count, active_daemon_count = len(running_subagents), len(running_processes), len(running_daemons)
    active_ephemeral = active_sub_count + active_proc_count
    turn_wait_state, summary = _derive_wait_state_and_summary(
        turn_state=turn_state, active_sub_count=active_sub_count,
        active_proc_count=active_proc_count, active_daemon_count=active_daemon_count,
    )
    primary_label = (
        running_subagents[0]["title"] if running_subagents
        else (running_processes[0]["label"] if running_processes else (running_daemons[0]["label"] if running_daemons else None))
    )
    starts = [float(item["started_at"]) for item in (*running_subagents, *running_processes) if item.get("started_at")]
    earliest_started_at = min(starts) if starts else None
    processes.sort(key=lambda p: (0 if p["status"] == "running" else 1, -float(p.get("updated_at") or 0)))
    daemons.sort(key=lambda d: (0 if d["status"] == "running" else 1, -float(d.get("updated_at") or 0)))
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "session_id": session_id,
        "provider": clean_provider, "turn_wait_state": turn_wait_state,
        "active_ephemeral_count": active_ephemeral, "active_subagent_count": active_sub_count,
        "active_process_count": active_proc_count, "active_daemon_count": active_daemon_count,
        "summary": summary, "primary_label": primary_label,
        "earliest_started_at": earliest_started_at, "observed_at": ts_now,
        "subagents": subagents, "processes": processes, "daemons": daemons,
    }


def _derive_wait_state_and_summary(
    *, turn_state: str | None, active_sub_count: int, active_proc_count: int, active_daemon_count: int,
) -> tuple[str, str | None]:
    active_ephemeral = active_sub_count + active_proc_count
    norm_turn = str(turn_state or "").strip().lower()
    if norm_turn in {"thinking", "tool", "responding", "starting"}:
        turn_wait_state = "active"
    elif active_ephemeral > 0:
        turn_wait_state = "waiting_background"
    else:
        turn_wait_state = "idle"
    summary_parts: list[str] = []
    if active_sub_count:
        summary_parts.append(f"{active_sub_count} subagent" if active_sub_count == 1 else f"{active_sub_count} subagents")
    if active_proc_count:
        summary_parts.append(f"{active_proc_count} job" if active_proc_count == 1 else f"{active_proc_count} jobs")
    if summary_parts:
        prefix = "Waiting on" if turn_wait_state == "waiting_background" else "Running"
        summary: str | None = f"{prefix} {', '.join(summary_parts)}"
    elif active_daemon_count:
        summary = f"{active_daemon_count} background service" if active_daemon_count == 1 else f"{active_daemon_count} background services"
    else:
        summary = None
    return turn_wait_state, summary


def _project_compact_summary(base: Mapping[str, Any], turn_state: str | None) -> dict[str, Any] | None:  # allow-wire-dict
    if not base:
        return None
    sub_count, proc_count, daemon_count = int(base["active_subagent_count"]), int(base["active_process_count"]), int(base["active_daemon_count"])
    ephemeral_count = sub_count + proc_count
    if ephemeral_count <= 0 and daemon_count <= 0:
        return None
    turn_wait_state, summary = _derive_wait_state_and_summary(
        turn_state=turn_state, active_sub_count=sub_count, active_proc_count=proc_count, active_daemon_count=daemon_count,
    )
    return {
        "turn_wait_state": turn_wait_state, "active_ephemeral_count": ephemeral_count,
        "active_subagent_count": sub_count, "active_process_count": proc_count,
        "active_daemon_count": daemon_count, "summary": summary,
        "primary_label": base["primary_label"], "earliest_started_at": base["earliest_started_at"],
    }


def compact_background_summary(
    *, session_id: str, provider: str, native_id: str, root_pid: int | None = None,
    parent_transcript_path: Path | None = None, turn_state: str | None = None,
    home: Path | None = None, now: float | None = None,
    proc_snapshot: Mapping[int, Mapping[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Cached compact summary for `/sessions-catalog` and push/Live Activity checks."""
    ts_now = float(now if now is not None else time.time())
    resolved_home = (home or Path.home()).expanduser()
    cache_key = f"{session_id}|{root_pid or 0}|{parent_transcript_path or ''}|{resolved_home}"
    with _SUMMARY_CACHE_LOCK:
        cached = _SUMMARY_CACHE.get(cache_key)
        if cached is not None and 0.0 <= (ts_now - cached[0]) < _SUMMARY_CACHE_TTL_SECONDS:
            _SUMMARY_CACHE.move_to_end(cache_key)
            return _project_compact_summary(cached[1], turn_state)
    with _SUMMARY_SINGLEFLIGHT.acquire(cache_key):
        with _SUMMARY_CACHE_LOCK:
            cached = _SUMMARY_CACHE.get(cache_key)
            if cached is not None and 0.0 <= (ts_now - cached[0]) < _SUMMARY_CACHE_TTL_SECONDS:
                _SUMMARY_CACHE.move_to_end(cache_key)
                return _project_compact_summary(cached[1], turn_state)
        full = collect_session_background_activity(
            session_id=session_id, provider=provider, native_id=native_id, root_pid=root_pid,
            parent_transcript_path=parent_transcript_path, turn_state=turn_state,
            home=resolved_home, now=ts_now, proc_snapshot=proc_snapshot, include_open_logs=False,
        )
        base: dict[str, Any] = {}
        if full["active_ephemeral_count"] > 0 or full["active_daemon_count"] > 0:
            base = {
                "active_subagent_count": full["active_subagent_count"],
                "active_process_count": full["active_process_count"],
                "active_daemon_count": full["active_daemon_count"],
                "primary_label": full["primary_label"],
                "earliest_started_at": full["earliest_started_at"],
            }
        with _SUMMARY_CACHE_LOCK:
            _SUMMARY_CACHE[cache_key] = (ts_now, base)
            _SUMMARY_CACHE.move_to_end(cache_key)
            while len(_SUMMARY_CACHE) > _SUMMARY_CACHE_MAX_ENTRIES:
                _SUMMARY_CACHE.popitem(last=False)
        return _project_compact_summary(base, turn_state)


def read_process_log_tail(
    *, log_id: str, session_id: str, provider: str, native_id: str, root_pid: int | None = None,
    parent_transcript_path: Path | None = None, max_bytes: int = _DEFAULT_LOG_READ_BYTES,
    home: Path | None = None,
) -> dict[str, Any]:
    """Read a bounded, strictly session-scoped tail of a background task/process log."""
    resolved_home = (home or Path.home()).expanduser()
    clamped_bytes = max(1024, min(int(max_bytes or _DEFAULT_LOG_READ_BYTES), _MAX_LOG_READ_BYTES))
    raw_id = str(log_id or "").strip()
    if not raw_id:
        return {"ok": False, "error": {"code": "invalid_log_id", "message": "log_id is required."}}
    target_path: Path | None = None
    is_running = False
    if raw_id.startswith("agy:"):
        parts = raw_id.split(":", 2)
        if len(parts) == 3 and parts[1] == native_id and _SAFE_TASK_ID_RE.fullmatch(parts[2]):
            brain_root = _resolve_dir(resolved_home / ".gemini" / "antigravity-cli" / "brain")
            if brain_root is not None:
                target_path = _resolve_contained_file(brain_root / native_id / ".system_generated" / "tasks" / f"{parts[2]}.log", brain_root)
    elif raw_id.startswith("omp:"):
        parts = raw_id.split(":", 2)
        if len(parts) == 3 and parts[1] == native_id and parts[2].endswith(".log") and "/" not in parts[2] and ".." not in parts[2]:
            omp_root = _resolve_dir(resolved_home / ".omp" / "agent" / "sessions")
            if omp_root is not None:
                sibling = _omp_sibling_dir(native_id, parent_transcript_path, omp_root)
                if sibling is not None:
                    target_path = _resolve_contained_file(sibling / parts[2], omp_root)
    elif raw_id.startswith("pid:"):
        try:
            pid = int(raw_id.split(":", 1)[1])
        except ValueError:
            pid = 0
        if pid > 1 and root_pid and pid != int(root_pid):
            descendants = process_table.proc_descendant_pids(int(root_pid)) or []
            if pid in descendants[1:]:
                is_running = True
                allowed_prefixes = ("/tmp/", "/private/tmp/", str(resolved_home / ".gemini") + "/", str(resolved_home / ".omp") + "/")
                for lp in process_table.proc_open_vnode_paths(pid, suffix=".log") or []:
                    if lp.startswith(allowed_prefixes):
                        try:
                            rp = Path(lp).resolve(strict=True)
                            if rp.is_file():
                                target_path = rp
                                break
                        except OSError:
                            continue
    if target_path is None:
        return {"ok": False, "error": {"code": "log_not_found", "message": "No readable log file is available for this task or process."}}
    raw_bytes, total_bytes = _read_tail_bytes(target_path, clamped_bytes)
    truncated = total_bytes > len(raw_bytes)
    if truncated:
        nl = raw_bytes.find(b"\n")
        if nl >= 0:
            raw_bytes = raw_bytes[nl + 1 :]
    clean_text = _ANSI_ESCAPE_RE.sub("", raw_bytes.decode("utf-8", errors="replace"))
    try:
        mtime = float(target_path.stat().st_mtime)
        if not is_running and (time.time() - mtime) < 15.0:
            is_running = True
    except OSError:
        mtime = time.time()
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "session_id": session_id, "log_id": raw_id,
        "text": clean_text, "total_bytes": total_bytes, "truncated": truncated,
        "is_running": is_running, "updated_at": mtime,
    }


def stop_session_descendant_process(
    *, session_id: str, root_pid: int | None, target_pid: int, signal_name: str = "SIGINT",
) -> dict[str, Any]:
    """Send SIGINT or SIGTERM strictly to a verified descendant PID of the session."""
    sig_norm = str(signal_name or "SIGINT").strip().upper()
    if sig_norm not in {"SIGINT", "SIGTERM"}:
        return {"ok": False, "status": 400, "error": {"code": "invalid_signal", "message": "signal must be SIGINT or SIGTERM."}}
    pid = int(target_pid or 0)
    if pid <= 1:
        return {"ok": False, "status": 400, "error": {"code": "invalid_pid", "message": "A valid positive descendant PID is required."}}
    if not root_pid or int(root_pid) <= 1:
        return {"ok": False, "status": 409, "error": {"code": "session_pid_unavailable", "message": "No live Mac process tree is attached to this session."}}
    root = int(root_pid)
    if pid == root:
        return {"ok": False, "status": 403, "error": {"code": "cannot_stop_root_session", "message": "Use session Interrupt or Terminate to stop the main CLI process."}}
    descendants = process_table.proc_descendant_pids(root)
    if not descendants or pid not in descendants[1:]:
        return {"ok": False, "status": 404, "error": {"code": "process_not_owned", "message": f"Process {pid} is not a live descendant of session {session_id}."}}
    snap = process_table.proc_snapshot_for_uid()
    if snap is not None and pid not in snap:
        return {"ok": False, "status": 404, "error": {"code": "process_not_owned", "message": f"Process {pid} is not owned by the current Mac user."}}
    sig_num = signal.SIGINT if sig_norm == "SIGINT" else signal.SIGTERM
    try:
        os.kill(pid, sig_num)
    except ProcessLookupError:
        return {"ok": True, "status": 200, "session_id": session_id, "pid": pid, "signal": sig_norm, "already_exited": True}
    except PermissionError as exc:
        return {"ok": False, "status": 403, "error": {"code": "permission_denied", "message": str(exc)}}
    return {"ok": True, "status": 200, "session_id": session_id, "pid": pid, "signal": sig_norm, "already_exited": False}
