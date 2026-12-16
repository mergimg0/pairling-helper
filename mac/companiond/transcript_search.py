"""Incremental trigram FTS5 transcript search, UUID path index, and fast readers.

Provides:
- Separate append/search SQLite database (`transcript-search.sqlite`) using
  `fts5(..., tokenize='trigram')` keyed by `(dev, ino, size, mtime_ns)` so
  unchanged JSONL files are never re-read during `/search`, with short-query
  (< 3 char) fallback over the already-parsed `entries` table.
- Cached `(claude_uuid -> Path)` directory index avoiding O(projects) dir scans
  in `_resolve_transcript` and `_resolve_claude_btw_context`.
- Reverse-seek EOF reader for `/pickers/resume/preview`, fast first-prompt +
  byte-chunk line counting for `/pickers/resume` and `/session-meta`, and
  single-pass Codex tail summary.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, cast

import search_export
from daemon_infra import SingleflightGate, ThreadLocalSqlite
from transcript_fast_readers import (
    fast_claude_resume_summary as fast_claude_resume_summary,
    fast_claude_resume_summary_with_cwd as fast_claude_resume_summary_with_cwd,
    fast_session_meta_head_and_count as fast_session_meta_head_and_count,
    reverse_claude_resume_preview as reverse_claude_resume_preview,
)

if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Callable, Sequence

_MIN_TRIGRAM_LEN: Final[int] = 3
_UUID_INDEX_TTL_SECONDS: Final[float] = 10.0
_ANTIGRAVITY_MAX_BYTES: Final[int] = 512 * 1024
_DEFAULT_SYNC_BUDGET_SECONDS: Final[float] = 0.5


@dataclass(frozen=True, slots=True)
class IndexedSourceFile:
    provider: str
    native_id: str
    project: str
    path: Path
    dev: int
    ino: int
    size: int
    mtime_ns: int
    mtime: float


@dataclass(frozen=True, slots=True)
class ParsedSearchEntry:
    entry_id: str
    line_kind: str
    is_code: bool
    turn_index: int
    body: str


@dataclass(frozen=True, slots=True)
class IncrementalParseResult:
    entries: list[ParsedSearchEntry]
    byte_offset: int
    last_line_idx: int


type IncrementalSourceParser = Callable[[IndexedSourceFile, int, int], IncrementalParseResult]


@dataclass(slots=True)
class _PendingTailRequest:
    path: Path
    start_offset: int
    start_line_idx: int
    handled: bool = False
    end_offset: int = 0
    end_line_idx: int = 0


_TAIL_CTX: Final[threading.local] = threading.local()
_SYNC_GATE: Final[SingleflightGate[str]] = SingleflightGate()


def _bootstrap_search_schema(conn: sqlite3.Connection) -> None:
    _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS indexed_files ("
        "path TEXT PRIMARY KEY, provider TEXT NOT NULL, native_id TEXT NOT NULL, "
        "project TEXT NOT NULL, dev INTEGER NOT NULL, ino INTEGER NOT NULL, "
        "size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, mtime REAL NOT NULL, "
        "byte_offset INTEGER NOT NULL DEFAULT 0, last_line_idx INTEGER NOT NULL DEFAULT 0)"
    )
    pragma_rows = cast(
        "list[tuple[object, ...]]",
        conn.execute("PRAGMA table_info(indexed_files)").fetchall(),
    )
    existing_cols = {str(r[1]) for r in pragma_rows}
    for col in ("byte_offset", "last_line_idx"):
        if col not in existing_cols:
            _ = conn.execute(f"ALTER TABLE indexed_files ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
    _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS search_entries ("
        "id INTEGER PRIMARY KEY, path TEXT NOT NULL, provider TEXT NOT NULL, "
        "native_id TEXT NOT NULL, project TEXT NOT NULL, entry_id TEXT NOT NULL, "
        "line_kind TEXT NOT NULL, is_code INTEGER NOT NULL, turn_index INTEGER NOT NULL, "
        "mtime REAL NOT NULL, body TEXT NOT NULL)"
    )
    _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_se_path ON search_entries(path)")
    _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_se_provider_mtime ON search_entries(provider, mtime DESC)")
    _ = conn.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS search_entries_fts USING fts5("
        "body, content='search_entries', content_rowid='id', tokenize='trigram')"
    )
    _ = conn.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_se_ai AFTER INSERT ON search_entries BEGIN "
        "INSERT INTO search_entries_fts(rowid, body) VALUES (new.id, new.body); END"
    )
    _ = conn.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_se_ad AFTER DELETE ON search_entries BEGIN "
        "INSERT INTO search_entries_fts(search_entries_fts, rowid, body) "
        "VALUES ('delete', old.id, old.body); END"
    )


_SEARCH_POOL: Final[ThreadLocalSqlite] = ThreadLocalSqlite(
    _bootstrap_search_schema,
    timeout_seconds=5.0,
    busy_timeout_ms=5000,
)


def _fts5_trigram_query(sq: search_export.SearchQuery) -> str | None:
    """Build an FTS5 trigram MATCH expression when every required term has len >= 3."""
    terms = sq.tokens if sq.tokens else (sq.lower,)
    if not terms or any(len(tok) < _MIN_TRIGRAM_LEN for tok in terms):
        return None
    escaped = ['"' + tok.replace('"', '""') + '"' for tok in terms]
    return " AND ".join(escaped)


_PROVIDER_SLOTS: Final[int] = 4


def _pad_providers(providers: tuple[str, ...]) -> tuple[str, str, str, str]:
    padded = list(providers[:_PROVIDER_SLOTS])
    while len(padded) < _PROVIDER_SLOTS:
        padded.append("")
    return (padded[0], padded[1], padded[2], padded[3])


def _sync_search_index(
    db_path: Path,
    source_by_path: dict[str, IndexedSourceFile],
    prov4: tuple[str, str, str, str],
    parse_file: Callable[[IndexedSourceFile], list[ParsedSearchEntry]],
    *,
    parse_tail: IncrementalSourceParser | None = None,
    sync_budget_seconds: float = _DEFAULT_SYNC_BUDGET_SECONDS,
) -> bool:
    db_key = os.path.abspath(str(db_path))
    exhaustive = True
    with _SYNC_GATE.acquire(db_key), _SEARCH_POOL.connection(str(db_path), auto_commit=False) as conn:
        existing_rows = cast(
            "list[tuple[str, int, int, int, int, int, int]]",
            conn.execute(
                "SELECT path, dev, ino, size, mtime_ns, byte_offset, last_line_idx "
                "FROM indexed_files WHERE provider IN (?, ?, ?, ?)",
                prov4,
            ).fetchall(),
        )
        existing: dict[str, tuple[int, int, int, int, int, int]] = {
            r[0]: (r[1], r[2], r[3], r[4], r[5], r[6]) for r in existing_rows
        }
        stale_paths = [p for p in existing if p not in source_by_path]
        if stale_paths:
            if conn.in_transaction:
                conn.commit()
            _ = conn.execute("BEGIN IMMEDIATE")
            for stale in stale_paths:
                _ = conn.execute("DELETE FROM search_entries WHERE path = ?", (stale,))
                _ = conn.execute("DELETE FROM indexed_files WHERE path = ?", (stale,))
            conn.commit()

        changed: list[
            tuple[str, IndexedSourceFile, tuple[int, int, int, int, int, int] | None]
        ] = []
        for path_str, src in source_by_path.items():
            prev = existing.get(path_str)
            if prev is not None and prev[:4] == (src.dev, src.ino, src.size, src.mtime_ns):
                continue
            changed.append((path_str, src, prev))
        changed.sort(key=lambda item: item[1].mtime, reverse=True)

        sync_started = time.monotonic()
        files_updated = 0
        for path_str, src, prev in changed:
            if (
                files_updated > 0
                and sync_budget_seconds > 0.0
                and (time.monotonic() - sync_started) >= sync_budget_seconds
            ):
                exhaustive = False
                break
            can_append = (
                src.provider != "antigravity"
                and prev is not None
                and prev[0] == src.dev
                and prev[1] == src.ino
                and src.size > prev[2]
                and src.size > prev[4]
                and (prev[4] > 0 or prev[2] == 0)
            )
            start_offset = prev[4] if can_append and prev is not None else 0
            start_line_idx = prev[5] if can_append and prev is not None else 0

            is_append = False
            if parse_tail is not None:
                tail_res = parse_tail(src, start_offset, start_line_idx)
                parsed = tail_res.entries
                new_offset = tail_res.byte_offset
                new_line_idx = tail_res.last_line_idx
                is_append = can_append
            else:
                req = _PendingTailRequest(
                    path=src.path,
                    start_offset=start_offset,
                    start_line_idx=start_line_idx,
                )
                _TAIL_CTX.req = req
                try:
                    parsed = parse_file(src)
                finally:
                    _TAIL_CTX.req = None
                if req.handled:
                    new_offset = req.end_offset
                    new_line_idx = req.end_line_idx
                    is_append = can_append
                else:
                    new_offset = 0
                    new_line_idx = max((e.turn_index for e in parsed), default=0)
                    is_append = False

            if conn.in_transaction:
                conn.commit()
            _ = conn.execute("BEGIN IMMEDIATE")
            if not is_append:
                _ = conn.execute("DELETE FROM search_entries WHERE path = ?", (path_str,))
            if parsed:
                _ = conn.executemany(
                    "INSERT INTO search_entries("
                    "path, provider, native_id, project, entry_id, line_kind, "
                    "is_code, turn_index, mtime, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (path_str, src.provider, src.native_id, src.project, e.entry_id,
                         e.line_kind, 1 if e.is_code else 0, e.turn_index, src.mtime, e.body)
                        for e in parsed
                    ],
                )
            _ = conn.execute(
                "INSERT INTO indexed_files"
                "(path, provider, native_id, project, dev, ino, size, mtime_ns, mtime, "
                "byte_offset, last_line_idx) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET "
                "provider=excluded.provider, native_id=excluded.native_id, "
                "project=excluded.project, dev=excluded.dev, ino=excluded.ino, "
                "size=excluded.size, mtime_ns=excluded.mtime_ns, mtime=excluded.mtime, "
                "byte_offset=excluded.byte_offset, last_line_idx=excluded.last_line_idx",
                (path_str, src.provider, src.native_id, src.project, src.dev, src.ino,
                 src.size, src.mtime_ns, src.mtime, new_offset, new_line_idx),
            )
            conn.commit()
            files_updated += 1
    return exhaustive


def sync_and_query_search_index_with_status(  # allow-wire-dict
    db_path: Path,
    sources: Sequence[IndexedSourceFile],
    providers: tuple[str, ...],
    sq: search_export.SearchQuery,
    parse_file: Callable[[IndexedSourceFile], list[ParsedSearchEntry]],
    *,
    parse_tail: IncrementalSourceParser | None = None,
    sync_budget_seconds: float = _DEFAULT_SYNC_BUDGET_SECONDS,
) -> tuple[list[dict[str, object]], bool]:
    """Incrementally index changed files under singleflight sync and return (hits, exhaustive)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    source_by_path = {str(src.path): src for src in sources}
    prov4 = _pad_providers(providers)

    exhaustive = _sync_search_index(
        db_path,
        source_by_path,
        prov4,
        parse_file,
        parse_tail=parse_tail,
        sync_budget_seconds=sync_budget_seconds,
    )

    with _SEARCH_POOL.connection(str(db_path), auto_commit=False) as conn:
        rows = _fetch_candidate_rows(conn, prov4, sq)

    collector = search_export.TopKCollector(sq.limit)
    for prov, native_id, project, entry_id, line_kind, is_code, body, mtime, turn_index in rows:
        hit = search_export.score_text_match(
            sq,
            body=body,
            line_kind=line_kind,
            is_code=bool(is_code),
            mtime=mtime,
            session_id=f"{prov}:{native_id}",
            provider=prov,
            native_id=native_id,
            entry_id=entry_id or None,
            project=project,
            turn_index=turn_index,
            apply_kind_weight=prov != "antigravity",
        )
        if hit is not None:
            collector.add(hit)
    return collector.sorted_payloads(), exhaustive


def sync_and_query_search_index(
    db_path: Path,
    sources: Sequence[IndexedSourceFile],
    providers: tuple[str, ...],
    sq: search_export.SearchQuery,
    parse_file: Callable[[IndexedSourceFile], list[ParsedSearchEntry]],
    *,
    parse_tail: IncrementalSourceParser | None = None,
    sync_budget_seconds: float = _DEFAULT_SYNC_BUDGET_SECONDS,
) -> list[dict[str, object]]:  # allow-wire-dict
    """Incrementally index changed files and run a trigram FTS5 (or fallback) search."""
    hits, _exhaustive = sync_and_query_search_index_with_status(
        db_path,
        sources,
        providers,
        sq,
        parse_file,
        parse_tail=parse_tail,
        sync_budget_seconds=sync_budget_seconds,
    )
    return hits


_SearchCandidateRow = tuple[str, str, str, str, str, int, str, float, int]


def _fetch_candidate_rows(
    conn: sqlite3.Connection,
    prov4: tuple[str, str, str, str],
    sq: search_export.SearchQuery,
) -> list[_SearchCandidateRow]:
    fts_expr = _fts5_trigram_query(sq)
    if fts_expr is not None:
        return cast(
            "list[_SearchCandidateRow]",
            conn.execute(
                "SELECT e.provider, e.native_id, e.project, e.entry_id, e.line_kind, "
                "e.is_code, e.body, e.mtime, e.turn_index "
                "FROM search_entries_fts f "
                "JOIN search_entries e ON e.id = f.rowid "
                "WHERE search_entries_fts MATCH ? AND e.provider IN (?, ?, ?, ?) "
                "ORDER BY e.mtime DESC LIMIT 2000",
                (fts_expr, *prov4),
            ).fetchall(),
        )
    # Short queries (< 3 chars): SQLite trigram cannot match, scan parsed entries table.
    return cast(
        "list[_SearchCandidateRow]",
        conn.execute(
            "SELECT provider, native_id, project, entry_id, line_kind, "
            "is_code, body, mtime, turn_index "
            "FROM search_entries "
            "WHERE provider IN (?, ?, ?, ?) AND instr(lower(body), ?) > 0 "
            "ORDER BY mtime DESC LIMIT 2000",
            (*prov4, sq.lower),
        ).fetchall(),
    )


# ----- Cached (claude_uuid -> Path) directory index -----

@dataclass(slots=True)
class _UuidDirCacheEntry:
    checked_at: float
    root_mtime_ns: int
    mapping: dict[str, Path]


_uuid_cache_lock: Final[threading.Lock] = threading.Lock()
_uuid_cache_by_root: Final[dict[str, _UuidDirCacheEntry]] = {}


def lookup_claude_uuid_path(projects_root: Path, claude_uuid: str) -> Path | None:
    """Resolve `<projects_root>/*/<claude_uuid>.jsonl` via a short-TTL index."""
    if not claude_uuid or "/" in claude_uuid or "\\" in claude_uuid or ".." in claude_uuid:
        return None
    root_key = str(projects_root)
    try:
        root_stat = projects_root.stat()
    except OSError:
        return None
    now = time.monotonic()
    with _uuid_cache_lock:
        cached = _uuid_cache_by_root.get(root_key)
    if (
        cached is not None
        and cached.root_mtime_ns == root_stat.st_mtime_ns
        and (now - cached.checked_at) < _UUID_INDEX_TTL_SECONDS
    ):
        hit = cached.mapping.get(claude_uuid)
        if hit is not None and hit.is_file():
            return hit

    mapping: dict[str, Path] = {}
    try:
        with os.scandir(projects_root) as root_entries:
            for pentry in root_entries:
                if not pentry.is_dir(follow_symlinks=False):
                    continue
                try:
                    with os.scandir(pentry.path) as files:
                        for fentry in files:
                            name = fentry.name
                            if name.endswith(".jsonl") and fentry.is_file(follow_symlinks=False):
                                mapping[name[:-6]] = Path(fentry.path)
                except OSError:
                    continue
    except OSError:
        return None
    with _uuid_cache_lock:
        _uuid_cache_by_root[root_key] = _UuidDirCacheEntry(
            checked_at=now,
            root_mtime_ns=root_stat.st_mtime_ns,
            mapping=mapping,
        )
    return mapping.get(claude_uuid)


def invalidate_claude_uuid_cache() -> None:
    """Clear the cached Claude UUID -> transcript path directory index."""
    with _uuid_cache_lock:
        _uuid_cache_by_root.clear()


# Fast picker / session-meta / reverse-preview readers live in transcript_fast_readers.py
# and are re-exported above via __all__.


type CodexLineNormalizer = Callable[[bytes, str], list[dict[str, object]]]  # allow-wire-dict


def _parse_jsonl_entry_line(
    provider: str,
    native_id: str,
    line_idx: int,
    raw: bytes,
    normalize_codex: CodexLineNormalizer,
) -> list[ParsedSearchEntry]:
    if provider == "codex":
        out: list[ParsedSearchEntry] = []
        for obj in normalize_codex(raw, native_id):
            msg = obj.get("message")
            content = cast("dict[str, object]", msg).get("content") if isinstance(msg, dict) else None
            body, is_code = search_export.extract_message_text(content)
            if body:
                out.append(ParsedSearchEntry(str(obj.get("uuid") or ""), str(obj.get("type") or ""), is_code, line_idx, body))
        return out
    try:
        raw_obj = cast("object", json.loads(raw))
    except ValueError:
        return []
    if not isinstance(raw_obj, dict):
        return []
    obj = cast("dict[str, object]", raw_obj)
    msg_raw = obj.get("message")
    msg_d = cast("dict[str, object]", msg_raw) if isinstance(msg_raw, dict) else None
    if provider == "omp":
        role = str(msg_d.get("role") or "") if obj.get("type") == "message" and msg_d is not None else ""
        if role not in ("user", "assistant") or msg_d is None:
            return []
        body, is_code = search_export.extract_message_text(msg_d.get("content"), omp_style=True)
        entry_id, line_kind = str(obj.get("id") or f"omp-{line_idx}"), role
    else:
        body, is_code = search_export.extract_message_text(msg_d.get("content") if msg_d is not None else None)
        entry_id, line_kind = str(obj.get("uuid") or ""), str(obj.get("type") or "")
    return [ParsedSearchEntry(entry_id, line_kind, is_code, line_idx, body)] if body else []


def parse_transcript_source_incremental(
    src: IndexedSourceFile,
    *,
    normalize_codex: CodexLineNormalizer,
    start_offset: int = 0,
    start_line_idx: int = 0,
) -> IncrementalParseResult:
    """Parse newly appended tail lines (or full file from offset 0) for the FTS5 index."""
    if src.provider == "antigravity":
        try:
            with src.path.open("rb") as fh:
                raw_bytes = fh.read(_ANTIGRAVITY_MAX_BYTES)
        except OSError:
            return IncrementalParseResult(entries=[], byte_offset=0, last_line_idx=0)
        body = raw_bytes.decode("utf-8", errors="replace")
        ag_entries = (
            [ParsedSearchEntry(src.path.name, "assistant", False, 1, body)] if body else []  # noqa: FBT003
        )
        return IncrementalParseResult(
            entries=ag_entries,
            byte_offset=len(raw_bytes),
            last_line_idx=1 if body else 0,
        )
    entries: list[ParsedSearchEntry] = []
    consumed_offset = max(0, start_offset)
    line_idx = max(0, start_line_idx)
    try:
        with src.path.open("rb") as fh:
            if consumed_offset > 0:
                _ = fh.seek(consumed_offset)
            while True:
                raw = fh.readline()
                if not raw:
                    break
                ends_nl = raw.endswith(b"\n")
                if not raw.strip():
                    if ends_nl:
                        consumed_offset += len(raw)
                        line_idx += 1
                    continue
                next_line_idx = line_idx + 1
                parsed = _parse_jsonl_entry_line(
                    src.provider, src.native_id, next_line_idx, raw, normalize_codex
                )
                if not ends_nl and not parsed:
                    break
                entries.extend(parsed)
                consumed_offset += len(raw)
                line_idx = next_line_idx
    except OSError:
        return IncrementalParseResult(entries, consumed_offset, line_idx)
    return IncrementalParseResult(entries, consumed_offset, line_idx)


def parse_transcript_source(
    src: IndexedSourceFile,
    *,
    normalize_codex: CodexLineNormalizer,
    start_offset: int | None = None,
    start_line_idx: int | None = None,
) -> list[ParsedSearchEntry]:
    """Parse one provider transcript file into searchable entries for the FTS5 index."""
    req = cast("_PendingTailRequest | None", getattr(_TAIL_CTX, "req", None))
    use_ctx = (
        start_offset is None
        and start_line_idx is None
        and req is not None
        and req.path == src.path
    )
    eff_offset = req.start_offset if use_ctx and req is not None else (start_offset or 0)
    eff_line_idx = req.start_line_idx if use_ctx and req is not None else (start_line_idx or 0)
    result = parse_transcript_source_incremental(
        src,
        normalize_codex=normalize_codex,
        start_offset=eff_offset,
        start_line_idx=eff_line_idx,
    )
    if use_ctx and req is not None:
        req.handled = True
        req.end_offset = result.byte_offset
        req.end_line_idx = result.last_line_idx
    return result.entries


def close_search_connections() -> None:
    """Close pooled FTS5 search connections on daemon shutdown."""
    _SEARCH_POOL.close_all_connections()
