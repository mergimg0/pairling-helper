"""Typed /search cross-provider transcript search route handler (FTS5 trigram index)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, assert_never, cast

import search_export as _search_export
import transcript_search as _transcript_search
from daemon_types import ProviderId

type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


class _SavedOmpSessionLike(Protocol):
    session_id: str
    project: str | None
    session_path: str


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


def _dir_mtime(path: Path) -> float:
    return path.stat().st_mtime


@dataclass(frozen=True, slots=True)
class SessionSearchDeps:
    send_error: Callable[[int, str], None]
    json_response: Callable[[int, Mapping[str, object]], None]
    send_unknown_provider: Callable[[str], None]
    valid_provider_filter: Callable[..., bool]
    qualified_session_id: Callable[[str, str], str]
    is_excluded_project_dir_name: Callable[[str], bool]
    codex_rollout_paths: Callable[[], Iterable[Path]]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    normalize_codex_line: Callable[[bytes | str, str], Sequence[Mapping[str, object]]]
    omp_saved_sessions: Callable[..., Sequence[_SavedOmpSessionLike]] | None
    home: Path
    time_fn: Callable[[], float]


def _collect_search_sources(
    deps: SessionSearchDeps,
    providers: tuple[str, ...],
    kind_filter: str,
) -> list[_transcript_search.IndexedSourceFile]:
    sources: list[_transcript_search.IndexedSourceFile] = []
    if "claude" in providers:
        projects_root = deps.home / ".claude" / "projects"
        if projects_root.exists():
            for pdir in projects_root.iterdir():
                if not pdir.is_dir() or deps.is_excluded_project_dir_name(pdir.name):
                    continue
                for jp in pdir.glob("*.jsonl"):
                    try:
                        st = jp.stat()
                    except OSError:
                        continue
                    sources.append(
                        _transcript_search.IndexedSourceFile(
                            provider="claude",
                            native_id=jp.stem,
                            project=pdir.name,
                            path=jp,
                            dev=st.st_dev,
                            ino=st.st_ino,
                            size=st.st_size,
                            mtime_ns=st.st_mtime_ns,
                            mtime=st.st_mtime,
                        )
                    )
    if "codex" in providers:
        for jp in deps.codex_rollout_paths():
            try:
                st = jp.stat()
            except OSError:
                continue
            meta = deps.codex_rollout_meta(jp)
            if not meta:
                continue
            sources.append(
                _transcript_search.IndexedSourceFile(
                    provider="codex",
                    native_id=str(meta["id"]),
                    project=str(meta["cwd"]),
                    path=jp,
                    dev=st.st_dev,
                    ino=st.st_ino,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    mtime=st.st_mtime,
                )
            )
    if "omp" in providers and deps.omp_saved_sessions is not None:
        for saved in deps.omp_saved_sessions(limit=200):
            jp = Path(saved.session_path)
            try:
                st = jp.stat()
            except OSError:
                continue
            sources.append(
                _transcript_search.IndexedSourceFile(
                    provider="omp",
                    native_id=saved.session_id,
                    project=saved.project or "",
                    path=jp,
                    dev=st.st_dev,
                    ino=st.st_ino,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    mtime=st.st_mtime,
                )
            )
    if "antigravity" in providers and kind_filter not in ("user", "code"):
        for root in (
            deps.home / ".gemini" / "antigravity" / "brain",
            deps.home / ".gemini" / "antigravity-cli" / "brain",
        ):
            if not root.is_dir():
                continue
            try:
                conv_dirs = sorted(
                    (d for d in root.iterdir() if d.is_dir()),
                    key=_dir_mtime,
                    reverse=True,
                )[:120]
            except OSError:
                continue
            for conv_dir in conv_dirs:
                cands = [
                    conv_dir / ".system_generated" / "logs" / "transcript.jsonl",
                    *(
                        conv_dir / name
                        for name in ("task.md", "implementation_plan.md", "walkthrough.md")
                    ),
                ]
                for fp in (c for c in cands if c.is_file()):
                    try:
                        st = fp.stat()
                    except OSError:
                        continue
                    sources.append(
                        _transcript_search.IndexedSourceFile(
                            provider="antigravity",
                            native_id=conv_dir.name,
                            project=str(conv_dir),
                            path=fp,
                            dev=st.st_dev,
                            ino=st.st_ino,
                            size=st.st_size,
                            mtime_ns=st.st_mtime_ns,
                            mtime=st.st_mtime,
                        )
                    )
    return sources


def _parse_search_jsonl_line(
    deps: SessionSearchDeps,
    pid: ProviderId,
    native_id: str,
    line_idx: int,
    raw: bytes,
) -> list[_transcript_search.ParsedSearchEntry]:
    entries: list[_transcript_search.ParsedSearchEntry] = []
    match pid:
        case ProviderId.CODEX:
            for obj in deps.normalize_codex_line(raw, native_id):
                body, is_code = _search_export.extract_message_text(
                    _as_map(obj.get("message")).get("content")
                )
                if body:
                    entries.append(
                        _transcript_search.ParsedSearchEntry(
                            entry_id=str(obj.get("uuid") or ""),
                            line_kind=str(obj.get("type") or ""),
                            is_code=is_code,
                            turn_index=line_idx,
                            body=body,
                        )
                    )
        case ProviderId.CLAUDE:
            try:
                decoded = cast(object, json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                return entries
            if not isinstance(decoded, dict):
                return entries
            obj = cast(Mapping[str, object], decoded)
            body, is_code = _search_export.extract_message_text(
                _as_map(obj.get("message")).get("content")
            )
            if body:
                entries.append(
                    _transcript_search.ParsedSearchEntry(
                        entry_id=str(obj.get("uuid") or ""),
                        line_kind=str(obj.get("type") or ""),
                        is_code=is_code,
                        turn_index=line_idx,
                        body=body,
                    )
                )
        case ProviderId.OMP:
            try:
                decoded = cast(object, json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                return entries
            if not isinstance(decoded, dict):
                return entries
            obj = cast(Mapping[str, object], decoded)
            if obj.get("type") != "message":
                return entries
            msg_raw = obj.get("message")
            if not isinstance(msg_raw, Mapping):
                return entries
            msg = cast(Mapping[str, object], msg_raw)
            role = str(msg.get("role") or "")
            if role not in ("user", "assistant"):
                return entries
            body, is_code = _search_export.extract_message_text(
                msg.get("content"), omp_style=True
            )
            if body:
                entries.append(
                    _transcript_search.ParsedSearchEntry(
                        entry_id=str(obj.get("id") or f"omp-{line_idx}"),
                        line_kind=role,
                        is_code=is_code,
                        turn_index=line_idx,
                        body=body,
                    )
                )
        case ProviderId.ANTIGRAVITY:
            return entries
        case _:
            assert_never(pid)
    return entries


def _parse_search_source_tail(
    deps: SessionSearchDeps,
    src: _transcript_search.IndexedSourceFile,
    start_offset: int = 0,
    start_line_idx: int = 0,
) -> _transcript_search.IncrementalParseResult:
    entries: list[_transcript_search.ParsedSearchEntry] = []
    pid = ProviderId.parse(src.provider)
    if pid is ProviderId.ANTIGRAVITY:
        try:
            with src.path.open("rb") as fh:
                raw_bytes = fh.read(512 * 1024)
        except OSError:
            return _transcript_search.IncrementalParseResult(
                entries=entries, byte_offset=0, last_line_idx=0
            )
        body = raw_bytes.decode("utf-8", errors="replace")
        if body:
            entries.append(
                _transcript_search.ParsedSearchEntry(
                    entry_id=src.path.name,
                    line_kind="assistant",
                    is_code=False,
                    turn_index=1,
                    body=body,
                )
            )
        return _transcript_search.IncrementalParseResult(
            entries=entries, byte_offset=len(raw_bytes), last_line_idx=1 if body else 0
        )
    if pid is None:
        return _transcript_search.IncrementalParseResult(
            entries=entries, byte_offset=0, last_line_idx=0
        )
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
                parsed = _parse_search_jsonl_line(deps, pid, src.native_id, next_line_idx, raw)
                if not ends_nl and not parsed:
                    break
                entries.extend(parsed)
                consumed_offset += len(raw)
                line_idx = next_line_idx
    except OSError:
        return _transcript_search.IncrementalParseResult(
            entries=entries, byte_offset=consumed_offset, last_line_idx=line_idx
        )
    return _transcript_search.IncrementalParseResult(
        entries=entries, byte_offset=consumed_offset, last_line_idx=line_idx
    )


def _parse_search_source(
    deps: SessionSearchDeps,
    src: _transcript_search.IndexedSourceFile,
) -> list[_transcript_search.ParsedSearchEntry]:
    return _parse_search_source_tail(deps, src, 0, 0).entries


def handle_search(q: _Query, *, deps: SessionSearchDeps) -> None:
    raw_q_vals = q.get("q", [""])
    raw_query = (raw_q_vals[0] if raw_q_vals else "").strip()
    if not raw_query:
        deps.send_error(400, "q required")
        return
    try:
        limit_vals = q.get("limit", ["30"])
        limit = max(1, min(100, int(limit_vals[0] if limit_vals else "30")))
    except ValueError:
        limit = 30
    kind_vals = q.get("kind", ["all"])
    kind_filter = kind_vals[0] if kind_vals else "all"
    prov_vals = q.get("provider", ["claude"])
    provider_filter = (prov_vals[0] if prov_vals else "claude").lower()
    if not deps.valid_provider_filter(provider_filter):
        deps.send_unknown_provider(provider_filter)
        return

    sq = _search_export.SearchQuery.compile(
        raw_query, kind_filter=kind_filter, limit=limit, now_ts=deps.time_fn()
    )
    providers = (
        ("claude", "codex", "omp", "antigravity")
        if provider_filter == "all"
        else (provider_filter,)
    )
    sources = _collect_search_sources(deps, providers, kind_filter)
    search_db_path = deps.home / ".claude" / "companion" / "transcript-search.sqlite"
    rows, exhaustive = _transcript_search.sync_and_query_search_index_with_status(
        search_db_path,
        sources,
        providers,
        sq,
        lambda src: _parse_search_source(deps, src),
        parse_tail=lambda src, offset, line_idx: _parse_search_source_tail(
            deps, src, offset, line_idx
        ),
    )
    deps.json_response(
        200,
        {"ok": True, "count": len(rows), "results": rows, "exhaustive": exhaustive},
    )
