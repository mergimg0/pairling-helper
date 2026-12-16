"""Typed /pickers/resume, /pickers/resume/preview, and /sessions/<id>/export routes."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, cast

import codex_transcript as _codex_transcript
import picker_routes as _picker_routes
import session_export as _session_export
from daemon_infra import coerce_float, is_callable_unpatched
from daemon_types import ProviderId
from transcript_fast_readers import reverse_claude_resume_preview

type _Row = Mapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


class _SavedOmpSessionLike(Protocol):
    session_id: str
    session_path: str
    modified_at: float
    title: str | None


def _mtime_key(row: Mapping[str, object]) -> float:
    return coerce_float(row.get("mtime")) or 0.0


@dataclass(frozen=True, slots=True)
class PickerResumeDeps:
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    write_json_bytes: Callable[[int, bytes], None]
    send_unknown_provider: Callable[[str], None]
    send_unsupported_provider: Callable[..., None]
    send_download: Callable[[_session_export.ExportArtifact], None]
    handle_codex_pickers_resume: Callable[[str], None]
    handle_omp_pickers_resume: Callable[[str], None]
    handle_codex_pickers_resume_preview: Callable[[str, str, int], None]
    handle_omp_pickers_resume_preview: Callable[[str, str, int], None]
    resolve_session_transcript_path: Callable[[str, str, str], Path | None]
    valid_provider_filter: Callable[..., bool]
    provider_supports: Callable[[str, str], bool]
    encode_project_dir: Callable[[str], str]
    claude_projects_dir: Path
    open_directory_fd: Callable[..., int]
    open_child_regular_file_fd: Callable[[int, str], int]
    codex_history_map: Callable[[], Mapping[str, str]]
    codex_selected_rollout_entries: Callable[[], Iterable[tuple[Path, Mapping[str, object]]]]
    codex_first_prompt: Callable[[Path, str, Mapping[str, str]], str | None]
    open_session_transcript_file: Callable[[Path], AbstractContextManager[BinaryIO]]
    normalize_codex_line: Callable[[bytes | str, str], Sequence[Mapping[str, object]]]
    omp_saved_sessions: Callable[..., Sequence[_SavedOmpSessionLike]] | None
    session_transcript_handle: Callable[[Path], AbstractContextManager[BinaryIO]]
    safe_agent_native_id: Callable[[str], bool]
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    session_launch_context_for_identity: Callable[[str, str], Mapping[str, object] | None]
    unsupported_transcript_provider_error_type: type[Exception]
    normalize_codex_ndjson: Callable[[bytes, str], str]
    clean_transcript_export_text: Callable[[str], str]
    home: Path
    live_resume_session_ids_map: Callable[[], Mapping[tuple[str, str], str]] | None = None
    excluded_provider_ids: Callable[[], set[str] | frozenset[str]] | None = None
    collect_claude_resumable_sessions: Callable[..., list[dict[str, object]]] | None = None
    collect_codex_resumable_sessions: Callable[..., list[dict[str, object]]] | None = None
    collect_omp_resumable_sessions: Callable[..., list[dict[str, object]]] | None = None
    collect_antigravity_resumable_sessions: Callable[..., list[dict[str, object]]] | None = None
    handle_antigravity_pickers_resume_preview: Callable[[str, int], None] | None = None
    find_claude_transcript_for_resume: Callable[[str, str], tuple[Path | None, str]] | None = None
    tail_lines_from_binary_handle: Callable[[BinaryIO], Sequence[bytes]] | None = None
    stream_file_download: Callable[[Path, str, str], None] | None = None
    extract_antigravity_user_text: Callable[[object], str] | None = None
    normalize_antigravity_tool_input: Callable[[str, object], Mapping[str, object]] | None = None


def handle_pickers_resume(q: _Query, *, deps: PickerResumeDeps) -> None:
    cwd_vals = q.get("cwd", [""])
    cwd = str(cwd_vals[0] if cwd_vals else "").strip()
    prov_vals = q.get("provider", ["claude"])
    provider = str(prov_vals[0] if prov_vals else "claude").strip().lower()
    try:
        lim_vals = q.get("limit", ["80"])
        limit = max(1, min(int(lim_vals[0] if lim_vals else "80"), 120))
    except ValueError:
        limit = 80
    if not deps.valid_provider_filter(provider, allow_all=True):
        deps.send_unknown_provider(provider)
        return

    live_map: Mapping[tuple[str, str], str] = (
        deps.live_resume_session_ids_map() if deps.live_resume_session_ids_map is not None else {}
    )
    collectors: dict[str, Callable[..., list[dict[str, object]]] | None] = {
        "claude": deps.collect_claude_resumable_sessions,
        "codex": deps.collect_codex_resumable_sessions,
        "omp": deps.collect_omp_resumable_sessions,
        "antigravity": deps.collect_antigravity_resumable_sessions,
    }
    if provider == "all":
        excluded: set[str] | frozenset[str] = (
            deps.excluded_provider_ids() if deps.excluded_provider_ids is not None else frozenset()
        )
        per_provider = max(20, min(limit, 50))
        merged: list[dict[str, object]] = []
        for prov, collector in collectors.items():
            if prov in excluded or collector is None:
                continue
            req_cap = "saved_sessions" if prov == "omp" else "read_transcript"
            if not deps.provider_supports(prov, req_cap):
                continue
            with suppress(Exception):
                merged.extend(collector(cwd, limit=per_provider))
        for item in merged:
            live_id = live_map.get((str(item.get("provider") or ""), str(item.get("id") or "")))
            if live_id:
                item["live_session_id"] = live_id
        merged.sort(key=_mtime_key, reverse=True)
        deps.send_json({"ok": True, "provider": "all", "sessions": merged[:limit]})
        return

    required_capability = "saved_sessions" if provider == "omp" else "read_transcript"
    if not deps.provider_supports(provider, required_capability):
        deps.send_unsupported_provider(provider, required_capability)
        return
    chosen_collector = collectors.get(provider)
    if chosen_collector is not None:
        collected = chosen_collector(cwd, limit=limit)
        for item in collected:
            live_id = live_map.get((provider, str(item.get("id") or "")))
            if live_id:
                item["live_session_id"] = live_id
        deps.send_json({"ok": True, "provider": provider, "sessions": collected[:limit]})
        return

    if not cwd:
        deps.send_error(400, "cwd required")
        return
    pid = ProviderId.parse(provider)
    if pid is ProviderId.CODEX:
        deps.handle_codex_pickers_resume(cwd)
        return
    if pid is ProviderId.OMP:
        deps.handle_omp_pickers_resume(cwd)
        return
    proj_dir = deps.claude_projects_dir / deps.encode_project_dir(cwd)
    items: list[_Row] = []
    try:
        project_fd = deps.open_directory_fd(proj_dir, root=deps.claude_projects_dir)
    except (OSError, ValueError):
        project_fd = -1
    if project_fd >= 0:
        try:
            for name in os.listdir(project_fd):
                if not name.endswith(".jsonl"):
                    continue
                try:
                    file_fd = deps.open_child_regular_file_fd(project_fd, name)
                except (OSError, ValueError):
                    continue
                try:
                    with os.fdopen(file_fd, "rb", closefd=True) as fh:
                        file_fd = -1
                        opened = os.fstat(fh.fileno())
                        items.append(
                            _picker_routes.scan_claude_resume_stream(
                                fh,
                                session_id=Path(name).stem,
                                mtime=opened.st_mtime,
                                byte_size=opened.st_size,
                            )
                        )
                except OSError:
                    continue
                finally:
                    if file_fd >= 0:
                        os.close(file_fd)
        finally:
            os.close(project_fd)
    items.sort(key=_mtime_key, reverse=True)
    deps.write_json_bytes(200, json.dumps({"ok": True, "sessions": items[:80]}).encode())


def handle_codex_pickers_resume(cwd: str, *, deps: PickerResumeDeps) -> None:
    items: list[_Row] = []
    history = deps.codex_history_map()
    for path, meta in deps.codex_selected_rollout_entries():
        if meta.get("cwd") != cwd:
            continue
        sid = str(meta["id"])
        preview = deps.codex_first_prompt(path, sid, history) or ""
        turns = 0
        try:
            with deps.open_session_transcript_file(path) as fh:
                opened = os.fstat(fh.fileno())
                for raw in fh:
                    for row in deps.normalize_codex_line(raw, sid):
                        msg = _as_map(row.get("message"))
                        if msg.get("role") == "user":
                            turns += 1
        except OSError:
            continue
        items.append({
            "id": sid,
            "mtime": opened.st_mtime,
            "turns": turns,
            "preview": preview.replace("\n", " ").strip()[:120],
            "bytes": opened.st_size,
        })
        if len(items) >= 80:
            break
    items.sort(key=_mtime_key, reverse=True)
    deps.write_json_bytes(
        200, json.dumps({"ok": True, "provider": "codex", "sessions": items[:80]}).encode()
    )


def handle_omp_pickers_resume(cwd: str, *, deps: PickerResumeDeps) -> None:
    sessions: Sequence[_SavedOmpSessionLike] = (
        deps.omp_saved_sessions(project=cwd, limit=80) if deps.omp_saved_sessions is not None else ()
    )
    items: list[_Row] = []
    for session in sessions:
        try:
            metadata = Path(session.session_path).stat()
        except OSError:
            continue
        turns = 0
        with suppress(OSError), open(session.session_path, "rb") as handle:
            for idx, raw in enumerate(handle):
                if idx >= 4000:
                    break
                if b'"role":"user"' in raw or b'"role": "user"' in raw:
                    turns += 1
        items.append({
            "id": session.session_id,
            "mtime": session.modified_at,
            "turns": turns,
            "preview": (session.title or "OMP session")[:120],
            "bytes": metadata.st_size,
        })
    deps.send_json({"ok": True, "provider": "omp", "sessions": items})


def handle_pickers_resume_preview(q: _Query, *, deps: PickerResumeDeps) -> None:
    cwd_vals = q.get("cwd", [""])
    cwd = str(cwd_vals[0] if cwd_vals else "").strip()
    prov_vals = q.get("provider", ["claude"])
    provider = str(prov_vals[0] if prov_vals else "claude").strip().lower()
    id_vals = q.get("id", [""])
    session_id = str(id_vals[0] if id_vals else "").strip()
    try:
        n_vals = q.get("n", ["2"])
        n = max(1, min(int(n_vals[0] if n_vals else "2"), 5))
    except ValueError:
        n = 2
    if not session_id:
        deps.send_error(400, "id required")
        return
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    required_capability = "saved_sessions" if provider == "omp" else "read_transcript"
    if not deps.provider_supports(provider, required_capability):
        deps.send_unsupported_provider(provider, required_capability)
        return
    match ProviderId.parse(provider):
        case ProviderId.ANTIGRAVITY:
            if deps.handle_antigravity_pickers_resume_preview is not None:
                deps.handle_antigravity_pickers_resume_preview(session_id, n)
                return
            deps.send_unsupported_provider(provider, required_capability)
            return
        case ProviderId.CODEX:
            deps.handle_codex_pickers_resume_preview(cwd, session_id, n)
            return
        case ProviderId.OMP:
            deps.handle_omp_pickers_resume_preview(cwd, session_id, n)
            return
        case ProviderId.CLAUDE | None:
            pass
    if "/" in session_id or "\\" in session_id or ".." in session_id:
        deps.send_error(400, "invalid id")
        return
    target: Path | None = None
    if cwd and cwd.lower() != "all":
        candidate = deps.claude_projects_dir / deps.encode_project_dir(cwd) / f"{session_id}.jsonl"
        if candidate.is_file():
            target = candidate
    if target is None and deps.find_claude_transcript_for_resume is not None:
        target, _found_cwd = deps.find_claude_transcript_for_resume(session_id, "")
    if target is None:
        if cwd and cwd.lower() != "all":
            target = deps.claude_projects_dir / deps.encode_project_dir(cwd) / f"{session_id}.jsonl"
        else:
            deps.send_error(404, "no such session in this project")
            return
    try:
        transcript_handle = deps.session_transcript_handle(target)
    except OSError:
        deps.send_error(404, "no such session in this project")
        return
    try:
        with transcript_handle as fh:
            capped = reverse_claude_resume_preview(fh, n)
    except OSError as exc:
        deps.send_error(500, f"read failed: {exc}")
        return
    deps.write_json_bytes(200, json.dumps({"ok": True, "turns": capped}).encode())


def handle_codex_pickers_resume_preview(
    cwd: str, session_id: str, n: int, *, deps: PickerResumeDeps
) -> None:
    if not deps.safe_agent_native_id(session_id):
        deps.send_error(400, "invalid id")
        return
    path = deps.resolve_codex_transcript(session_id)
    if not path:
        deps.send_error(404, "no such Codex session")
        return
    meta = deps.codex_rollout_meta(path)
    if cwd and cwd.lower() != "all" and meta and meta.get("cwd") != cwd:
        deps.send_error(404, "no such Codex session in this project")
        return
    turns: list[str] = []
    current: list[str] = []
    try:
        with deps.open_session_transcript_file(path) as fh:
            raw_lines: Iterable[bytes] = (
                deps.tail_lines_from_binary_handle(fh)
                if deps.tail_lines_from_binary_handle is not None
                else fh
            )
            for raw in raw_lines:
                if not raw.strip():
                    continue
                for row in deps.normalize_codex_line(raw, session_id):
                    msg = _as_map(row.get("message"))
                    if not msg:
                        continue
                    role = msg.get("role")
                    if role == "user":
                        if current:
                            turns.append("\n\n".join(current))
                            current = []
                        continue
                    if role != "assistant":
                        continue
                    raw_content = msg.get("content")
                    if not isinstance(raw_content, Sequence) or isinstance(raw_content, (str, bytes)):
                        continue
                    chunks: list[str] = []
                    for blk in cast(Sequence[object], raw_content):
                        blk_map = _as_map(blk)
                        if blk_map.get("type") == "text":
                            txt = blk_map.get("text")
                            if isinstance(txt, str) and txt.strip():
                                chunks.append(txt)
                    if chunks:
                        current.append("\n\n".join(chunks))
            if current:
                turns.append("\n\n".join(current))
    except OSError as exc:
        deps.send_error(500, f"read failed: {exc}")
        return
    capped = _picker_routes.cap_preview_turns(turns, limit=n, ellipsis="...[truncated]...")
    deps.write_json_bytes(
        200, json.dumps({"ok": True, "provider": "codex", "turns": capped}).encode()
    )


def handle_omp_pickers_resume_preview(
    cwd: str, session_id: str, n: int, *, deps: PickerResumeDeps
) -> None:
    if not deps.safe_agent_native_id(session_id):
        deps.send_error(400, "invalid id")
        return
    omp_project_filter = None if (not cwd or cwd.lower() == "all") else cwd
    saved_sessions: Sequence[_SavedOmpSessionLike] = (
        deps.omp_saved_sessions(project=omp_project_filter, limit=200)
        if deps.omp_saved_sessions is not None
        else ()
    )
    target = next((s for s in saved_sessions if s.session_id == session_id), None)
    if target is None:
        deps.send_error(404, "no such OMP session in this project")
        return
    try:
        turns = _picker_routes.extract_omp_preview_turns(target.session_path)
    except OSError as exc:
        deps.send_error(500, f"read failed: {exc}")
        return
    deps.send_json({
        "ok": True,
        "provider": "omp",
        "turns": _picker_routes.cap_preview_turns(turns, limit=n),
    })


def handle_session_export(
    q: _Query,
    session_id: str,
    *,
    deps: PickerResumeDeps,
    resolve_transcript_path: Callable[[str, str, str], Path | None] | None = None,
) -> None:
    if not session_id or "/" in session_id or "\\" in session_id or ".." in session_id:
        deps.send_error(400, "invalid session id")
        return
    fmt_vals = q.get("format", ["md"])
    raw_fmt = (fmt_vals[0] if fmt_vals else "md").lower() or "md"
    fmt: _session_export.ExportFormat
    match raw_fmt:
        case "md" | "json" | "html":
            fmt = raw_fmt
        case _:
            deps.send_error(400, "unsupported format")
            return
    verb_vals = q.get("verbosity", ["clean"])
    raw_verb = (verb_vals[0] if verb_vals else "clean").lower() or "clean"
    verbosity: _session_export.ExportVerbosity
    match raw_verb:
        case "prose" | "clean" | "full":
            verbosity = raw_verb
        case _:
            verbosity = "clean"

    provider, native_id = deps.parse_agent_session_ref(session_id)
    launch_context = (
        deps.session_launch_context_for_identity(provider, native_id) if fmt != "json" else None
    )
    resolver = resolve_transcript_path or deps.resolve_session_transcript_path
    try:
        path = resolver(provider, native_id, session_id)
    except deps.unsupported_transcript_provider_error_type as error:
        deps.send_unsupported_provider(
            str(getattr(error, "provider", provider)),
            str(getattr(error, "capability", "read_transcript")),
            status=422,
        )
        return
    if path is None or not path.exists():
        deps.send_error(404, "no transcript")
        return
    if fmt == "json" and provider != "codex" and deps.stream_file_download is not None:
        safe_stem = session_id.replace(":", "-")
        try:
            deps.stream_file_download(path, f"{safe_stem}.jsonl", "application/x-ndjson")
        except OSError as exc:
            deps.send_error(500, f"read failed: {exc}")
        return
    try:
        if provider == "codex":
            if is_callable_unpatched(deps.normalize_codex_ndjson):
                qsid = f"codex:{native_id}"
                if deps.stream_file_download is not None:
                    with (
                        tempfile.TemporaryDirectory(prefix="pairling-codex-export-") as td,
                        path.open("rb") as src_fh,
                    ):
                        out_path = Path(td) / "export.out"
                        with out_path.open("wb") as out_fh:
                            rows = _codex_transcript.iter_codex_rows(
                                src_fh, native_id, qualified_session_id=qsid
                            )
                            filename, content_type = _session_export.write_codex_export_stream(
                                rows,
                                out_fh,
                                native_id=native_id,
                                source_filename=path.name,
                                fmt=fmt,
                                verbosity=verbosity,
                                launch_context=launch_context,
                                clean_text=deps.clean_transcript_export_text,
                            )
                        deps.stream_file_download(out_path, filename, content_type)
                    return
                with path.open("rb") as src_fh:
                    rows = _codex_transcript.iter_codex_rows(
                        src_fh, native_id, qualified_session_id=qsid
                    )
                    artifact = _session_export.render_codex_export_from_rows(
                        rows,
                        native_id=native_id,
                        source_filename=path.name,
                        fmt=fmt,
                        verbosity=verbosity,
                        launch_context=launch_context,
                        clean_text=deps.clean_transcript_export_text,
                    )
            else:
                normalized = deps.normalize_codex_ndjson(path.read_bytes(), native_id)
                artifact = _session_export.render_codex_export(
                    normalized=normalized,
                    native_id=native_id,
                    source_filename=path.name,
                    fmt=fmt,
                    verbosity=verbosity,
                    launch_context=launch_context,
                    clean_text=deps.clean_transcript_export_text,
                )
        else:
            artifact = _session_export.render_claude_export(
                path=path,
                session_id=session_id,
                fmt=fmt,
                verbosity=verbosity,
                launch_context=launch_context,
                clean_text=deps.clean_transcript_export_text,
                provider=provider,
                extract_antigravity_user_text=deps.extract_antigravity_user_text,
                normalize_antigravity_tool_input=deps.normalize_antigravity_tool_input,
            )
    except OSError as exc:
        deps.send_error(500, f"read failed: {exc}")
        return
    deps.send_download(artifact)
