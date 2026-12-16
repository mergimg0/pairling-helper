"""Transcript SSE stream (managed + file) and terminal byte-offset SSE stream handlers."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final, Protocol, cast

import sse_stream as _sse_stream
from daemon_infra import coerce_int as _int_or
from daemon_types import ProviderId

_TRANSCRIPT_STREAM_READ_CHUNK_BYTES: Final[int] = 1024 * 1024


class _WFileLike(Protocol):
    def write(self, data: bytes) -> object: ...
    def flush(self) -> object: ...


class _HttpHeaderHandlerLike(Protocol):
    wfile: _WFileLike
    def send_response(self, code: int) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float = ...) -> object: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe(self, topic: str) -> _SubscriptionLike: ...


class _WatchHandleLike(Protocol):
    def close(self) -> None: ...


class _WatcherLike(Protocol):
    def watch(self, path: Path, topic: str) -> _WatchHandleLike: ...


class _ManagedStoreLike(Protocol):
    def get(self, session_id: str) -> Mapping[str, object] | None: ...


class _PtyBrokerLike(Protocol):
    def raw_tail(
        self, broker_id: str, *, since: int,
    ) -> tuple[bytes, int, int, bool, int, float | None] | None: ...


@dataclass(frozen=True, slots=True)
class MediaStreamDeps:
    sse_max_event_bytes: int
    sse_transcript_max_event_bytes: int
    sse_terminal_chunk_bytes: int
    unsupported_provider_error_cls: type[Exception]
    pty_broker: _PtyBrokerLike | None
    session_event_hub: _EventHubLike | None
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    managed_transcript_ndjson: Callable[..., tuple[bytes, int, int]]
    ensure_session_file_watcher: Callable[[], _WatcherLike | None]
    ensure_broker_output_listener: Callable[[], object]
    session_transcript_handle: Callable[[Path], BinaryIO]
    bounded_transcript_stream_start: Callable[..., int]
    normalize_codex_ndjson: Callable[..., str]
    bounded_terminal_stream_chunk: Callable[..., tuple[bytes, dict[str, object]]]
    broker_raw_offset: Callable[[str], int | None]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    claude_native_session_id: Callable[[str], str]
    terminal_capture_for_tty: Callable[[str | None, str | None], Path | None]
    terminal_capture_from_metadata: Callable[[Mapping[str, object]], Path | None]
    is_terminal_capture_path: Callable[[Path], bool]
    is_callable_unpatched: Callable[[object], bool]
    sse_json_event: Callable[..., tuple[bytes, object]]
    sse_write_json_event: Callable[..., bool]
    send_unsupported_provider: Callable[..., None]
    resolve_session_transcript_path: Callable[[object, str, str, str], Path | None]
    broker_session_for: Callable[[object, str], tuple[str, object] | None]
    lookup_terminal_tty: Callable[[object, str], str | None]
    lookup_claude_project: Callable[[object, str], str | None]
    stream_authorization_is_current: Callable[[object], bool]
    send_error: Callable[[object, int, str], None]
    log_message: Callable[..., None]
    time_now: Callable[[], float]
    sleep: Callable[[float], None]
    shutdown_event: threading.Event | None = None


def _is_shutdown(deps: MediaStreamDeps) -> bool:
    return deps.shutdown_event is not None and deps.shutdown_event.is_set()


def _clean_broker_bytes(chunk: bytes) -> str:
    return chunk.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def _write_raw_frame(wfile: _WFileLike, frame: bytes) -> bool:
    try:
        _ = wfile.write(frame)
        _ = wfile.flush()
        return True
    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
        return False


def handle_managed_transcript_stream(
    deps: MediaStreamDeps, handler: object, session_id: str, since: int,
) -> None:
    http = cast(_HttpHeaderHandlerLike, handler)
    http.send_response(200)
    http.send_header("Content-Type", "text/event-stream")
    http.send_header("Cache-Control", "no-store")
    http.send_header("Connection", "keep-alive")
    http.send_header("X-Accel-Buffering", "no")
    http.send_header("X-Offset-Unit", "normalized-event-sequence")
    http.end_headers()
    cursor = max(0, int(since))
    last_keepalive = deps.time_now()
    deadline = deps.time_now() + 600.0
    subscription = (
        deps.session_event_hub.subscribe(f"log:{session_id}")
        if deps.session_event_hub is not None
        else None
    )
    try:
        if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
            return
        while deps.time_now() < deadline:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                return
            data, next_since, total = deps.managed_transcript_ndjson(session_id, since=cursor)
            if data:
                if not deps.sse_write_json_event(
                    http.wfile, "tail",
                    {
                        "next_since": next_since, "total_bytes": total,
                        "ndjson": data.decode("utf-8", errors="replace"),
                        "offset_unit": "normalized-event-sequence",
                    },
                    max_bytes=deps.sse_transcript_max_event_bytes,
                ):
                    return
                cursor = next_since
                last_keepalive = deps.time_now()
                continue
            if subscription is not None:
                wait_s = min(5.0, max(0.25, 20.0 - (deps.time_now() - last_keepalive)))
                _ = subscription.get(timeout=wait_s)
            else:
                deps.sleep(0.25)
            if _is_shutdown(deps):
                return
            if deps.time_now() - last_keepalive >= 20.0:
                if not deps.sse_write_json_event(http.wfile, "keepalive", {}):
                    return
                last_keepalive = deps.time_now()
        _ = deps.sse_write_json_event(http.wfile, "done", {})
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    finally:
        if subscription is not None:
            subscription.close()


def handle_transcript_stream(
    deps: MediaStreamDeps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    managed_stream_fn: Callable[[str, int], None] | None = None,
) -> None:
    session_id = (q.get("session") or ("",))[0]
    if not session_id:
        deps.send_error(handler, 400, "session required")
        return
    since = _int_or((q.get("since") or ("0",))[0])

    provider, native_id = deps.parse_agent_session_ref(session_id)
    managed_session_id = deps.qualified_session_id(provider, native_id) if native_id else ""
    managed_store = deps.ensure_managed_store()
    if managed_store is not None and managed_session_id and managed_store.get(managed_session_id) is not None:
        if managed_stream_fn is not None:
            managed_stream_fn(managed_session_id, since)
        else:
            handle_managed_transcript_stream(deps, handler, managed_session_id, since)
        return
    try:
        path = deps.resolve_session_transcript_path(handler, provider, native_id, session_id)
    except deps.unsupported_provider_error_cls as err:
        deps.send_unsupported_provider(
            handler, cast(object, getattr(err, "provider", "")),
            cast(object, getattr(err, "capability", "")), status=422,
        )
        return
    if path is None:
        deps.send_error(handler, 404, f"no transcript resolvable for session={session_id}")
        return

    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(_WFileLike, getattr(handler, "wfile"))
    last_emitted_offset = since
    pending_partial = b""
    last_keepalive = deps.time_now()
    deadline = deps.time_now() + 600.0

    transcript_wakes = None
    transcript_watch = None
    if deps.session_event_hub is not None:
        watch_topic = f"transcript:{deps.qualified_session_id(provider, native_id)}"
        transcript_wakes = deps.session_event_hub.subscribe(watch_topic)
        watcher = deps.ensure_session_file_watcher()
        if watcher is not None:
            transcript_watch = watcher.watch(path, watch_topic)

    f: BinaryIO | None = None
    try:
        f = deps.session_transcript_handle(path)
        opened_stat = os.fstat(f.fileno())
        last_emitted_offset = deps.bounded_transcript_stream_start(since=since, size=opened_stat.st_size)
        if last_emitted_offset > 0:
            _ = f.seek(last_emitted_offset - 1)
            if f.read(1) != b"\n":
                skipped = f.readline()
                last_emitted_offset = min(opened_stat.st_size, last_emitted_offset + len(skipped))
        _ = f.seek(last_emitted_offset)

        def emit_reset(total_bytes: int = 0) -> None:
            _ = deps.sse_write_json_event(
                wfile, "tail",
                {"next_since": 0, "total_bytes": max(0, total_bytes), "ndjson": "", "reset": True},
                max_bytes=deps.sse_transcript_max_event_bytes,
            )

        def emit_complete_lines() -> bool:
            nonlocal last_emitted_offset, pending_partial, last_keepalive
            assert f is not None
            while True:
                try:
                    new_data = f.read(_TRANSCRIPT_STREAM_READ_CHUNK_BYTES)
                except OSError:
                    return False
                if new_data:
                    pending_partial += new_data
                idx = pending_partial.rfind(b"\n")
                if idx < 0:
                    if len(new_data) < _TRANSCRIPT_STREAM_READ_CHUNK_BYTES or len(pending_partial) >= max(4 * _TRANSCRIPT_STREAM_READ_CHUNK_BYTES, deps.sse_transcript_max_event_bytes * 2):
                        return True
                    continue
                complete = pending_partial[: idx + 1]
                pending_partial = pending_partial[idx + 1 :]
                new_offset = last_emitted_offset + len(complete)
                raw_lines = complete.splitlines(keepends=True)
                chunk_start_offset = last_emitted_offset
                final_total = new_offset + len(pending_partial)

                def emit_ndjson_parts(parts: list[str], next_offset: int) -> bool:
                    event_bytes, diagnostic = deps.sse_json_event(
                        "tail",
                        {"next_since": next_offset, "total_bytes": final_total, "ndjson": "".join(parts)},
                        max_bytes=deps.sse_transcript_max_event_bytes,
                    )
                    return _write_raw_frame(wfile, event_bytes) and diagnostic is None

                frame_overhead = 128 + len(str(final_total)) * 2
                chunk_parts: list[str] = []
                chunk_raw_len, chunk_json_bytes = 0, 0
                for raw_line in raw_lines:
                    line_ndjson = (
                        deps.normalize_codex_ndjson(raw_line, native_id, include_event_fallback=False)
                        if provider == "codex"
                        else raw_line.decode("utf-8", errors="replace")
                    )
                    line_json_bytes = len(json.dumps(line_ndjson).encode("utf-8")) - 2
                    if (frame_overhead + chunk_json_bytes + line_json_bytes > deps.sse_transcript_max_event_bytes) and chunk_parts:
                        if not emit_ndjson_parts(chunk_parts, chunk_start_offset + chunk_raw_len):
                            return False
                        chunk_start_offset += chunk_raw_len
                        chunk_parts, chunk_raw_len, chunk_json_bytes = [], 0, 0
                    if frame_overhead + line_json_bytes > deps.sse_transcript_max_event_bytes:
                        if not deps.sse_write_json_event(
                            wfile, "tail",
                            {"next_since": chunk_start_offset + len(raw_line), "total_bytes": final_total, "ndjson": line_ndjson},
                            max_bytes=deps.sse_transcript_max_event_bytes,
                        ):
                            return False
                        chunk_start_offset += len(raw_line)
                    else:
                        chunk_parts.append(line_ndjson)
                        chunk_raw_len += len(raw_line)
                        chunk_json_bytes += line_json_bytes
                if chunk_parts and not emit_ndjson_parts(chunk_parts, new_offset):
                    return False
                last_emitted_offset = new_offset
                last_keepalive = deps.time_now()
                if len(new_data) < _TRANSCRIPT_STREAM_READ_CHUNK_BYTES:
                    return True
                if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                    return False

        if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler) or not emit_complete_lines():
            return
        while deps.time_now() < deadline:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                return
            if transcript_wakes is not None:
                wake = transcript_wakes.get(timeout=1.0)
                while wake is not None:
                    wake = transcript_wakes.get(timeout=0)
            elif deps.is_callable_unpatched(deps.sleep):
                _ = _sse_stream.wait_for_fd_change(
                    f.fileno(), 0.1, shutdown_event=deps.shutdown_event,
                )
            else:
                deps.sleep(0.1)
            if _is_shutdown(deps):
                return
            try:
                size = os.fstat(f.fileno()).st_size
            except OSError:
                return
            try:
                current_stat = path.stat()
                if (current_stat.st_ino, current_stat.st_dev) != (opened_stat.st_ino, opened_stat.st_dev):
                    emit_reset(current_stat.st_size)
                    return
            except OSError:
                emit_reset(0)
                return
            if size < last_emitted_offset + len(pending_partial):
                emit_reset(size)
                return
            if size > last_emitted_offset + len(pending_partial) and not emit_complete_lines():
                return
            now = deps.time_now()
            if now - last_keepalive >= 20.0:
                if not _write_raw_frame(wfile, b"event: keepalive\ndata: {}\n\n"):
                    return
                last_keepalive = now
        _ = _write_raw_frame(wfile, b"event: done\ndata: {}\n\n")
    except (BrokenPipeError, ConnectionResetError):
        return
    except OSError as exc:
        deps.log_message(handler, "transcript-stream OSError for %s: %s", session_id, exc)
    finally:
        if transcript_wakes is not None:
            transcript_wakes.close()
        if transcript_watch is not None:
            with suppress(Exception):
                transcript_watch.close()
        if f is not None:
            with suppress(OSError):
                f.close()


def _stream_broker_terminal(
    deps: MediaStreamDeps,
    handler: object,
    *,
    broker_id: str,
    provider: str,
    native_id: str,
    since: int,
    start_at_end: bool,
) -> None:
    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(_WFileLike, getattr(handler, "wfile"))
    last_offset = since
    if start_at_end and deps.pty_broker is not None:
        off = deps.broker_raw_offset(broker_id)
        last_offset = off if off is not None else 0
    last_keepalive = deps.time_now()
    deadline = deps.time_now() + 600.0
    terminal_wakes = None
    if deps.session_event_hub is not None:
        _ = deps.ensure_broker_output_listener()
        terminal_wakes = deps.session_event_hub.subscribe(
            f"terminal:{deps.qualified_session_id(provider, native_id)}",
        )
    try:
        if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
            return
        while deps.time_now() < deadline and deps.pty_broker is not None:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                return
            tail = deps.pty_broker.raw_tail(broker_id, since=last_offset)
            if tail is None:
                break
            data, _, total_bytes, reset, gap_bytes, _ = tail
            send_data = b""
            if reset:
                payload: dict[str, object] = {
                    "next_since": 0, "total_bytes": total_bytes, "text": "", "reset": True,
                }
                last_offset = 0
            else:
                last_offset += gap_bytes
                send_data, payload = deps.bounded_terminal_stream_chunk(
                    data, last_offset=last_offset, total_bytes=total_bytes,
                    clean_text=_clean_broker_bytes,
                )
                combined_gap = gap_bytes + _int_or(payload.get("gap_bytes"))
                if combined_gap > 0:
                    payload["gap_bytes"] = combined_gap
            if send_data or reset:
                if not deps.sse_write_json_event(wfile, "chunk", payload, max_bytes=deps.sse_max_event_bytes):
                    return
                if data and not reset:
                    last_offset += len(send_data)
                last_keepalive = deps.time_now()
            elif deps.time_now() - last_keepalive >= 20.0:
                if not _write_raw_frame(wfile, b"event: keepalive\ndata: {}\n\n"):
                    return
                last_keepalive = deps.time_now()
            if terminal_wakes is not None:
                wake = terminal_wakes.get(timeout=0.5)
                while wake is not None:
                    wake = terminal_wakes.get(timeout=0)
            else:
                deps.sleep(0.05)
            if _is_shutdown(deps):
                return
        _ = _write_raw_frame(wfile, b"event: done\ndata: {}\n\n")
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    finally:
        if terminal_wakes is not None:
            terminal_wakes.close()


def handle_terminal_stream(
    deps: MediaStreamDeps, handler: object, q: Mapping[str, Sequence[str]],
) -> None:
    raw_session = (q.get("session") or ("",))[0]
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        deps.send_error(handler, 400, "session required")
        return
    registry_native_id = deps.agent_registry_resolve_native_alias(provider, native_id)
    raw_since = (q.get("since") or ("0",))[0]
    since = -1 if raw_since in ("end", "tail") else _int_or(raw_since)
    start_at_end = since < 0
    since = max(0, since)

    broker_found = deps.broker_session_for(handler, raw_session)
    if broker_found:
        _stream_broker_terminal(
            deps, handler, broker_id=broker_found[0], provider=provider, native_id=native_id,
            since=since, start_at_end=start_at_end,
        )
        return

    log_path: Path | None = None
    match ProviderId.parse(provider):
        case ProviderId.CLAUDE:
            session_id = deps.claude_native_session_id(raw_session)
            if not session_id:
                deps.send_error(handler, 400, "invalid Claude session")
                return
            log_path = deps.terminal_capture_for_tty(
                deps.lookup_terminal_tty(handler, session_id),
                deps.lookup_claude_project(handler, session_id),
            )
        case ProviderId.CODEX:
            reg = deps.agent_registry_get("codex", registry_native_id) or {}
            try:
                parsed = cast(object, json.loads(str(reg.get("metadata_json") or "{}")))
                metadata: Mapping[str, object] = (
                    cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
                )
            except Exception:  # allow-swallow: malformed metadata_json falls back to empty metadata
                metadata = {}
            log_path = deps.terminal_capture_from_metadata(metadata)
        case ProviderId.OMP | ProviderId.ANTIGRAVITY | None:
            log_path = None

    if log_path is None:
        deps.send_error(handler, 404, "no terminal capture for session")
        return
    if not deps.is_terminal_capture_path(log_path):
        deps.send_error(handler, 403, "terminal capture path rejected")
        return
    if not log_path.exists():
        deps.send_error(handler, 404, "terminal capture log not found")
        return

    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(_WFileLike, getattr(handler, "wfile"))
    last_emitted_offset = since
    last_keepalive = deps.time_now()
    deadline = deps.time_now() + 600.0

    def clean_terminal_bytes(data: bytes) -> str:
        return (
            data.decode("utf-8", errors="replace")
            .replace("^D\x08\x08", "")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
        )

    def emit_chunk(data: bytes, total_bytes: int) -> int | None:
        send_data, payload = deps.bounded_terminal_stream_chunk(
            data, last_offset=last_emitted_offset, total_bytes=total_bytes,
            clean_text=clean_terminal_bytes,
        )
        if not send_data:
            return 0
        if not deps.sse_write_json_event(wfile, "chunk", payload, max_bytes=deps.sse_max_event_bytes):
            return None
        return len(send_data)

    def emit_reset(total_bytes: int) -> bool:
        return deps.sse_write_json_event(
            wfile, "chunk",
            {"next_since": 0, "total_bytes": max(0, total_bytes), "text": "", "reset": True},
            max_bytes=deps.sse_max_event_bytes,
        )

    f: BinaryIO | None = None
    try:
        if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
            return
        f = open(log_path, "rb")
        opened_stat = os.fstat(f.fileno())
        size = opened_stat.st_size
        if start_at_end:
            last_emitted_offset = size
        if last_emitted_offset > size:
            if not emit_reset(size):
                return
            last_emitted_offset = 0
        _ = f.seek(last_emitted_offset)
        if size > last_emitted_offset:
            data = f.read(min(size - last_emitted_offset, deps.sse_terminal_chunk_bytes))
            if data:
                sent_len = emit_chunk(data, size)
                if sent_len is None:
                    return
                last_emitted_offset += sent_len
                _ = f.seek(last_emitted_offset)
        while deps.time_now() < deadline:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                return
            deps.sleep(0.05)
            if _is_shutdown(deps):
                return
            try:
                current_stat = log_path.stat()
                if (current_stat.st_ino, current_stat.st_dev) != (opened_stat.st_ino, opened_stat.st_dev):
                    _ = emit_reset(current_stat.st_size)
                    return
                size = os.fstat(f.fileno()).st_size
            except OSError:
                return
            if size < last_emitted_offset:
                _ = emit_reset(size)
                return
            if size > last_emitted_offset:
                data = f.read(min(size - last_emitted_offset, deps.sse_terminal_chunk_bytes))
                if data:
                    sent_len = emit_chunk(data, size)
                    if sent_len is None:
                        return
                    last_emitted_offset += sent_len
                    _ = f.seek(last_emitted_offset)
                    last_keepalive = deps.time_now()
            now = deps.time_now()
            if now - last_keepalive >= 20.0:
                if not _write_raw_frame(wfile, b"event: keepalive\ndata: {}\n\n"):
                    return
                last_keepalive = now
        _ = _write_raw_frame(wfile, b"event: done\ndata: {}\n\n")
    except (BrokenPipeError, ConnectionResetError):
        return
    except OSError as exc:
        deps.log_message(handler, "terminal-stream OSError for %s: %s", raw_session, exc)
    finally:
        if f is not None:
            with suppress(OSError):
                f.close()
