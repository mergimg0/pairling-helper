"""HTTP route handlers for /session-events-v2/content and /session-events-v2/raw."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from typing import BinaryIO, Protocol, cast

import sse_stream as _sse_stream


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


def wire_json_size(value: object) -> int:
    return len(json.dumps(value, separators=(",", ":")).encode("utf-8"))


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float = ...) -> Mapping[str, object] | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe(self, topic: str) -> _SubscriptionLike: ...


class _WireManagedStoreLike(Protocol):
    def get(self, session_id: str) -> Mapping[str, object] | None: ...
    def history(self, session_id: str, *, since_seq: int, limit: int) -> list[Mapping[str, object]]: ...
    def last_seq(self, session_id: str) -> int: ...


class _WireManagedManagerLike(Protocol):
    def poll(self, session_id: str) -> object: ...


class _WireLoopDetectorLike(Protocol):
    def annotate_events_with_error_repeats(
        self, session_key: str, generation: int, rows: Sequence[Mapping[str, object]],
    ) -> list[Mapping[str, object]]: ...


class _EventLogStreamLike(Protocol):
    def get_generation(self, session_key: str) -> int: ...
    def last_seq(self, session_key: str) -> int: ...
    def read_history_page_bounded(
        self, session_key: str, *, since_seq: int, limit: int,
        source_byte_limit: int, include_raw: bool,
    ) -> tuple[int, list[Mapping[str, object]], int, int, bool]: ...
    def read_with_generation_bounded(
        self, session_key: str, *, since_seq: int, limit: int,
        source_byte_limit: int, include_raw: bool,
    ) -> tuple[int, list[Mapping[str, object]], int, int, bool]: ...


class _IngestorLike(Protocol):
    def drain_now(self, session_key: str) -> object: ...
    def current_error(self, session_key: str) -> Mapping[str, object] | None: ...


@dataclass(frozen=True, slots=True)
class EventsV2Deps:
    schema_version: int
    content_inline_max: int
    input_inline_max: int
    raw_inline_max: int
    page_max_rows: int
    page_max_bytes: int
    backlog_limit: int
    source_read_max_bytes: int
    sse_transcript_max_event_bytes: int
    unsupported_provider_error_cls: type[Exception]
    session_event_hub: _EventHubLike | None
    truncate_utf8: Callable[[str, int], str]
    compact_json_text: Callable[[object], str]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    ensure_managed_store: Callable[[], _WireManagedStoreLike | None]
    ensure_managed_manager: Callable[[], _WireManagedManagerLike | None]
    ensure_session_event_log: Callable[[], _EventLogStreamLike | None]
    ensure_session_log_ingestor: Callable[[], _IngestorLike | None]
    ensure_session_loop_detector: Callable[[], _WireLoopDetectorLike | None]
    v2_hello_read_state_fields: Callable[[str, str, int, int], Mapping[str, object]]
    bounded_session_event_cursor: Callable[[int, int], tuple[int, dict[str, object] | None]]
    v2_session_key_and_ensure: Callable[[object, str], tuple[str, str, str] | None]
    send_unsupported_provider: Callable[..., None]
    reply_error: Callable[..., None]
    send_error: Callable[[object, int, str], None]
    send_json: Callable[[object, Mapping[str, object]], None]
    write_json_bytes: Callable[[object, int, bytes], None]
    sse_write_json_event: Callable[..., bool]
    stream_authorization_is_current: Callable[[object], bool]
    time_now: Callable[[], float]
    sleep: Callable[[float], None]
    live_partials: object | None = None
    ensure_omp_live_watched: Callable[[str, str], None] | None = None


_ = _sse_stream  # re-exported dependency check


def session_event_v2_wire_row(
    deps: EventsV2Deps, session_key: str, row: Mapping[str, object], *, inline_raw: bool = True,
) -> dict[str, object]:  # allow-wire-dict
    raw_payload = row.get("payload")
    payload: dict[str, object] = (
        dict(cast(Mapping[str, object], raw_payload)) if isinstance(raw_payload, Mapping) else {}
    )
    for field in ("content", "text"):
        value = payload.get(field)
        if isinstance(value, str):
            size = len(value.encode("utf-8", errors="replace"))
            if size > deps.content_inline_max:
                payload[field] = deps.truncate_utf8(value, deps.content_inline_max)
                payload[f"{field}_truncated"] = True
                payload[f"{field}_bytes"] = size
    if "input" in payload:
        input_text = deps.compact_json_text(payload["input"])
        input_size = len(input_text.encode("utf-8", errors="replace"))
        if input_size > deps.input_inline_max:
            payload["input"] = {
                "preview": deps.truncate_utf8(input_text, deps.input_inline_max),
                "truncated": True,
            }
            payload["input_truncated"] = True
            payload["input_bytes"] = input_size
    wire: dict[str, object] = {
        "schema_version": deps.schema_version, "session_key": session_key,
        "seq": row["seq"], "kind": row["kind"], "payload": payload,
        "ingested_at": row["ingested_at"], "emitted_at": deps.time_now(),
    }
    repeat_count = row.get("error_repeat_count")
    if not isinstance(repeat_count, int) or isinstance(repeat_count, bool):
        repeat_count = payload.get("error_repeat_count")
    if isinstance(repeat_count, int) and not isinstance(repeat_count, bool) and repeat_count >= 2:
        wire["error_repeat_count"] = repeat_count
    raw = row.get("raw")
    if not inline_raw:
        if payload.get("raw_preserved") is True:
            wire["raw"] = None
            wire["raw_elided"] = True
            wire["raw_bytes"] = max(0, _int_or(payload.get("raw_bytes")))
            if payload.get("raw_sha256"):
                wire["raw_sha256"] = str(payload["raw_sha256"])
    elif raw is None:
        wire["raw"] = None
        if payload.get("raw_preserved") is True:
            wire["raw_elided"] = True
            wire["raw_bytes"] = max(0, _int_or(payload.get("raw_bytes")))
            if payload.get("raw_sha256"):
                wire["raw_sha256"] = str(payload["raw_sha256"])
    else:
        raw_str = str(raw)
        raw_len = len(raw_str.encode("utf-8", errors="replace"))
        if raw_len <= deps.raw_inline_max:
            wire["raw"] = raw
        else:
            wire["raw"] = None
            wire["raw_elided"] = True
            wire["raw_bytes"] = raw_len
    has_nested = any(isinstance(v, (dict, list)) for v in payload.values())
    raw_val = wire.get("raw")
    rough_chars = sum(len(v) for v in payload.values() if isinstance(v, str)) + (
        len(raw_val) if isinstance(raw_val, str) else 0
    )
    if (
        has_nested or rough_chars > (deps.sse_transcript_max_event_bytes // 4)
    ) and wire_json_size(wire) > deps.sse_transcript_max_event_bytes:
        full_payload_bytes = wire_json_size(payload)
        compact_payload: dict[str, object] = {}
        for key in (
            "source_uuid", "stream_key", "role", "ts", "block_index", "call_id", "name",
            "is_error", "subtype", "bytes", "content_bytes", "text_bytes", "input_bytes",
        ):
            if key not in payload:
                continue
            val = payload[key]
            compact_payload[key] = deps.truncate_utf8(val, 2 * 1024) if isinstance(val, str) else val
        for field in ("content", "text"):
            fval = payload.get(field)
            if isinstance(fval, str):
                compact_payload[field] = deps.truncate_utf8(fval, 8 * 1024)
                compact_payload[f"{field}_truncated"] = True
        if "input" in payload:
            compact_payload["input"] = {
                "preview": deps.truncate_utf8(deps.compact_json_text(payload["input"]), 8 * 1024),
                "truncated": True,
            }
            compact_payload["input_truncated"] = True
        compact_payload["wire_payload_truncated"] = True
        compact_payload["wire_payload_bytes"] = full_payload_bytes
        wire["payload"] = compact_payload
        if wire.get("raw") is not None:
            wire["raw_bytes"] = len(str(wire["raw"]).encode("utf-8", errors="replace"))
            wire["raw"] = None
            wire["raw_elided"] = True
        if wire_json_size(wire) > deps.sse_transcript_max_event_bytes:
            final_payload: dict[str, object] = {
                "source_uuid": deps.truncate_utf8(str(payload.get("source_uuid") or ""), 512),
                "role": deps.truncate_utf8(str(payload.get("role") or ""), 64),
                "call_id": deps.truncate_utf8(str(payload.get("call_id") or ""), 512),
                "name": deps.truncate_utf8(str(payload.get("name") or ""), 512),
                "wire_payload_truncated": True,
                "wire_payload_bytes": full_payload_bytes,
            }
            if isinstance(payload.get("stream_key"), str) and payload.get("stream_key"):
                final_payload["stream_key"] = deps.truncate_utf8(str(payload["stream_key"]), 512)
            if isinstance(payload.get("block_index"), int) and not isinstance(payload.get("block_index"), bool):
                final_payload["block_index"] = payload["block_index"]
            kind = str(row.get("kind") or "")
            if kind == "tool_call":
                final_payload["input"] = {"preview": "Input is too large for the live stream."}
                final_payload["input_truncated"] = True
                final_payload["input_bytes"] = _int_or(payload.get("input_bytes"), full_payload_bytes)
            elif kind == "tool_result":
                final_payload["content"] = "Tool output is too large for the live stream."
                final_payload["content_truncated"] = True
                final_payload["content_bytes"] = _int_or(payload.get("content_bytes"), full_payload_bytes)
            elif kind in ("block_text", "block_thinking", "partial_text"):
                final_payload["text"] = "Transcript content is too large for the live stream."
                final_payload["text_truncated"] = True
                final_payload["text_bytes"] = _int_or(payload.get("text_bytes"), full_payload_bytes)
            wire["payload"] = final_payload
    return wire


def managed_session_events_v2_page(
    deps: EventsV2Deps, session_id: str, *, since_seq: int = 0, limit: int = 200,
) -> dict[str, object]:  # allow-wire-dict
    store = deps.ensure_managed_store()
    row = store.get(session_id) if store is not None else None
    if store is None or row is None:
        raise KeyError(session_id)
    manager = deps.ensure_managed_manager()
    if manager is not None:
        _ = manager.poll(session_id)
    row = store.get(session_id)
    if row is None:
        raise KeyError(session_id)
    events: Sequence[Mapping[str, object]] = store.history(
        session_id, since_seq=max(0, int(since_seq)),
        limit=max(1, min(int(limit), deps.page_max_rows)),
    )
    generation = _int_or(row.get("capability_generation"))
    detector = deps.ensure_session_loop_detector()
    if detector is not None and events:
        events = detector.annotate_events_with_error_repeats(session_id, generation, events)
    wire_rows: list[dict[str, object]] = []
    for ev in events:
        raw_payload = ev.get("payload")
        payload: dict[str, object] = (
            dict(cast(Mapping[str, object], raw_payload)) if isinstance(raw_payload, Mapping) else {}
        )
        raw_meta = ev.get("metadata")
        if isinstance(raw_meta, Mapping) and raw_meta:
            payload["provider_metadata"] = dict(cast(Mapping[str, object], raw_meta))
        wire_rows.append(session_event_v2_wire_row(deps, session_id, {
            "seq": _int_or(ev.get("seq")), "kind": ev.get("kind"), "payload": payload,
            "ingested_at": _float_or(ev.get("observed_at")), "raw": None,
            "error_repeat_count": ev.get("error_repeat_count"),
        }))
    last_seq = store.last_seq(session_id)
    first_seq = wire_rows[0]["seq"] if wire_rows else None
    return {
        "schema_version": deps.schema_version, "session_key": session_id,
        "events": wire_rows, "last_seq": last_seq, "generation": generation,
        "first_seq": first_seq,
        "has_more_before": bool(wire_rows and _int_or(first_seq) > 1),
        "page_limited_by_bytes": False, "page_limited_by_source_bytes": False,
        "source_bytes": sum(wire_json_size(item) for item in wire_rows),
    }


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


class _WFileLike(Protocol):
    def write(self, data: bytes) -> object: ...


class _HttpHeaderHandlerLike(Protocol):
    wfile: _WFileLike
    def send_response(self, code: int) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...


class _ManagedStoreLike(Protocol):
    def get(self, session_key: str) -> Mapping[str, object] | None: ...


class _EventLogContentLike(Protocol):
    def read_at_generation(
        self, session_key: str, generation: int, *, since_seq: int, limit: int,
    ) -> tuple[int, list[Mapping[str, object]]]: ...
    def open_raw_at_generation(
        self, session_key: str, generation: int, seq: int,
    ) -> AbstractContextManager[tuple[int, BinaryIO | None, int, str | None]]: ...


@dataclass(frozen=True, slots=True)
class EventsV2ContentDeps:
    schema_version: int
    raw_stream_chunk: int
    unsupported_provider_error_cls: type[Exception]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    ensure_session_event_log: Callable[[], _EventLogContentLike | None]
    managed_session_events_v2_page: Callable[..., Mapping[str, object]]
    v2_session_key_and_ensure: Callable[[object, str], tuple[str, str, str] | None]
    session_event_image_bytes: Callable[[Mapping[str, object], str, str], tuple[bytes, str] | None]
    session_event_content_bytes: Callable[[Mapping[str, object], str], tuple[bytes, str] | None]
    send_unsupported_provider: Callable[..., None]
    reply_error: Callable[..., None]
    send_error: Callable[[object, int, str], None]
    send_json: Callable[[object, Mapping[str, object]], None]
    handle_session_workspace_file_preview: Callable[[object, Mapping[str, Sequence[str]], str], None] | None = None


def send_session_events_v2_content_row(
    deps: EventsV2ContentDeps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    session_key: str,
    seq: int,
    row: Mapping[str, object],
    generation: int,
) -> None:
    field = str((q.get("field") or ("",))[0] or "")
    if not field:
        deps.send_json(handler, {
            "schema_version": deps.schema_version, "session_key": session_key,
            "seq": seq, "kind": row["kind"], "payload": row["payload"], "generation": generation,
        })
        return
    if field == "image":
        provider, native_id = deps.parse_agent_session_ref(session_key)
        session = deps.agent_registry_get(provider, native_id) or {}
        resolved = deps.session_event_image_bytes(
            row, str((q.get("src") or ("",))[0] or ""), str(session.get("project") or ""),
        )
    else:
        resolved = deps.session_event_content_bytes(row, field)
    if resolved is None:
        deps.send_error(handler, 404, f"event field unavailable: {field}")
        return
    content, content_type = resolved
    digest = hashlib.sha256(content).hexdigest()
    if (q.get("metadata") or ("0",))[0] in ("1", "true"):
        deps.send_json(handler, {
            "schema_version": deps.schema_version, "session_key": session_key,
            "seq": seq, "kind": row["kind"], "field": field, "bytes": len(content),
            "sha256": digest, "generation": generation,
        })
        return
    if (q.get("format") or ("",))[0] != "raw":
        deps.send_error(handler, 400, "field requests require metadata=1 or format=raw")
        return
    http = cast(_HttpHeaderHandlerLike, handler)
    http.send_response(200)
    http.send_header("Content-Type", content_type)
    http.send_header("Content-Length", str(len(content)))
    http.send_header("Cache-Control", "no-store")
    http.send_header("X-Content-SHA256", digest)
    http.send_header("X-Generation", str(generation))
    http.send_header("X-Content-Field", field)
    http.end_headers()
    _ = http.wfile.write(content)


def handle_session_events_v2_content(
    deps: EventsV2ContentDeps, handler: object, q: Mapping[str, Sequence[str]],
) -> None:
    raw_session = (q.get("session") or ("",))[0]
    if str((q.get("workspace_file") or ("",))[0] or "").strip() and deps.handle_session_workspace_file_preview is not None:
        deps.handle_session_workspace_file_preview(handler, q, raw_session)
        return
    managed_provider, managed_native_id = deps.parse_agent_session_ref(raw_session)
    managed_key = (
        deps.qualified_session_id(managed_provider, managed_native_id) if managed_native_id else ""
    )
    managed_store = deps.ensure_managed_store()
    managed_row = managed_store.get(managed_key) if managed_store is not None and managed_key else None
    if managed_row is not None:
        try:
            seq = int((q.get("seq") or ("0",))[0])
            client_generation = max(0, int((q.get("generation") or ("0",))[0]))
        except ValueError:
            deps.send_error(handler, 400, "seq and generation must be ints")
            return
        server_generation = _int_or(managed_row.get("capability_generation"))
        if client_generation != server_generation:
            deps.reply_error(
                handler, 409, "log_generation_mismatch",
                "The managed provider binding changed. Refresh before loading full content.",
                extra={
                    "generation": server_generation, "client_generation": client_generation,
                    "reset_required": True,
                },
            )
            return
        page = deps.managed_session_events_v2_page(managed_key, since_seq=max(0, seq - 1), limit=1)
        events = cast(list[Mapping[str, object]], page.get("events") or [])
        if not events or _int_or(events[0].get("seq")) != seq:
            deps.send_error(handler, 404, f"no event at seq={seq}")
            return
        send_session_events_v2_content_row(
            deps, handler, q, session_key=managed_key, seq=seq, row=events[0],
            generation=server_generation,
        )
        return
    try:
        resolved = deps.v2_session_key_and_ensure(handler, raw_session)
    except deps.unsupported_provider_error_cls as err:
        deps.send_unsupported_provider(
            handler, cast(object, getattr(err, "provider", "")),
            cast(object, getattr(err, "capability", "")), status=422,
        )
        return
    if resolved is None:
        deps.send_error(handler, 400, "session required")
        return
    _, _, session_key = resolved
    log = deps.ensure_session_event_log()
    if log is None:
        deps.send_error(handler, 503, "session event log unavailable")
        return
    try:
        seq = int((q.get("seq") or ("0",))[0])
    except ValueError:
        deps.send_error(handler, 400, "seq must be int")
        return
    try:
        client_generation = max(0, int((q.get("generation") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "generation must be int")
        return
    server_generation, rows = log.read_at_generation(
        session_key, client_generation, since_seq=seq - 1, limit=1,
    )
    if client_generation != server_generation:
        deps.reply_error(
            handler, 409, "log_generation_mismatch",
            "The session log changed. Refresh before loading full content.",
            extra={
                "generation": server_generation, "client_generation": client_generation,
                "reset_required": True,
            },
        )
        return
    if not rows or _int_or(rows[0].get("seq")) != seq:
        deps.send_error(handler, 404, f"no event at seq={seq}")
        return
    send_session_events_v2_content_row(
        deps, handler, q, session_key=session_key, seq=seq, row=rows[0],
        generation=server_generation,
    )


def handle_session_events_v2_raw(
    deps: EventsV2ContentDeps, handler: object, q: Mapping[str, Sequence[str]],
) -> None:
    raw_session = (q.get("session") or ("",))[0]
    managed_provider, managed_native_id = deps.parse_agent_session_ref(raw_session)
    managed_key = (
        deps.qualified_session_id(managed_provider, managed_native_id) if managed_native_id else ""
    )
    managed_store = deps.ensure_managed_store()
    if managed_store is not None and managed_key and managed_store.get(managed_key) is not None:
        deps.reply_error(
            handler, 404, "raw_provider_event_unavailable",
            "Managed sessions expose only normalized, redacted provider events.",
        )
        return
    try:
        resolved = deps.v2_session_key_and_ensure(handler, raw_session)
    except deps.unsupported_provider_error_cls as err:
        deps.send_unsupported_provider(
            handler, cast(object, getattr(err, "provider", "")),
            cast(object, getattr(err, "capability", "")), status=422,
        )
        return
    if resolved is None:
        deps.send_error(handler, 400, "session required")
        return
    _, _, session_key = resolved
    log = deps.ensure_session_event_log()
    if log is None:
        deps.send_error(handler, 503, "session event log unavailable")
        return
    try:
        seq = int((q.get("seq") or ("0",))[0])
    except ValueError:
        deps.send_error(handler, 400, "seq must be int")
        return
    try:
        client_generation = max(0, int((q.get("generation") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "generation must be int")
        return
    response_started = False
    http = cast(_HttpHeaderHandlerLike, handler)
    try:
        with log.open_raw_at_generation(session_key, client_generation, seq) as (
            server_generation, stream, byte_count, checksum,
        ):
            if client_generation != server_generation:
                deps.reply_error(
                    handler, 409, "log_generation_mismatch",
                    extra={
                        "generation": server_generation, "client_generation": client_generation,
                        "reset_required": True,
                    },
                )
                return
            if stream is None:
                deps.send_error(handler, 404, f"no raw content for seq={seq}")
                return
            http.send_response(200)
            http.send_header("Content-Type", "application/x-ndjson")
            http.send_header("X-Seq", str(seq))
            http.send_header("X-Generation", str(server_generation))
            if checksum:
                http.send_header("X-Content-SHA256", checksum)
            http.send_header("Content-Length", str(byte_count))
            http.end_headers()
            response_started = True
            while True:
                chunk = stream.read(deps.raw_stream_chunk)
                if not chunk:
                    break
                _ = http.wfile.write(chunk)
    except (BrokenPipeError, ConnectionResetError):
        return
    except (OSError, ValueError):
        if not response_started:
            deps.send_error(handler, 503, "raw content is temporarily unavailable")
