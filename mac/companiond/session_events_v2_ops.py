"""Session events v2 wire framing, history paging, and managed/ambient SSE streams."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import cast

import sse_stream as _sse_stream
from session_events_v2_content import (
    EventsV2Deps,
    managed_session_events_v2_page,
    session_event_v2_wire_row,
    wire_json_size,
)

__all__ = [
    "EventsV2Deps",
    "handle_managed_session_events_v2",
    "handle_session_events_v2",
    "managed_session_events_v2_page",
    "session_event_v2_wire_row",
    "wire_json_size",
]


def _text(value: object) -> str:
    return str(value or "").strip()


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


def _maybe_advance_mark_seen(
    deps: EventsV2Deps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    session_key: str,
    device_id: str,
    client_generation: int,
    server_generation: int,
    last_seq_now: int,
    log: object,
) -> bool:
    """Return True if response was already sent (error or ack_only), False to continue."""
    raw_mark_seen = (q.get("mark_seen_seq") or (None,))[0]
    if raw_mark_seen is None:
        return False
    try:
        mark_seen_seq = max(0, int(raw_mark_seen))
    except ValueError:
        deps.send_error(handler, 400, "mark_seen_seq must be int")
        return True
    updated_cursor: object = None
    adv = cast(Callable[..., object] | None, getattr(log, "advance_read_cursor", None))
    if callable(adv) and (not client_generation or client_generation == server_generation):
        updated_cursor = adv(
            device_id, session_key, generation=server_generation,
            last_seen_seq=min(mark_seen_seq, last_seq_now),
        )
    if (q.get("ack_only") or ("0",))[0] in {"1", "true"}:
        deps.send_json(handler, {
            "ok": True, "session_key": session_key, "generation": server_generation,
            "read_cursor": updated_cursor,
        })
        return True
    return False


def handle_managed_session_events_v2(
    deps: EventsV2Deps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    session_key: str,
    *,
    managed_page_fn: Callable[..., Mapping[str, object]] | None = None,
) -> None:
    try:
        since_seq = max(0, int((q.get("since_seq") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "since_seq must be int")
        return
    try:
        client_generation = max(0, int((q.get("generation") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "generation must be int")
        return
    store = deps.ensure_managed_store()
    row = store.get(session_key) if store is not None else None
    if store is None or row is None:
        deps.send_error(handler, 404, "managed session not found")
        return
    server_generation = _int_or(row.get("capability_generation"))
    auth = cast(object, getattr(handler, "pairling_auth", None))
    device_id = _text(getattr(auth, "device_id", "")) or "local"
    last_seq_managed = store.last_seq(session_key)
    if _maybe_advance_mark_seen(
        deps, handler, q, session_key=session_key, device_id=device_id,
        client_generation=client_generation, server_generation=server_generation,
        last_seq_now=last_seq_managed, log=deps.ensure_session_event_log(),
    ):
        return
    def fetch_page(sid: str, *, since_seq: int, limit: int) -> Mapping[str, object]:
        if managed_page_fn is not None:
            return managed_page_fn(sid, since_seq=since_seq, limit=limit)
        return managed_session_events_v2_page(deps, sid, since_seq=since_seq, limit=limit)
    if (q.get("once") or ("0",))[0] in {"1", "true"}:
        try:
            limit = max(1, min(deps.page_max_rows, int((q.get("limit") or ("200",))[0])))
        except ValueError:
            deps.send_error(handler, 400, "limit must be int")
            return
        page = fetch_page(session_key, since_seq=since_seq, limit=limit)
        server_generation = _int_or(page.get("generation"))
        if client_generation and client_generation != server_generation:
            deps.reply_error(
                handler, 409, "log_generation_mismatch",
                "The managed provider binding changed. Restart history from sequence zero.",
                extra={
                    "generation": server_generation, "client_generation": client_generation,
                    "last_seq": page["last_seq"], "reset_required": True,
                },
            )
            return
        deps.send_json(handler, page)
        return

    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(object, getattr(handler, "wfile"))
    cursor = since_seq
    last_keepalive = deps.time_now()
    deadline = deps.time_now() + 600.0
    subscription = (
        deps.session_event_hub.subscribe(f"log:{session_key}")
        if deps.session_event_hub is not None
        else None
    )
    try:
        page = fetch_page(session_key, since_seq=cursor, limit=1)
        server_generation = _int_or(page.get("generation"))
        page_last_seq = _int_or(page.get("last_seq"))
        hello_extra = deps.v2_hello_read_state_fields(
            device_id, session_key, server_generation, page_last_seq,
        )
        if not deps.sse_write_json_event(wfile, "hello", {
            "schema_versions": [deps.schema_version], "session_key": session_key,
            "since_seq": cursor, "last_seq": page_last_seq, "generation": server_generation,
            "client_generation": client_generation, "stream": "session-events-v2",
            "source": "managed_provider_events", **hello_extra,
        }, stats_key="v2_hello"):
            return
        if client_generation != server_generation or cursor > page_last_seq:
            if not deps.sse_write_json_event(wfile, "log_reset", {
                "reason": "generation_mismatch" if client_generation != server_generation else "cursor_ahead",
                "generation": server_generation, "client_generation": client_generation,
                "requested_since_seq": cursor, "last_seq": page_last_seq, "replay_since_seq": 0,
            }, stats_key="v2_log_reset"):
                return
            cursor = 0
        cursor, backlog_gap = deps.bounded_session_event_cursor(cursor, page_last_seq)
        if backlog_gap is not None:
            if not deps.sse_write_json_event(wfile, "backlog_gap", {
                **backlog_gap, "generation": server_generation,
            }, stats_key="v2_backlog_gap"):
                return
        sent_initial_partials = False
        needs_durable_fetch = True

        def emit_live_partial_event(ev: Mapping[str, object]) -> bool:
            nonlocal last_keepalive
            ev_type = str(ev.get("type") or "")
            if ev_type not in ("partial_text", "partial_end"):
                return True
            raw_payload = ev.get("payload")
            if not isinstance(raw_payload, Mapping):
                return True
            ok = deps.sse_write_json_event(
                wfile,
                ev_type,
                raw_payload,
                max_bytes=deps.sse_transcript_max_event_bytes,
                stats_key=f"v2_{ev_type}",
            )
            if ok:
                last_keepalive = deps.time_now()
            return ok

        while deps.time_now() < deadline:
            if not deps.stream_authorization_is_current(handler):
                return
            if needs_durable_fetch:
                page = fetch_page(session_key, since_seq=cursor, limit=deps.backlog_limit)
                page_gen = _int_or(page.get("generation"))
                if page_gen != server_generation:
                    if not deps.sse_write_json_event(wfile, "log_reset", {
                        "reason": "generation_mismatch", "generation": page_gen,
                        "client_generation": server_generation, "requested_since_seq": cursor,
                        "last_seq": page["last_seq"], "replay_since_seq": 0,
                    }, stats_key="v2_log_reset"):
                        return
                    server_generation = page_gen
                    cursor = 0
                    sent_initial_partials = False
                    continue
                events = cast(list[Mapping[str, object]], page.get("events") or [])
                for event in events:
                    if not deps.sse_write_json_event(
                        wfile, "session_event", event,
                        max_bytes=deps.sse_transcript_max_event_bytes, stats_key="v2_session_event",
                    ):
                        return
                    cursor = max(cursor, _int_or(event.get("seq")))
                    last_keepalive = deps.time_now()
                if events:
                    continue
                if not sent_initial_partials:
                    sent_initial_partials = True
                    snap_fn = getattr(deps.live_partials, "snapshot_frames", None)
                    if callable(snap_fn):
                        for snap in cast(Sequence[Mapping[str, object]], snap_fn(session_key)):
                            if not deps.sse_write_json_event(
                                wfile, "partial_text", snap,
                                max_bytes=deps.sse_transcript_max_event_bytes,
                                stats_key="v2_partial_text",
                            ):
                                return
                            last_keepalive = deps.time_now()
            if subscription is not None:
                wait_s = min(2.0, max(0.25, 20.0 - (deps.time_now() - last_keepalive)))
                wake = subscription.get(timeout=wait_s)
                if wake is None:
                    needs_durable_fetch = True
                else:
                    saw_durable = False
                    while wake is not None:
                        ev_type = str(wake.get("type") or "")
                        if ev_type in ("partial_text", "partial_end"):
                            if not emit_live_partial_event(wake):
                                return
                        else:
                            saw_durable = True
                        wake = subscription.get(timeout=0)
                    needs_durable_fetch = saw_durable
            else:
                deps.sleep(0.25)
                needs_durable_fetch = True
            if deps.time_now() - last_keepalive >= 20.0:
                if not deps.sse_write_json_event(wfile, "keepalive", {}, stats_key="v2_keepalive"):
                    return
                last_keepalive = deps.time_now()
        _ = deps.sse_write_json_event(wfile, "done", {})
    except (BrokenPipeError, ConnectionResetError):
        return
    finally:
        if subscription is not None:
            subscription.close()


def _serve_ambient_v2_once(
    deps: EventsV2Deps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    session_key: str,
    since_seq: int,
    client_generation: int,
    inline_raw: bool,
    last_seq_now: int,
    log: object,
) -> None:
    if last_seq_now == 0 and getattr(handler, "_v2_resolved_transcript_path", None) is not None:
        active_ingestor = deps.ensure_session_log_ingestor()
        if active_ingestor is not None:
            _ = active_ingestor.drain_now(session_key)
    try:
        limit = max(1, min(deps.page_max_rows, int((q.get("limit") or ("200",))[0])))
    except ValueError:
        deps.send_error(handler, 400, "limit must be int")
        return
    read_page = cast(
        Callable[..., tuple[int, list[Mapping[str, object]], int, int, bool]],
        getattr(log, "read_history_page_bounded"),
    )
    page_gen, rows, page_last_seq, source_bytes, source_limited = read_page(
        session_key, since_seq=max(0, since_seq), limit=limit,
        source_byte_limit=deps.source_read_max_bytes, include_raw=inline_raw,
    )
    if client_generation and client_generation != page_gen:
        deps.reply_error(
            handler, 409, "log_generation_mismatch",
            "The session log changed. Restart history from sequence zero.",
            extra={
                "generation": page_gen, "client_generation": client_generation,
                "last_seq": page_last_seq, "reset_required": True,
            },
        )
        return
    detector = deps.ensure_session_loop_detector()
    if detector is not None and rows:
        rows = detector.annotate_events_with_error_repeats(session_key, page_gen, rows)
    wire_rows = [session_event_v2_wire_row(deps, session_key, row, inline_raw=inline_raw) for row in rows]
    encoded_rows = [json.dumps(wr, separators=(",", ":")).encode("utf-8") for wr in wire_rows]

    def encode_page(first_seq_val: object, has_more_val: bool, limited_val: bool, events_blob: bytes) -> bytes:
        shell = json.dumps({
            "schema_version": deps.schema_version, "session_key": session_key, "events": [],
            "last_seq": page_last_seq, "generation": page_gen, "first_seq": first_seq_val,
            "has_more_before": has_more_val, "page_limited_by_bytes": limited_val,
            "page_limited_by_source_bytes": source_limited, "source_bytes": source_bytes,
        }, separators=(",", ":")).encode("utf-8")
        head, sep, tail = shell.partition(b'"events":[]')
        if not sep:
            raise RuntimeError("unexpected v2 page envelope")
        return head + b'"events":[' + events_blob + b"]" + tail

    page_limited_by_bytes = False
    if encoded_rows:
        max_shell_bytes = len(encode_page(wire_rows[0]["seq"], True, True, b"")) + 32
        events_budget = max(1, deps.page_max_bytes - max_shell_bytes)
        start_idx = len(encoded_rows) - 1
        cumulative = len(encoded_rows[start_idx])
        for idx in range(len(encoded_rows) - 2, -1, -1):
            addition = 1 + len(encoded_rows[idx])
            if cumulative + addition > events_budget:
                page_limited_by_bytes = True
                break
            cumulative += addition
            start_idx = idx
        if start_idx > 0:
            wire_rows = wire_rows[start_idx:]
            encoded_rows = encoded_rows[start_idx:]

    first_seq_out = wire_rows[0]["seq"] if wire_rows else None
    has_more_out = bool(wire_rows and _int_or(first_seq_out) > 1)
    body = encode_page(first_seq_out, has_more_out, page_limited_by_bytes, b",".join(encoded_rows))
    while len(body) > deps.page_max_bytes and len(wire_rows) > 1:
        wire_rows = wire_rows[1:]
        encoded_rows = encoded_rows[1:]
        first_seq_out = wire_rows[0]["seq"]
        body = encode_page(first_seq_out, _int_or(first_seq_out) > 1, True, b",".join(encoded_rows))
    deps.write_json_bytes(handler, 200, body)


def handle_session_events_v2(
    deps: EventsV2Deps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    managed_handler_fn: Callable[[Mapping[str, Sequence[str]], str], None] | None = None,
) -> None:
    raw_session = (q.get("session") or ("",))[0]
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    managed_session_key = deps.qualified_session_id(provider, native_id) if native_id else ""
    managed_store = deps.ensure_managed_store()
    if managed_store is not None and managed_session_key and managed_store.get(managed_session_key) is not None:
        if managed_handler_fn is not None:
            managed_handler_fn(q, managed_session_key)
        else:
            handle_managed_session_events_v2(deps, handler, q, managed_session_key)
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
    provider, resolved_native_id, session_key = resolved
    if provider == "omp" and deps.ensure_omp_live_watched is not None:
        with suppress(Exception):
            deps.ensure_omp_live_watched(session_key, resolved_native_id)
    log = deps.ensure_session_event_log()
    if log is None or deps.session_event_hub is None:
        deps.send_error(handler, 503, "session event log unavailable")
        return
    try:
        since_seq = int((q.get("since_seq") or ("0",))[0])
    except ValueError:
        deps.send_error(handler, 400, "since_seq must be int")
        return
    try:
        client_generation = max(0, int((q.get("generation") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "generation must be int")
        return
    inline_raw = (q.get("raw") or ("1",))[0] != "0"
    server_generation = log.get_generation(session_key)
    last_seq_now = log.last_seq(session_key)
    auth = cast(object, getattr(handler, "pairling_auth", None))
    device_id = _text(getattr(auth, "device_id", "")) or "local"

    if _maybe_advance_mark_seen(
        deps, handler, q, session_key=session_key, device_id=device_id,
        client_generation=client_generation, server_generation=server_generation,
        last_seq_now=last_seq_now, log=log,
    ):
        return
    if (q.get("once") or ("0",))[0] in {"1", "true"}:
        _serve_ambient_v2_once(
            deps, handler, q, session_key=session_key, since_seq=since_seq,
            client_generation=client_generation, inline_raw=inline_raw,
            last_seq_now=last_seq_now, log=log,
        )
        return

    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(object, getattr(handler, "wfile"))
    deadline = deps.time_now() + 600.0
    last_keepalive = deps.time_now()
    last_ingest_resolve_at = deps.time_now()
    cursor = max(0, since_seq)
    subscription = deps.session_event_hub.subscribe(f"log:{session_key}")

    def emit_ingest_state(event: Mapping[str, object]) -> bool:
        nonlocal last_keepalive
        ev_type = str(event.get("type") or "")
        if ev_type == "log_ingest_error":
            ok = deps.sse_write_json_event(wfile, "error", {
                "code": str(event.get("code") or "transcript_ingest_failed"),
                "message": str(event.get("message") or "Transcript ingestion failed."),
                "error_type": event.get("error_type"),
                "retryable": event.get("retryable") is not False,
                "session_key": session_key, "generation": event.get("generation"),
            }, stats_key="v2_ingest_error")
        elif ev_type == "log_ingest_recovered":
            ok = deps.sse_write_json_event(wfile, "ingest_recovered", {
                "code": str(event.get("code") or "transcript_ingest_recovered"),
                "session_key": session_key, "generation": event.get("generation"),
            }, stats_key="v2_ingest_recovered")
        elif ev_type in ("partial_text", "partial_end"):
            raw_payload = event.get("payload")
            if not isinstance(raw_payload, Mapping):
                return True
            ok = deps.sse_write_json_event(
                wfile,
                ev_type,
                raw_payload,
                max_bytes=deps.sse_transcript_max_event_bytes,
                stats_key=f"v2_{ev_type}",
            )
        else:
            return True
        if ok:
            last_keepalive = deps.time_now()
        return ok

    try:
        hello_extra = deps.v2_hello_read_state_fields(
            device_id, session_key, server_generation, last_seq_now,
        )
        if not deps.sse_write_json_event(wfile, "hello", {
            "schema_versions": [deps.schema_version], "session_key": session_key,
            "since_seq": cursor, "last_seq": last_seq_now, "generation": server_generation,
            "client_generation": client_generation, "stream": "session-events-v2", **hello_extra,
        }, stats_key="v2_hello"):
            return
        active_ingestor = deps.ensure_session_log_ingestor()
        cur_err = active_ingestor.current_error(session_key) if active_ingestor is not None else None
        if cur_err is not None and not emit_ingest_state(cur_err):
            return
        reset_reason = (
            "generation_mismatch" if client_generation != server_generation
            else ("cursor_ahead" if cursor > last_seq_now else None)
        )
        if reset_reason is not None:
            if not deps.sse_write_json_event(wfile, "log_reset", {
                "reason": reset_reason, "generation": server_generation,
                "client_generation": client_generation, "requested_since_seq": cursor,
                "last_seq": last_seq_now, "replay_since_seq": 0,
            }, stats_key="v2_log_reset"):
                return
            cursor = 0
        cursor, backlog_gap = deps.bounded_session_event_cursor(cursor, last_seq_now)
        if backlog_gap is not None:
            if not deps.sse_write_json_event(wfile, "backlog_gap", {
                **backlog_gap, "generation": server_generation,
            }, stats_key="v2_backlog_gap"):
                return
        sent_initial_partials = False
        needs_durable_read = True
        while deps.time_now() < deadline:
            if not deps.stream_authorization_is_current(handler) or bool(getattr(wfile, "closed", False)):
                return
            now = deps.time_now()
            bound_path = cast(object, getattr(handler, "_v2_resolved_transcript_path", None))
            path_exists = False
            if isinstance(bound_path, Path):
                with suppress(OSError):
                    path_exists = bound_path.is_file()
            resolve_interval = (
                0.5 if not path_exists else (30.0 if provider in {"omp", "antigravity"} else 1.9)
            )
            if now - last_ingest_resolve_at >= resolve_interval:
                last_ingest_resolve_at = now
                with suppress(Exception):
                    _ = deps.v2_session_key_and_ensure(handler, raw_session)
                needs_durable_read = True
            if needs_durable_read:
                cur_gen, rows, cur_last_seq, _, _ = log.read_with_generation_bounded(
                    session_key, since_seq=cursor, limit=200,
                    source_byte_limit=deps.source_read_max_bytes, include_raw=inline_raw,
                )
                if cur_gen != server_generation:
                    prev_gen = server_generation
                    server_generation = cur_gen
                    last_seq_now = cur_last_seq
                    if not deps.sse_write_json_event(wfile, "log_reset", {
                        "reason": "generation_changed", "generation": server_generation,
                        "client_generation": prev_gen, "requested_since_seq": cursor,
                        "last_seq": last_seq_now, "replay_since_seq": 0,
                    }, stats_key="v2_log_reset"):
                        return
                    cursor = 0
                    sent_initial_partials = False
                    continue
                if cursor > cur_last_seq:
                    if not deps.sse_write_json_event(wfile, "log_reset", {
                        "reason": "cursor_ahead", "generation": cur_gen,
                        "client_generation": server_generation, "requested_since_seq": cursor,
                        "last_seq": cur_last_seq, "replay_since_seq": 0,
                    }, stats_key="v2_log_reset"):
                        return
                    cursor = 0
                    sent_initial_partials = False
                    continue
                bounded_cursor, backlog_gap = deps.bounded_session_event_cursor(cursor, cur_last_seq)
                if backlog_gap is not None:
                    if not deps.sse_write_json_event(wfile, "backlog_gap", {
                        **backlog_gap, "generation": cur_gen,
                    }, stats_key="v2_backlog_gap"):
                        return
                    cursor = bounded_cursor
                    continue
                detector = deps.ensure_session_loop_detector()
                if detector is not None and rows:
                    rows = detector.annotate_events_with_error_repeats(session_key, cur_gen, rows)
                for row in rows:
                    cursor = _int_or(row.get("seq"))
                    if not deps.sse_write_json_event(
                        wfile, "session_event",
                        session_event_v2_wire_row(deps, session_key, row, inline_raw=inline_raw),
                        max_bytes=deps.sse_transcript_max_event_bytes, stats_key="v2_session_event",
                    ):
                        return
                    last_keepalive = deps.time_now()
                if rows:
                    continue
                if not sent_initial_partials:
                    sent_initial_partials = True
                    snap_fn = getattr(deps.live_partials, "snapshot_frames", None)
                    if callable(snap_fn):
                        for snap in cast(Sequence[Mapping[str, object]], snap_fn(session_key)):
                            if not deps.sse_write_json_event(
                                wfile, "partial_text", snap,
                                max_bytes=deps.sse_transcript_max_event_bytes,
                                stats_key="v2_partial_text",
                            ):
                                return
                            last_keepalive = deps.time_now()
            wake = subscription.get(timeout=2.0 if path_exists else 0.5)
            if wake is None:
                needs_durable_read = True
            else:
                saw_non_partial = False
                while wake is not None:
                    wake_type = str(wake.get("type") or "")
                    if wake_type not in ("partial_text", "partial_end"):
                        saw_non_partial = True
                    if not emit_ingest_state(wake):
                        return
                    wake = subscription.get(timeout=0)
                needs_durable_read = saw_non_partial
            if deps.time_now() - last_keepalive >= 20.0:
                if not deps.sse_write_json_event(wfile, "keepalive", {}, stats_key="v2_keepalive"):
                    return
                last_keepalive = deps.time_now()
        _ = deps.sse_write_json_event(wfile, "done", {})
    except (BrokenPipeError, ConnectionResetError):
        return
    finally:
        subscription.close()
