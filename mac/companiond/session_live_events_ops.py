"""Ambient /session-live-events SSE stream handler."""

from __future__ import annotations

from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from typing import TypedDict, cast


class _TranscriptTailPayload(TypedDict, total=False):
    next_since: int
    total_bytes: int
    ndjson: str
    reset: bool
    log_generation: int | None

import sse_stream as _sse_stream
from daemon_types import ProviderId
from session_live_tails import (
    LiveEventsDeps,
    handle_managed_session_live_events,
    live_event_envelope,
    live_terminal_tail,
    live_transcript_tail,
)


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


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


def _live_watch_topics(deps: LiveEventsDeps, identities: set[str]) -> set[str]:
    topics = {deps.broker_global_topic}
    for identity in identities:
        id_provider, id_native_id = deps.parse_agent_session_ref(identity)
        topics.update({
            f"terminal:{identity}", f"transcript:{identity}", f"turn:{identity}",
            f"turn:{id_provider}:{id_native_id}",
            f"approvals:{id_provider}:{id_native_id}",
            f"approvals:{id_provider}:{identity}", f"btw:{identity}",
            f"receipts:{identity}",
        })
    return topics


def _try_attach_transcript_watch(
    deps: LiveEventsDeps,
    handler: object,
    provider: str,
    native_id: str,
    session_id: str,
    transcript_topic: str,
) -> object:
    watcher = deps.ensure_session_file_watcher()
    if watcher is None:
        return None
    try:
        transcript_path = deps.resolve_session_transcript_path(handler, provider, native_id, session_id)
    except Exception:  # allow-swallow: unresolved transcript path will be retried on next tick
        return None
    if transcript_path is None:
        return None
    watch_handle = watcher.watch(transcript_path, transcript_topic)
    deps.publish_session_event(transcript_topic, {
        "type": "transcript_resolved", "path": str(transcript_path),
    })
    return watch_handle


type _PendingInput = MutableMapping[str, object] | None
type _SyncPendingFn = Callable[
    [object, Mapping[str, object] | None, _PendingInput, Callable[..., bool]],
    tuple[bool, _PendingInput],
]


def _step_pending_input(
    slot_result: object, last_truth: Mapping[str, object] | None,
    last_pending_input: _PendingInput, emit: Callable[..., bool], *,
    _session_live_pending_input: Callable[[Mapping[str, object]], _PendingInput],
    sync_fn: _SyncPendingFn | None,
) -> tuple[bool, _PendingInput]:
    if sync_fn is not None:
        return sync_fn(slot_result, last_truth, last_pending_input, emit)
    if slot_result is not None and last_truth is not None:
        current_pending = _session_live_pending_input(last_truth)
        if current_pending != last_pending_input:
            ok = (
                emit("pending_input", current_pending)
                if current_pending is not None
                else emit("pending_input_cleared", {
                    "reason": "no_longer_pending",
                    "detection": (last_pending_input or {}).get("detection"),
                })
            )
            return (True, current_pending) if ok else (False, last_pending_input)
    return True, last_pending_input


type _SyncApprovalFn = Callable[
    [bool, float, float, _PendingInput, str, str, Callable[..., bool]],
    tuple[bool, float, _PendingInput],
]


def _step_approval(
    want_approval: bool, now: float, last_approval_check: float, last_approval: _PendingInput,
    provider: str, native_id: str, emit: Callable[..., bool], *,
    approval_fn: Callable[[str, str], _PendingInput], sync_fn: _SyncApprovalFn | None,
) -> tuple[bool, float, _PendingInput]:
    if sync_fn is not None:
        return sync_fn(want_approval, now, last_approval_check, last_approval, provider, native_id, emit)
    if want_approval or now - last_approval_check >= 5.0:
        last_approval_check = now
        try:
            current_approval = approval_fn(provider, native_id)
        except Exception:  # allow-swallow: transient approval store error keeps prior state
            current_approval = last_approval
        if current_approval != last_approval:
            ok = (
                emit("approval_request", current_approval, source="pending-approvals")
                if current_approval is not None
                else emit(
                    "approval_request_cleared",
                    {"request_nonce": (last_approval or {}).get("request_nonce")},
                    source="pending-approvals",
                )
            )
            return (True, last_approval_check, current_approval) if ok else (False, last_approval_check, last_approval)
    return True, last_approval_check, last_approval


def handle_session_live_events(
    deps: LiveEventsDeps, handler: object, q: Mapping[str, Sequence[str]], *,
    transcript_tail_fn: Callable[[str, str, str, int], Mapping[str, object] | None] | None = None,
    terminal_tail_fn: Callable[..., Mapping[str, object] | None] | None = None,
    managed_live_fn: Callable[..., None] | None = None,
    sync_pending_input_fn: _SyncPendingFn | None = None,
    sync_approval_fn: _SyncApprovalFn | None = None,
) -> None:
    raw_session = (q.get("session") or ("",))[0]
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        deps.send_error(handler, 400, "session required")
        return
    session_id = deps.qualified_session_id(provider, native_id)
    managed_store = deps.ensure_managed_store()
    if managed_store is not None and managed_store.get(session_id) is not None:
        if managed_live_fn is not None:
            managed_live_fn(q, session_id=session_id, provider=provider, native_id=native_id)
        else:
            handle_managed_session_live_events(deps, handler, q, session_id=session_id, provider=provider, native_id=native_id)
        return
    if provider not in deps.supported_transcript_providers:
        deps.send_unsupported_provider(handler, provider, "session_transcript", status=422)
        return

    expected_source_revision = deps.expected_source_revision_for_request(handler, q)
    terminal_offset = _int_or((q.get("since_terminal") or ("0",))[0])
    transcript_offset = _int_or((q.get("since_transcript") or ("0",))[0])
    receipt_seq = _int_or((q.get("client_event_seq") or ("0",))[0])

    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(object, getattr(handler, "wfile"))

    _session_live_pending_input = deps.session_live_pending_input

    def read_transcript_tail(p: str, nid: str, raw: str, off: int) -> Mapping[str, object] | None:
        if transcript_tail_fn is not None:
            return transcript_tail_fn(p, nid, raw, off)
        return live_transcript_tail(deps, handler, p, nid, raw, off)

    def read_terminal_tail(
        raw: str, off: int, *, broker_hint: object = None, first_pass: bool = False,
    ) -> Mapping[str, object] | None:
        if terminal_tail_fn is not None:
            return terminal_tail_fn(raw, off, broker_hint=broker_hint, first_pass=first_pass)
        return live_terminal_tail(deps, handler, raw, off, broker_hint=broker_hint, first_pass=first_pass)

    event_seq = 0
    last_truth_hash = ""
    last_semantic_truth_digest = ""
    last_truth_emit_at = 0.0
    last_emitted_turn_key: tuple[object, ...] | None = None
    last_raw_turn_key: tuple[object, ...] | None = None
    last_truth: Mapping[str, object] | None = None
    last_pending_input: _PendingInput = None
    last_approval: _PendingInput = None
    last_approval_check = 0.0
    last_transcript_check = 0.0
    omp_session_path = ""
    if provider == "omp":
        try:
            omp_session_path = deps.omp_session_file_path(
                deps.agent_registry_resolve_native_alias(provider, native_id),
            )
        except Exception:  # allow-swallow: omp file path probe failure retried periodically
            omp_session_path = ""
    omp_turn_key: tuple[object, ...] | None = None
    last_freshness_at = 0.0
    last_keepalive = deps.time_now()
    last_truth_error_message = ""
    last_truth_recovery_seq = 0
    terminal_line_buffer = ""
    latest_broker_raw_offset = 0
    last_terminal_activity_emit = 0.0
    deadline = deps.time_now() + 600.0

    truth_slot, truth_worker_key = deps.acquire_shared_truth_worker(
        handler, session_id, expected_source_revision,
    )

    def emit(event_type: str, payload: Mapping[str, object], *, source: str = "session-live-events") -> bool:
        nonlocal event_seq, last_keepalive
        event_seq += 1
        envelope = live_event_envelope(
            deps,
            event_seq=event_seq,
            event_type=event_type,
            session_id=session_id,
            provider=provider,
            native_id=native_id,
            payload=payload,
            truth=last_truth,
            source=source,
            terminal_offset=terminal_offset,
            transcript_offset=transcript_offset,
            log_generation=payload.get("log_generation") if event_type == "transcript_entries" else None,
        )
        max_bytes = (
            deps.sse_transcript_max_event_bytes
            if event_type == "transcript_entries"
            else deps.sse_max_event_bytes
        )
        ok = deps.sse_write_json_event(wfile, event_type, envelope, max_bytes=max_bytes, stats_key=event_type)
        if ok:
            last_keepalive = deps.time_now()
        return ok

    merged_events = None
    transcript_watch: object = None
    try:
        if not deps.stream_authorization_is_current(handler):
            return
        if not emit("hello", {
            "session_id": session_id,
            "since_terminal": max(0, terminal_offset),
            "since_transcript": max(0, transcript_offset),
            "client_event_seq": max(0, receipt_seq),
            "stream": "session-live-events",
        }):
            return

        identity_keys = deps.session_event_identity_keys(handler, session_id)
        canonical_native_id = deps.agent_registry_resolve_native_alias(provider, native_id)
        canonical_session_id = deps.qualified_session_id(provider, canonical_native_id)
        identity_keys.add(canonical_session_id)
        transcript_topic = f"transcript:{canonical_session_id}"

        last_terminal_push_at = 0.0
        last_terminal_check = 0.0
        last_receipt_check = 0.0
        last_watch_retry = 0.0
        btw_watch_state: MutableMapping[str, object] = {}
        broker_hint: object = None
        broker_hint_at = -10.0
        terminal_silent_streak = 0
        terminal_first_pass = True
        send_terminal_lines = (q.get("terminal_lines") or ("1",))[0] != "0"
        send_transcript_entries = (q.get("transcript_entries") or ("1",))[0] != "0"
        send_terminal_chunks = (q.get("terminal_chunks") or ("1",))[0] != "0"
        send_freshness = (q.get("freshness") or ("1",))[0] != "0"
        coalesce_control_proof = (q.get("coalesce_control_proof") or ("0",))[0] in {"1", "true"}
        if deps.session_event_hub is not None:
            _ = deps.ensure_broker_output_listener()
            merged_events = deps.session_event_hub.subscribe_many(
                sorted(_live_watch_topics(deps, identity_keys)),
            )
            if send_transcript_entries:
                transcript_watch = _try_attach_transcript_watch(
                    deps, handler, provider, native_id, session_id, transcript_topic,
                )

        while deps.time_now() < deadline:
            if not deps.stream_authorization_is_current(handler):
                return
            want_terminal = want_transcript = want_receipts = want_approval = want_btw = False
            if merged_events is not None:
                wait_timeout = (
                    0.12
                    if btw_watch_state.get("has_running")
                    else deps.session_live_event_wait_timeout(terminal_silent_streak)
                )
                wake = merged_events.get(timeout=wait_timeout)
                while wake is not None:
                    wake_kind = str(wake.get("type") or "")
                    if wake_kind == "broker_output":
                        want_terminal = True
                        last_terminal_push_at = deps.time_now()
                        raw_off = _int_or(wake.get("raw_offset"))
                        if raw_off > latest_broker_raw_offset:
                            latest_broker_raw_offset = raw_off
                    elif wake_kind in ("file_changed", "file_rotated"):
                        want_transcript = True
                    elif wake_kind == "receipt_appended":
                        want_receipts = True
                    elif wake_kind == "approval_changed":
                        want_approval = True
                    elif wake_kind == "btw_changed":
                        want_btw = True
                    elif wake_kind == "session_identity_linked":
                        want_terminal = want_transcript = want_receipts = want_approval = want_btw = True
                        broker_hint_at = -10.0
                    else:
                        want_terminal = want_transcript = want_receipts = want_approval = want_btw = True
                    wake = merged_events.get(timeout=0)
            else:
                deps.sleep(0.25)
                want_terminal = want_transcript = want_receipts = want_approval = want_btw = True
            now = deps.time_now()

            if (
                send_transcript_entries
                and merged_events is not None
                and transcript_watch is None
                and now - last_watch_retry >= 1.0
            ):
                last_watch_retry = now
                transcript_watch = _try_attach_transcript_watch(
                    deps, handler, provider, native_id, session_id, transcript_topic,
                )
                if transcript_watch is not None:
                    want_transcript = True

            slot_result = truth_slot.get("result")
            slot_error = truth_slot.get("error")
            if isinstance(slot_error, tuple):
                err_tup = cast(tuple[object, ...], slot_error)
                if len(err_tup) == 2:
                    reason, message = err_tup[0], str(err_tup[1])
                    if truth_slot.get("fatal"):
                        _ = emit("error", {"reason": reason, "message": message})
                        return
                    if message != last_truth_error_message:
                        last_truth_error_message = message
                        if not emit("error", {"reason": reason, "message": message}):
                            return
            if isinstance(slot_result, tuple):
                res_tup = cast(tuple[object, ...], slot_result)
                if len(res_tup) == 3:
                    truth = cast(Mapping[str, object], res_tup[0])
                    slim_truth = cast(Mapping[str, object], res_tup[1])
                    digest = str(res_tup[2])
                    last_truth = truth
                    recovery_seq = _int_or(truth_slot.get("recovery_seq"))
                    force_recovered_truth = recovery_seq > last_truth_recovery_seq
                    if force_recovered_truth:
                        last_truth_recovery_seq = recovery_seq
                        last_truth_error_message = ""
                    if digest != last_truth_hash or force_recovered_truth:
                        should_emit_truth = True
                        semantic_digest = ""
                        if coalesce_control_proof:
                            semantic_digest = deps.session_runtime_truth_semantic_digest(slim_truth)
                            should_emit_truth = (
                                semantic_digest != last_semantic_truth_digest
                                or force_recovered_truth
                                or last_truth_emit_at == 0.0
                                or now - last_truth_emit_at >= 2.0
                            )
                        if should_emit_truth:
                            last_truth_hash = digest
                            if coalesce_control_proof:
                                last_semantic_truth_digest = semantic_digest
                                last_truth_emit_at = now
                            if not emit("truth", slim_truth, source="session-runtime-truth"):
                                return
                            for ev_type, ev_payload, ev_source in deps.session_live_truth_events(truth, slim_truth)[1:]:
                                if ev_type == "turn_state":
                                    raw_turn_key = (
                                        ev_payload.get("state"), ev_payload.get("tool"),
                                        ev_payload.get("observed_at"),
                                    )
                                    if omp_session_path and (
                                        last_emitted_turn_key is None or raw_turn_key != last_raw_turn_key
                                    ):
                                        last_raw_turn_key = raw_turn_key
                                        ev_payload = deps.turn_truth_for_session(handler, provider, native_id)
                                    else:
                                        last_raw_turn_key = raw_turn_key
                                    emitted_turn_key = (
                                        ev_payload.get("state"), ev_payload.get("tool"),
                                        ev_payload.get("observed_at"),
                                    )
                                    if emitted_turn_key == last_emitted_turn_key:
                                        continue
                                    last_emitted_turn_key = emitted_turn_key
                                if not emit(ev_type, ev_payload, source=ev_source):
                                    return

            keep_open, last_pending_input = _step_pending_input(
                cast(object, slot_result), last_truth, last_pending_input, emit,
                _session_live_pending_input=_session_live_pending_input,
                sync_fn=sync_pending_input_fn,
            )
            if not keep_open:
                return

            keep_open, last_approval_check, last_approval = _step_approval(
                want_approval, now, last_approval_check, last_approval, provider, native_id, emit,
                approval_fn=deps.session_live_pending_approval, sync_fn=sync_approval_fn,
            )
            if not keep_open:
                return

            if want_receipts or now - last_receipt_check >= 2.0:
                last_receipt_check = now
                try:
                    receipt_events = deps.session_live_control_receipts_since(
                        session_id, receipt_seq, identity_keys=identity_keys,
                    )
                except Exception as exc:
                    receipt_events = []
                    deps.log_message(
                        handler, "session-live control receipts failed for %s: %s",
                        session_id, str(exc)[:200],
                    )
                for receipt_event in receipt_events:
                    receipt_seq = max(receipt_seq, _int_or(receipt_event.get("receipt_seq")))
                    if not emit("control_receipt", receipt_event, source="control-receipts"):
                        return

            if now - broker_hint_at >= 5.0:
                broker_hint_at = now
                try:
                    broker_hint = deps.broker_session_for(handler, session_id) or ""
                except Exception:  # allow-swallow: broker lookup miss clears hint until next refresh
                    broker_hint = ""
                if provider == "omp":
                    try:
                        omp_session_path = deps.omp_session_file_path(
                            deps.agent_registry_resolve_native_alias(provider, native_id),
                        )
                    except Exception:  # allow-swallow: omp path resolution failure retried later
                        omp_session_path = ""
                if deps.session_event_hub is not None:
                    refreshed_ids = deps.session_event_identity_keys(handler, session_id)
                    if refreshed_ids != identity_keys:
                        identity_keys = refreshed_ids
                        if merged_events is not None:
                            merged_events.close()
                        merged_events = deps.session_event_hub.subscribe_many(
                            sorted(_live_watch_topics(deps, identity_keys)),
                        )

            silent_fallback_interval = 0.25 if terminal_silent_streak < 3 else 1.0
            if not send_terminal_chunks:
                if latest_broker_raw_offset > terminal_offset:
                    terminal_silent_streak = 0
                    if now - last_terminal_activity_emit >= 1.0:
                        terminal_offset = latest_broker_raw_offset
                        last_terminal_activity_emit = now
                        if not emit("terminal_chunk", {
                            "text": "", "next_since": terminal_offset,
                            "total_bytes": terminal_offset, "raw_byte_count": 1,
                            "backend": "broker_vt",
                        }, source="broker_vt"):
                            return
                else:
                    terminal_silent_streak += 1
            elif want_terminal or (
                now - last_terminal_push_at >= 0.5
                and now - last_terminal_check >= silent_fallback_interval
            ):
                last_terminal_check = now
                saw_terminal_data = False
                for _ in range(8):
                    try:
                        terminal_payload = read_terminal_tail(
                            session_id, terminal_offset,
                            broker_hint=broker_hint, first_pass=terminal_first_pass,
                        )
                    except Exception as exc:
                        terminal_payload = None
                        deps.log_message(handler, "session-live terminal tail failed for %s: %s", session_id, str(exc)[:200])
                    if terminal_payload is None:
                        break
                    saw_terminal_data = True
                    if terminal_payload.get("text"):
                        terminal_first_pass = False
                    terminal_offset = (
                        max(0, _int_or(terminal_payload.get("next_since")))
                        if terminal_payload.get("reset")
                        else _int_or(terminal_payload.get("next_since"), terminal_offset)
                    )
                    term_source = str(terminal_payload.get("backend") or "terminal")
                    if not emit("terminal_chunk", terminal_payload, source=term_source):
                        return
                    if send_terminal_lines:
                        terminal_line_buffer, display_lines = deps.terminal_display_lines(
                            terminal_line_buffer, terminal_payload,
                        )
                        for line in display_lines:
                            if not emit(
                                "terminal_line",
                                {"text": line, "line_id": f"{session_id}:{terminal_offset}:{event_seq}", "terminal_offset": terminal_offset},
                                source=term_source,
                            ):
                                return
                    if terminal_payload.get("reset") and not terminal_payload.get("text"):
                        break
                terminal_silent_streak = 0 if saw_terminal_data else terminal_silent_streak + 1

            if want_transcript or now - last_transcript_check >= 1.0:
                last_transcript_check = now
                if send_transcript_entries:
                    raw_transcript_payload = read_transcript_tail(provider, native_id, session_id, transcript_offset)
                    if raw_transcript_payload is not None:
                        transcript_payload = cast(_TranscriptTailPayload, raw_transcript_payload)
                        transcript_offset = int(transcript_payload.get("next_since") or 0)
                        if not emit("transcript_entries", raw_transcript_payload, source="transcript"):
                            return
                turn_payload_override: dict[str, object] | None = None
                match ProviderId.parse(provider):
                    case ProviderId.OMP:
                        turn_key: tuple[object, ...] | None = deps.omp_session_file_turn_key(omp_session_path)
                    case ProviderId.ANTIGRAVITY:
                        turn_payload_override = deps.turn_truth_for_session(handler, provider, native_id)
                        turn_key = (turn_payload_override.get("state"), turn_payload_override.get("observed_at"))
                    case ProviderId.CLAUDE | ProviderId.CODEX | None:
                        turn_key = None
                if turn_key is not None and turn_key != omp_turn_key:
                    omp_turn_key = turn_key
                    turn_payload = turn_payload_override or deps.turn_truth_for_session(handler, provider, native_id)
                    emitted_turn_key = (turn_payload.get("state"), turn_payload.get("tool"), turn_payload.get("observed_at"))
                    if emitted_turn_key != last_emitted_turn_key:
                        last_emitted_turn_key = emitted_turn_key
                        if not emit("turn_state", turn_payload, source="turn-state"):
                            return

            if not deps.drain_session_btw_live_events(
                handler=handler, provider=provider, native_id=native_id, session_id=session_id,
                state=btw_watch_state, emit_fn=emit, force=want_btw,
            ):
                return

            if send_freshness and now - last_freshness_at >= 1.0:
                truth_checked_at = last_truth.get("checked_at") if last_truth is not None else None
                raw_tr = last_truth.get("transcript") if last_truth is not None else None
                transcript_state = cast(Mapping[str, object], raw_tr).get("state") if isinstance(raw_tr, Mapping) else None
                if not emit("freshness", {
                    "terminal_offset": terminal_offset, "transcript_offset": transcript_offset,
                    "receipt_seq": receipt_seq, "truth_age_seconds": max(0.0, now - _float_or(truth_checked_at, now)),
                    "transcript_state": transcript_state,
                }):
                    return
                last_freshness_at = now

            if now - last_keepalive >= 20.0:
                if not emit("keepalive", {}):
                    return

        _ = emit("done", {})
    except (BrokenPipeError, ConnectionResetError):
        return
    except Exception as exc:
        with suppress(Exception):
            _ = deps.sse_write_json_event(
                wfile, "error", {"reason": "session_live_events_unavailable", "message": str(exc)[:200]},
                max_bytes=deps.sse_max_event_bytes,
            )
    finally:
        deps.release_shared_truth_worker(truth_worker_key)
        with suppress(Exception):
            if merged_events is not None:
                merged_events.close()
        with suppress(Exception):
            close_fn = cast(Callable[[], None] | None, getattr(transcript_watch, "close", None))
            if callable(close_fn):
                close_fn()
