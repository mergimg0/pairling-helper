"""Typed /terminal-input streaming execution for broker PTY and Terminal.app."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from contextlib import nullcontext

import terminal_input_ops as _terminal_input_ops
from daemon_infra import coerce_float, coerce_int
from terminal_input_lease import (
    InputContext,
    TerminalInputExecDeps,
    as_lock,
    as_map,
    execute_enter,
    execute_exit,
    text,
)

type _Row = MutableMapping[str, object]


def _execute_terminal_app_input(
    ctx: InputContext,
    *,
    state: Mapping[str, object],
    terminal_identity: Mapping[str, object],
    decoded: bytes,
    generation: int,
    input_epoch: str,
    input_sequence: int,
) -> None:
    deps = ctx.deps
    try:
        terminal_text = decoded.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        ctx.reject("terminal_input_requires_utf8", "Terminal.app input must be valid UTF-8 text.", 400)
        return
    terminal_segments = deps.terminal_app_type_segments(terminal_text)
    if terminal_segments is None:
        ctx.reject(
            "unsupported_terminal_input",
            "Terminal.app Type supports text, Return, Tab, Backspace, Escape, the arrow keys, and Control-C.",
            400,
        )
        return
    delivery_lock = as_lock(state.get("delivery_lock"))
    if delivery_lock is None:
        ctx.reject("type_mode_identity_changed", "The Terminal input lease is incomplete; enter type mode again.", 409)
        return

    def app_failure(
        code: str,
        message: str,
        status: int,
        *,
        receipt_state: str = "rejected",
        pty_written: bool | None = False,
        current_generation: int | None = None,
        next_sequence: int | None = None,
    ) -> None:
        ctx.send_failure(
            code,
            message,
            status,
            state=receipt_state,
            validated=True,
            pty_written=pty_written,
            backend="terminal_app",
            tty=terminal_identity["tty"],
            pid=terminal_identity["pid"],
            receipt_fields={
                "session_id": ctx.raw_session,
                "generation": current_generation,
                "input_epoch": input_epoch,
                "input_sequence": input_sequence,
                "next_sequence": next_sequence,
                "outcome_indeterminate": True if receipt_state == "indeterminate" else None,
            },
            audit_action={"type": "terminal_input", "action": "input", "backend": "terminal_app", "error": code},
        )

    with delivery_lock:
        with deps.type_mode_lock:
            current_state = deps.type_mode_sessions.get(ctx.session_key)
        if (
            not isinstance(current_state, dict)
            or current_state.get("backend") != "terminal_app"
            or current_state.get("device_id") != ctx.device_id
            or str(current_state.get("input_epoch") or "") != input_epoch
            or current_state.get("terminal_identity") != terminal_identity
        ):
            app_failure("type_mode_identity_changed", "The Terminal owner or Type lease changed; enter it again.", 409)
            return
        cur_gen = coerce_int(current_state.get("generation")) or 0
        next_seq = coerce_int(current_state.get("next_sequence")) or 1
        if current_state.get("blocked_sequence") is not None:
            app_failure(
                "action_outcome_unknown",
                "The previous Terminal input outcome is unknown. Exit Type mode before continuing.",
                409,
                receipt_state="indeterminate",
                pty_written=None,
                current_generation=cur_gen,
                next_sequence=next_seq,
            )
            return
        if generation != cur_gen:
            app_failure(
                "stale_generation",
                "The Terminal input generation changed; input was dropped.",
                409,
                current_generation=cur_gen,
                next_sequence=next_seq,
            )
            return
        if input_sequence != next_seq:
            app_failure(
                "input_sequence_gap",
                "Terminal input arrived out of order and was dropped.",
                409,
                current_generation=cur_gen,
                next_sequence=next_seq,
            )
            return
        ctx.mark_running(
            binding_id=str(current_state.get("binding_id") or ""),
            capability_generation=cur_gen,
            backend="terminal_app",
        )
        delivery = deps.type_terminal_app_segments_exact(str(terminal_identity["tty"]), terminal_segments)
        if not delivery.get("ok"):
            outcome_unknown = bool(delivery.get("outcome_indeterminate"))
            if outcome_unknown:
                with deps.type_mode_lock:
                    latest = deps.type_mode_sessions.get(ctx.session_key)
                    if latest is not None and latest is current_state:
                        latest["blocked_sequence"] = input_sequence
            app_failure(
                str(delivery.get("error_code") or "terminal_input_failed"),
                str(delivery.get("reason") or "Terminal input failed."),
                coerce_int(delivery.get("status")) or 502,
                receipt_state="indeterminate" if outcome_unknown else "failed",
                pty_written=None if outcome_unknown else False,
                current_generation=cur_gen,
                next_sequence=next_seq,
            )
            return
        next_gen = cur_gen + 1
        next_input_seq = input_sequence + 1
        with deps.type_mode_lock:
            latest = deps.type_mode_sessions.get(ctx.session_key)
            if latest is not None and latest is current_state:
                latest["last_input_at"] = ctx.now
                latest["generation"] = next_gen
                latest["next_sequence"] = next_input_seq
        deps.set_last_human_activity_at(ctx.now)
        deps.wake_terminal_stream_soon(ctx.session_key)
        ctx.send_applied(
            response_fields={
                "session_id": ctx.raw_session,
                "generation": next_gen,
                "input_epoch": input_epoch,
                "input_sequence": input_sequence,
                "next_sequence": next_input_seq,
                "deduped": False,
                "received_at": ctx.now,
            },
            audit_action={
                "type": "terminal_input",
                "action": "input",
                "backend": "terminal_app",
                "input_epoch": input_epoch,
                "input_sequence": input_sequence,
                "bytes": len(decoded),
            },
            pty_written=True,
            backend="terminal_app",
            tty=terminal_identity["tty"],
            pid=terminal_identity["pid"],
        )


def _execute_broker_input(
    ctx: InputContext,
    *,
    target: Mapping[str, object],
    state: _Row,
    recovered_state: bool,
    state_input_epoch: str,
    b64: str,
    decoded: bytes,
    generation: int,
    input_epoch: str,
    input_sequence: int,
) -> None:
    deps = ctx.deps
    broker = deps.get_pty_broker()
    if broker is None:
        ctx.reject("broker_unavailable", "PTY broker is unavailable", 503)
        return
    broker_id = str(target.get("broker_id") or "")
    broker_gen = _terminal_input_ops.strict_int(target.get("broker_generation"))
    if broker_gen is not None and deps.broker_supports_current_atomic_control():
        capability_generation = broker_gen
    else:
        control_ctx = ctx.current_atomic_context(broker_id)
        if control_ctx is None:
            with deps.type_mode_lock:
                _ = deps.type_mode_sessions.pop(ctx.session_key, None)
            ctx.reject(
                "type_mode_requires_current_broker",
                "The terminal broker changed or cannot prove atomic control; enter type mode again.",
                409,
            )
            return
        capability_generation = coerce_int(as_map(control_ctx.get("v2")).get("generation")) or 0
    ctx.mark_running(binding_id=broker_id, capability_generation=capability_generation)
    try:
        result = broker.control(
            broker_id,
            {
                "type": "input",
                "b64": b64,
                "input_epoch": input_epoch,
                "expected_generation": generation,
                "input_sequence": input_sequence,
                "device_id": str(ctx.device_id or ""),
            },
        )
    except deps.broker_outcome_unknown_error_type:
        ctx.send_failure(
            "broker_apply_outcome_unknown",
            "The broker response was lost. Pairling will retry this exact input sequence without typing it twice.",
            502,
            state="indeterminate",
            validated=True,
            pty_written=None,
            backend=target.get("source"),
            tty=target.get("tty"),
            pid=target.get("pid"),
            write_outcome="unknown",
            receipt_fields={
                "session_id": ctx.raw_session,
                "input_epoch": input_epoch,
                "input_sequence": input_sequence,
                "outcome_indeterminate": True,
            },
            body_fields={"outcome_indeterminate": True},
            audit_action={"type": "terminal_input", "action": "input", "error": "broker_apply_outcome_unknown"},
        )
        return
    except Exception as exc:  # allow-swallow: broker input failure maps to 503
        ctx.reject("broker_unavailable", str(exc)[:200], 503)
        return
    if not result.get("ok"):
        failure = _terminal_input_ops.classify_broker_input_failure(result, raw_session=ctx.raw_session)
        ctx.send_failure(
            failure.code,
            failure.message,
            failure.status,
            state=failure.receipt_state,
            validated=True,
            pty_written=failure.pty_written,
            backend=target.get("source"),
            tty=target.get("tty"),
            pid=target.get("pid") if failure.include_pid else None,
            write_outcome=failure.write_outcome,
            receipt_fields=failure.receipt_fields,
            body_fields=failure.body_fields,
            audit_action={"type": "terminal_input", "action": "input", "error": failure.code},
        )
        return
    deps.set_last_human_activity_at(ctx.now)
    next_seq_after = coerce_int(result.get("next_sequence")) or (input_sequence + 1)
    with deps.type_mode_lock:
        current_state = deps.type_mode_sessions.get(ctx.session_key)
        if isinstance(current_state, dict) and str(current_state.get("input_epoch") or "") == input_epoch:
            current_state["last_input_at"] = ctx.now
            current_state["next_sequence"] = next_seq_after
        elif recovered_state and current_state is None and state_input_epoch == input_epoch:
            if deps.reap_expired_type_mode_sessions_locked is not None:
                deps.reap_expired_type_mode_sessions_locked(ctx.now)
            deps.type_mode_sessions[ctx.session_key] = {
                **state,
                "entered_at": ctx.now,
                "last_input_at": ctx.now,
                "next_sequence": next_seq_after,
            }
    ctx.send_applied(
        response_fields={
            "session_id": ctx.raw_session,
            "generation": result.get("generation"),
            "input_epoch": input_epoch,
            "input_sequence": input_sequence,
            "next_sequence": result.get("next_sequence") or (input_sequence + 1),
            "deduped": bool(result.get("deduped")),
            "received_at": ctx.now,
        },
        audit_action={
            "type": "terminal_input",
            "action": "input",
            "input_epoch": input_epoch,
            "input_sequence": input_sequence,
            "bytes": len(decoded),
        },
        pty_written=True,
        backend=target.get("source"),
        tty=target.get("tty"),
        pid=target.get("pid"),
        deduped=bool(result.get("deduped")),
    )


def execute_terminal_input(
    *,
    payload: Mapping[str, object],
    payload_error: tuple[str, str] | None,
    raw_session: str,
    provider: str,
    native_id: str,
    action: str,
    session_key: str,
    mutation: Mapping[str, object],
    deps: TerminalInputExecDeps,
) -> None:
    ctx = InputContext(
        deps=deps,
        payload=payload,
        raw_session=raw_session,
        provider=provider,
        action=action,
        session_key=session_key,
        mutation=mutation,
        device_id=mutation["device_id"],
        client_action_id=str(mutation["client_action_id"] or ""),
        hot_input=bool(mutation.get("hot_input")),
        now=deps.time_fn(),
    )
    if payload_error is not None:
        ctx.reject(payload_error[0], payload_error[1], 400)
        return
    if ":" not in raw_session:
        ctx.reject("provider_required", "session_id must be provider-qualified", 400)
        return
    if not native_id or not deps.valid_provider_filter(provider, allow_all=False):
        ctx.reject("bad_session", "session_id must be provider-qualified", 400)
        return
    if action not in {"enter", "input", "exit"}:
        ctx.reject("bad_action", "action must be enter, input, or exit", 400)
        return
    if action == "exit":
        execute_exit(ctx)
        return

    with deps.terminal_input_fast_verify() if ctx.hot_input else nullcontext():
        target = ctx.target_or_reject()
        if target is None:
            return
        resolved_backend = _terminal_input_ops.resolve_input_backend(
            target, identity_resolver=ctx.terminal_app_identity_or_reject
        )
        if resolved_backend is None:
            return
        match resolved_backend:
            case _terminal_input_ops.BrokerTerminalBackend():
                target_backend = "pty_broker"
                terminal_identity: Mapping[str, object] | None = None
            case _terminal_input_ops.TerminalAppBackend(identity=terminal_identity):
                target_backend = "terminal_app"
            case _terminal_input_ops.UnsupportedTerminalBackend(
                code=err_code, message=err_msg, status=err_status
            ):
                ctx.reject(err_code, err_msg, err_status)
                return

    if action == "enter":
        execute_enter(
            ctx, target=target, target_backend=target_backend, terminal_identity=terminal_identity
        )
        return

    with deps.type_mode_lock:
        raw_state = deps.type_mode_sessions.get(session_key)
        expired = raw_state is not None and (
            ctx.now - (coerce_float(raw_state.get("last_input_at")) or 0.0)
            > deps.type_mode_idle_seconds
        )
        if expired:
            _ = deps.type_mode_sessions.pop(session_key, None)
            state: _Row | None = None
        else:
            state = raw_state

    if expired:
        ctx.reject("type_mode_expired", "Type mode expired after 10 idle minutes; enter it again.", 409)
        return

    recovered_state = False
    requested_input_epoch = text(payload.get("input_epoch"))
    broker = deps.get_pty_broker()
    if state is None and target_backend == "pty_broker" and broker is not None:
        try:
            broker_mode: Mapping[str, object] | None = broker.control(
                str(target["broker_id"]),
                {"type": "input_mode_status", "device_id": str(ctx.device_id or "")},
            )
        except Exception:  # allow-swallow: recovery check failure leaves type mode inactive
            broker_mode = None
        if (
            isinstance(broker_mode, dict)
            and broker_mode.get("ok") is True
            and requested_input_epoch == str(broker_mode.get("input_epoch") or "")
        ):
            state = {
                "device_id": ctx.device_id,
                "backend": "pty_broker",
                "broker_id": str(target.get("broker_id") or ""),
                "broker_pid": coerce_int(target.get("pid")) or 0,
                "entered_at": ctx.now,
                "last_input_at": ctx.now,
                "input_epoch": requested_input_epoch,
                "next_sequence": coerce_int(broker_mode.get("next_sequence")) or 1,
            }
            recovered_state = True

    if state is None:
        ctx.reject("type_mode_not_active", "Enter type mode before streaming input.", 409)
        return
    state_backend, state_input_epoch, identity_changed = _terminal_input_ops.check_type_mode_identity(
        state,
        device_id=ctx.device_id,
        target_backend=target_backend,
        target=target,
        terminal_identity=terminal_identity,
    )
    if identity_changed:
        with deps.type_mode_lock:
            _ = deps.type_mode_sessions.pop(session_key, None)
        ctx.reject(
            "type_mode_identity_changed",
            "Type mode belongs to a different phone or terminal process; enter it again.",
            409,
        )
        return
    b64 = str(payload.get("b64") or "")
    decoded, decode_err = _terminal_input_ops.decode_input_bytes(b64)
    if decode_err is not None or decoded is None:
        ctx.reject(*(decode_err or ("bad_input_encoding", "b64 must be valid base64", 400)))
        return
    generation = _terminal_input_ops.strict_int(payload.get("generation"))
    if generation is None:
        ctx.reject("bad_generation", "A current integer terminal generation is required for type input.", 400)
        return
    input_epoch = text(payload.get("input_epoch"))
    if input_epoch != state_input_epoch:
        ctx.reject("input_epoch_changed", "Type mode was replaced. Enter it again before typing.", 409)
        return
    input_sequence = _terminal_input_ops.strict_int(payload.get("input_sequence"))
    if input_sequence is None or input_sequence < 1:
        ctx.reject("bad_input_sequence", "A positive input sequence is required for type input.", 400)
        return
    if state_backend == "terminal_app" and terminal_identity is not None:
        _execute_terminal_app_input(
            ctx,
            state=state,
            terminal_identity=terminal_identity,
            decoded=decoded,
            generation=generation,
            input_epoch=input_epoch,
            input_sequence=input_sequence,
        )
        return
    _execute_broker_input(
        ctx,
        target=target,
        state=state,
        recovered_state=recovered_state,
        state_input_epoch=state_input_epoch,
        b64=b64,
        decoded=decoded,
        generation=generation,
        input_epoch=input_epoch,
        input_sequence=input_sequence,
    )
