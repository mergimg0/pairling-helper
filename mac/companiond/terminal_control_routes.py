"""Typed /terminal-control route and terminal signal/run helpers."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Protocol, cast

import terminal_input_ops as _terminal_input_ops
from daemon_infra import coerce_int

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_TTY_FULL_RE = re.compile(r"/dev/ttys[0-9]{3,}")


class _PtyBrokerLike(Protocol):
    def control(self, broker_id: str, action: Mapping[str, object]) -> Mapping[str, object]: ...


class _AutomationHelperLike(Protocol):
    def send_special_key(self, tty: str, key: str, *, timeout_ms: int) -> Mapping[str, object]: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class TerminalControlRouteDeps:
    read_body: Callable[[], bytes | None]
    send_json: Callable[..., None]
    terminal_control_target: Callable[[str], Mapping[str, object]]
    broker_surface_pair_snapshot: Callable[[str], Mapping[str, object] | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    session_mutation_receipt_scope: Callable[[object, str], str]
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None]
    store_action_receipt: Callable[..., None]
    mark_receipted_mutation_running: Callable[..., None]
    make_action_receipt: Callable[..., _Row]
    receipt_phases: Callable[..., _Row]
    receipt_attach_response: Callable[..., None]
    terminal_control_error: Callable[[str, str, int], _Row]
    terminal_control_session_id: Callable[
        [Mapping[str, object], _Query], tuple[str, Mapping[str, object] | None]
    ]
    terminal_control_normalize_action: Callable[
        [Mapping[str, object]], tuple[Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    terminal_control_audit_action: Callable[[Mapping[str, object] | None], object]
    terminal_control_surface_schema_version: Callable[
        [Mapping[str, object]], tuple[int | None, Mapping[str, object] | None]
    ]
    terminal_control_v2_availability_error: Callable[
        [Mapping[str, object]], Mapping[str, object] | None
    ]
    terminal_control_validate_screen: Callable[
        [Mapping[str, object], Mapping[str, object], Mapping[str, object]], _Row | None
    ]
    terminal_control_requires_strict_screen_proof: Callable[
        [Mapping[str, object], Mapping[str, object]], bool
    ]
    broker_atomic_control_context: Callable[..., Mapping[str, object] | None]
    broker_raw_offset: Callable[[object], int | None]
    valid_provider_filter: Callable[..., bool]
    safe_agent_native_id: Callable[[str], bool]
    provider_supports: Callable[[str, str], bool]
    inject_rate_check: Callable[..., tuple[bool, int]]
    append_terminal_control_audit: Callable[[Mapping[str, object]], None]
    verified_session_signal_target: Callable[..., tuple[Mapping[str, object] | None, int, str | None]]
    write_agent_turn_state: Callable[..., None]
    automation_helper_client: Callable[[], _AutomationHelperLike]
    send_terminal_app_text_exact: Callable[[str, str], Mapping[str, object]]
    automation_helper_failure: Callable[..., _Row]
    automation_helper_response: Callable[..., _Row]
    automation_helper_error_types: tuple[type[Exception], ...]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    set_last_human_activity_at: Callable[[float], None]
    drift_error_type: type[Exception]
    broker_outcome_unknown_error_type: type[Exception]
    time_fn: Callable[[], float]


def terminal_control_signal(
    target: Mapping[str, object],
    sig: int,
    sig_name: str,
    *,
    deps: TerminalControlRouteDeps,
) -> _Row:
    provider = str(target["provider"])
    native_id = str(target["native_id"])
    expected_pid = coerce_int(target.get("pid")) or 0
    _row, pid, verification_error = deps.verified_session_signal_target(
        provider, native_id, expected_pid=expected_pid
    )
    if verification_error == "process_identity_unverified":
        return {
            "ok": False,
            "error": f"{provider.title()} process identity changed; refresh before sending control",
            "error_code": "process_identity_unverified",
            "pid": pid or expected_pid or None,
            "status": 409,
        }
    if verification_error:
        return {"ok": False, "error": f"no {provider} pid for session", "status": 404}
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError, OSError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "pid": pid, "status": 502}
    if provider == "codex":
        deps.write_agent_turn_state("codex", native_id, "idle", event=sig_name.lower())
    return {"ok": True, "pid": pid, "signal": sig_name}


def terminal_control_run_in_terminal(
    target: Mapping[str, object],
    action: Mapping[str, object],
    *,
    deps: TerminalControlRouteDeps,
) -> _Row:
    tty = str(target.get("tty") or "")
    if not _TTY_FULL_RE.fullmatch(tty):
        return {
            "ok": False,
            "reason": "invalid terminal tty",
            "error_code": "invalid_tty",
            "status": 400,
            "mutation_outcome": "failed_before_mutation",
            "outcome_indeterminate": False,
        }
    try:
        helper = deps.automation_helper_client()
        action_type = str(action.get("type") or "")
        if action_type == "choice":
            raw_result = deps.send_terminal_app_text_exact(tty, str(action["choice_id"]))
        elif action_type == "text":
            raw_result = deps.send_terminal_app_text_exact(tty, str(action["text"]))
        elif action_type == "key":
            raw_result = helper.send_special_key(tty, str(action["key"]), timeout_ms=3_000)
        else:
            return {
                "ok": False,
                "reason": "unsupported action",
                "error_code": "unsupported_action",
                "status": 400,
                "mutation_outcome": "failed_before_mutation",
                "outcome_indeterminate": False,
            }
    except deps.automation_helper_error_types as exc:
        return deps.automation_helper_failure(exc, mutation=True)
    return deps.automation_helper_response(raw_result, mutation=True)


def _execute_broker_control(
    *,
    broker: _PtyBrokerLike,
    broker_id: str,
    action: Mapping[str, object],
    snapshot: Mapping[str, object],
    broker_control_proof: Mapping[str, object],
    strict_screen_proof: bool,
    pair_snapshot_fn: Callable[[], Mapping[str, object] | None],
    deps: TerminalControlRouteDeps,
) -> tuple[Mapping[str, object], Mapping[str, object]]:
    broker_action = _terminal_input_ops.build_broker_control_action(action, broker_control_proof)
    max_attempts = 1 if strict_screen_proof else 3
    result: Mapping[str, object] = {
        "ok": False,
        "reason": "terminal_control_failed",
        "status": 502,
    }
    current_snapshot = snapshot
    for attempt in range(max_attempts):
        try:
            result = broker.control(broker_id, broker_action)
        except deps.broker_outcome_unknown_error_type as exc:
            result = _terminal_input_ops.broker_outcome_unknown_result(exc)
            break
        except Exception as exc:  # allow-swallow: broker control failure returns typed error map
            result = _terminal_input_ops.broker_unavailable_result(exc)
            break
        if (
            not strict_screen_proof
            and not result.get("ok")
            and result.get("reason") == "stale_screen"
            and attempt + 1 < max_attempts
        ):
            retry_ctx = deps.broker_atomic_control_context(pair_snapshot_fn(), broker_id=broker_id)
            if retry_ctx is not None:
                retry_v2 = _as_map(retry_ctx.get("v2"))
                if not deps.terminal_control_requires_strict_screen_proof(retry_v2, action):
                    current_snapshot = retry_v2
                    retry_proof = _as_map(retry_ctx.get("control_proof"))
                    broker_action = _terminal_input_ops.build_broker_control_action(action, retry_proof)
                    continue
        break
    return result, current_snapshot


def _resolve_source_offset(
    *,
    ok: bool,
    broker_id: object,
    result: Mapping[str, object],
    deps: TerminalControlRouteDeps,
) -> tuple[int | None, str | None]:
    if not ok or deps.get_pty_broker() is None:
        return None, None
    direct_offset = _terminal_input_ops.strict_int(result.get("raw_offset_after"))
    if direct_offset is not None and direct_offset >= 0:
        return direct_offset, None
    try:
        offset = deps.broker_raw_offset(broker_id)
    except Exception as exc:  # allow-swallow: raw tail offset lookup is diagnostic metadata
        return None, f"raw_tail_unavailable:{type(exc).__name__}"
    if offset is not None:
        return offset, None
    return None, "no_broker_log"


def handle_terminal_control(
    handler: object,
    q: _Query,
    *,
    deps: TerminalControlRouteDeps,
) -> None:
    raw = deps.read_body() or b""
    payload, payload_error = _terminal_input_ops.parse_json_object_body(raw)
    body_session = _text(payload.get("session_id"))
    q_sessions = q.get("session", [""]) or [""]
    query_session = _text(q_sessions[0])
    claimed_session = body_session or query_session
    _claimed_provider, claimed_native_id = deps.parse_agent_session_ref(claimed_session)
    receipt_session_id = (
        deps.session_mutation_receipt_scope(handler, claimed_session)
        if ":" in claimed_session and claimed_native_id
        else "terminal-control:request"
    )
    mutation = deps.begin_receipted_mutation(
        handler,
        receipt_scope=receipt_session_id,
        action_kind="terminal_control",
        material=raw + b"\0query-session=" + query_session.encode(),
        action_label="terminal control",
    )
    if mutation is None:
        return

    device_id = mutation["device_id"]
    client_action_id = str(mutation["client_action_id"] or "")
    body_hash = mutation["body_hash"]
    default_action_kind = str(mutation["action_kind"])
    audit: dict[str, object] = {
        "ts": deps.time_fn(),
        "path": "/terminal-control",
        "device_id": device_id,
        "ok": False,
        "session_id": claimed_session,
    }
    if body_session:
        audit["body_session_id"] = body_session
    if query_session:
        audit["query_session_id"] = query_session
    action: Mapping[str, object] | None = None
    raw_session = claimed_session

    def store_receipt(receipt: Mapping[str, object], *, action_kind: str = default_action_kind) -> None:
        deps.store_action_receipt(
            device_id,
            receipt_session_id,
            client_action_id or None,
            body_hash,
            receipt,
            action_kind=action_kind,
            audit_action=audit.get("action"),
        )

    def reject(code: str, message: str, status: int) -> None:
        audit["error"] = code
        deps.append_terminal_control_audit(audit)
        receipt = deps.make_action_receipt(
            client_action_id=client_action_id or None,
            state="rejected",
            phases=deps.receipt_phases(validated=False, applied=False, pty_written=False),
        )
        deps.receipt_attach_response(
            receipt,
            http_status=status,
            error_code=code,
            error_message=message,
            fields={"session_id": raw_session or None, "action": action},
        )
        store_receipt(receipt)
        response = deps.terminal_control_error(code, message, status)
        response.update(_as_map(receipt.get("response_fields")))
        response["receipt"] = receipt
        deps.send_json(response, status=status)

    if payload_error is not None:
        reject(payload_error[0], payload_error[1], 400)
        return
    raw_session, session_err = deps.terminal_control_session_id(payload, q)
    if session_err:
        reject(*_terminal_input_ops.extract_error_spec(session_err))
        return
    if ":" not in raw_session:
        reject("provider_required", "session_id must be provider-qualified", 400)
        return

    provider, native_id = deps.parse_agent_session_ref(raw_session)
    audit["provider"] = provider
    audit["native_id"] = native_id
    if (
        not native_id
        or not deps.valid_provider_filter(provider, allow_all=False)
        or not deps.safe_agent_native_id(native_id)
    ):
        reject("bad_session", "session_id must be provider-qualified", 400)
        return
    if not deps.provider_supports(provider, "terminal_control"):
        reject("unsupported_provider", f"{provider} does not support terminal control", 400)
        return

    action, action_err = deps.terminal_control_normalize_action(payload)
    audit["action"] = deps.terminal_control_audit_action(action)
    if action_err or action is None:
        reject(*_terminal_input_ops.extract_error_spec(action_err or _EMPTY_MAP))
        return
    surface_schema_version, version_err = deps.terminal_control_surface_schema_version(payload)
    audit["surface_schema_version"] = surface_schema_version
    if version_err:
        reject(*_terminal_input_ops.extract_error_spec(version_err))
        return

    allowed, retry = deps.inject_rate_check(
        f"terminal-control:{deps.qualified_session_id(provider, native_id)}",
        max_per_min=60,
        min_interval_seconds=0.0,
    )
    if not allowed:
        reject("rate_limited", f"Too many terminal control requests. Retry in {retry}s.", 429)
        return

    def broker_pair_snapshot() -> Mapping[str, object] | None:
        try:
            return deps.broker_surface_pair_snapshot(raw_session)
        except Exception:  # allow-swallow: unavailable pair returns None for fail-closed handling
            return None

    try:
        target = deps.terminal_control_target(raw_session)
        audit["tty"] = target.get("tty")
        audit["terminal_source"] = target.get("source")
        audit["broker_id"] = target.get("broker_id")
        if target.get("source") != "broker_vt" or not target.get("broker_id"):
            reject(
                "surface_not_controllable",
                "Terminal control requires a Pairling-owned version 2 broker surface.",
                409,
            )
            return
        if surface_schema_version != 2:
            reject(
                "surface_schema_version_required",
                "Broker terminal control requires a current version 2 screen proof.",
                409,
            )
            return
        broker_id = str(target.get("broker_id") or "")
        context = deps.broker_atomic_control_context(broker_pair_snapshot(), broker_id=broker_id)
        if context is None:
            reject(
                "surface_not_controllable",
                "Atomic terminal control proof is unavailable; refresh the helper before sending input.",
                409,
            )
            return
        snapshot = _as_map(context.get("v2"))
        broker_control_proof = _as_map(context.get("control_proof"))
        audit.update({
            "surface_source": snapshot.get("source"),
            "surface_backend": snapshot.get("backend"),
            "screen_hash": snapshot.get("screen_hash"),
            "nonce": snapshot.get("nonce"),
            "generation": snapshot.get("generation"),
        })
    except Exception as exc:  # allow-swallow: target exceptions map to typed rejection responses
        reject(
            *_terminal_input_ops.map_terminal_target_exception(
                exc, drift_type=deps.drift_error_type
            )
        )
        return

    avail_err = deps.terminal_control_v2_availability_error(snapshot)
    stale: _Row | None = (
        dict(avail_err)
        if avail_err is not None
        else deps.terminal_control_validate_screen(payload, snapshot, action)
    )
    if stale:
        code, message, stale_status = _terminal_input_ops.extract_error_spec(stale)
        audit["error"] = code
        deps.append_terminal_control_audit(audit)
        receipt = deps.make_action_receipt(
            client_action_id=client_action_id or None,
            state="rejected",
            phases=deps.receipt_phases(validated=False, applied=False, pty_written=False),
            backend=target.get("source"),
            tty=target.get("tty"),
            pid=target.get("pid"),
        )
        deps.receipt_attach_response(
            receipt,
            http_status=stale_status,
            error_code=code,
            error_message=message,
            fields={
                "session_id": target["session_id"],
                "action": action,
                "current_screen_hash": stale.get("current_screen_hash"),
                "current_nonce": stale.get("current_nonce"),
                "current_generation": stale.get("current_generation"),
            },
        )
        stale["session_id"] = target["session_id"]
        stale["receipt"] = receipt
        store_receipt(receipt, action_kind="terminal_control")
        deps.send_json(stale, status=stale_status)
        return

    deps.set_last_human_activity_at(deps.time_fn())
    deps.append_terminal_control_audit({**audit, "phase": "validated"})

    strict_screen_proof = deps.terminal_control_requires_strict_screen_proof(snapshot, action)
    broker = deps.get_pty_broker()
    if broker is None:
        result: Mapping[str, object] = _terminal_input_ops.broker_unavailable_result()
    else:
        deps.mark_receipted_mutation_running(
            mutation,
            provider_id=provider,
            provider_version="terminal-surface-v2",
            provider_channel="pty_broker",
            operation_id=f"terminal_control.{action['type']}",
            binding_id=broker_id,
            capability_generation=coerce_int(broker_control_proof.get("generation")) or 0,
            recovery_correlation={
                "provider_operation_id": client_action_id,
                "provider_cursor": snapshot.get("screen_hash"),
            },
        )
        result, snapshot = _execute_broker_control(
            broker=broker,
            broker_id=broker_id,
            action=action,
            snapshot=snapshot,
            broker_control_proof=broker_control_proof,
            strict_screen_proof=strict_screen_proof,
            pair_snapshot_fn=broker_pair_snapshot,
            deps=deps,
        )

    ok = bool(result.get("ok"))
    public_current_proof = (
        _terminal_input_ops.extract_public_proof(broker_pair_snapshot())
        if not ok and result.get("reason") == "stale_screen"
        else None
    )
    outcome_indeterminate = bool(result.get("outcome_indeterminate"))
    audit["ok"] = ok
    audit["phase"] = "applied" if ok else ("indeterminate" if outcome_indeterminate else "failed")
    if not ok:
        audit["error"] = result.get("error") or result.get("reason") or "terminal_control_failed"
    deps.append_terminal_control_audit(audit)
    status = 200 if ok else (coerce_int(result.get("status")) or 502)
    raw_stdout = str(result.get("stdout") or "")
    used_tty = raw_stdout.split("\t", 1)[1] if raw_stdout.startswith("ok\t") else target.get("tty")
    source_offset_after, source_offset_reason = _resolve_source_offset(
        ok=ok, broker_id=target.get("broker_id"), result=result, deps=deps
    )
    pty_written = _terminal_input_ops.resolve_pty_written(
        result, ok=ok, outcome_indeterminate=outcome_indeterminate
    )
    receipt_phases = deps.receipt_phases(validated=True, applied=ok, pty_written=pty_written)
    if result.get("write_outcome"):
        receipt_phases["pty_write_state"] = str(result.get("write_outcome"))
    receipt = deps.make_action_receipt(
        client_action_id=client_action_id or None,
        state="applied" if ok else ("indeterminate" if outcome_indeterminate else "failed"),
        phases=receipt_phases,
        backend=target.get("source"),
        tty=used_tty,
        pid=result.get("pid") or target.get("pid"),
        source_offset_after=source_offset_after,
        source_offset_reason=source_offset_reason,
    )
    response_code = str(result.get("error_code") or result.get("reason") or "terminal_control_failed")
    response_message = (
        "The terminal screen advanced; refresh before sending control."
        if response_code == "stale_screen"
        else str(result.get("error") or result.get("reason") or "Terminal control failed.")
    )
    response_fields: dict[str, object] = {
        "session_id": target["session_id"],
        "action": action,
        "screen_hash": snapshot.get("screen_hash"),
        "nonce": snapshot.get("nonce"),
        "tty": used_tty,
        "pid": result.get("pid"),
        "reason": result.get("reason") or result.get("error"),
        "error_code": result.get("error_code"),
        "bytes_written": result.get("bytes_written"),
        "bytes_expected": result.get("bytes_expected"),
        "write_outcome": result.get("write_outcome"),
        "outcome_indeterminate": outcome_indeterminate,
        **(public_current_proof or _EMPTY_MAP),
    }
    deps.receipt_attach_response(
        receipt,
        http_status=status,
        error_code=response_code if not ok else None,
        error_message=response_message if not ok else None,
        fields=response_fields,
    )
    store_receipt(receipt, action_kind="terminal_control")
    response: dict[str, object] = {
        key: value
        for key, value in {"ok": ok, **response_fields, "receipt": receipt}.items()
        if value is not None
    }
    if not ok:
        response["error"] = {"code": response_code, "message": response_message}
    if public_current_proof is not None:
        response.update(public_current_proof)
    deps.send_json(response, status=status)
