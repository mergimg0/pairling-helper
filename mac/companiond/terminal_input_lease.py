"""Typed /terminal-input context and enter/exit lease lifecycle handlers."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, MutableMapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol, cast

import terminal_input_ops as _terminal_input_ops
from daemon_infra import coerce_int

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}


class PtyBrokerLike(Protocol):
    def control(self, broker_id: str, action: Mapping[str, object]) -> Mapping[str, object]: ...


class LockLike(Protocol):
    def acquire(self, blocking: bool = ..., timeout: float = ...) -> bool: ...
    def __enter__(self) -> object: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> bool | None: ...


def text(value: object) -> str:
    return str(value).strip() if value else ""


def as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


def as_lock(value: object) -> LockLike | None:
    if hasattr(value, "acquire") and hasattr(value, "__enter__") and hasattr(value, "__exit__"):
        return cast(LockLike, value)
    return None


@dataclass(frozen=True, slots=True)
class TerminalInputExecDeps:
    send_json: Callable[..., None]
    terminal_control_target: Callable[[str], Mapping[str, object]]
    broker_surface_pair_snapshot: Callable[[str], Mapping[str, object] | None]
    finish_hot_mutation: Callable[[Mapping[str, object], Mapping[str, object] | None], None]
    store_action_receipt: Callable[..., None]
    mark_receipted_mutation_running: Callable[..., None]
    make_action_receipt: Callable[..., _Row]
    receipt_phases: Callable[..., _Row]
    receipt_attach_response: Callable[..., None]
    terminal_control_error: Callable[[str, str, int], _Row]
    terminal_app_input_identity: Callable[[Mapping[str, object]], Mapping[str, object]]
    terminal_app_input_binding_id: Callable[[Mapping[str, object]], str]
    terminal_app_type_segments: Callable[[str], object | None]
    type_terminal_app_segments_exact: Callable[[str, object], Mapping[str, object]]
    terminal_control_surface_schema_version: Callable[
        [Mapping[str, object]], tuple[int | None, Mapping[str, object] | None]
    ]
    terminal_control_v2_availability_error: Callable[
        [Mapping[str, object]], Mapping[str, object] | None
    ]
    broker_atomic_control_context: Callable[..., Mapping[str, object] | None]
    broker_supports_current_atomic_control: Callable[[], bool]
    valid_provider_filter: Callable[..., bool]
    inject_rate_check: Callable[..., tuple[bool, int]]
    append_terminal_control_audit: Callable[[Mapping[str, object]], None]
    wake_terminal_stream_soon: Callable[[str], None]
    terminal_input_fast_verify: Callable[[], AbstractContextManager[object]]
    get_pty_broker: Callable[[], PtyBrokerLike | None]
    set_last_human_activity_at: Callable[[float], None]
    type_mode_lock: AbstractContextManager[object]
    type_mode_sessions: MutableMapping[str, _Row]
    type_mode_idle_seconds: float
    drift_error_type: type[Exception]
    broker_outcome_unknown_error_type: type[Exception]
    time_fn: Callable[[], float]
    reap_expired_type_mode_sessions_locked: Callable[[float], None] | None = None


@dataclass(slots=True)
class InputContext:
    deps: TerminalInputExecDeps
    payload: Mapping[str, object]
    raw_session: str
    provider: str
    action: str
    session_key: str
    mutation: Mapping[str, object]
    device_id: object
    client_action_id: str
    hot_input: bool
    now: float

    def store_receipt(
        self, receipt: Mapping[str, object], *, audit_action: Mapping[str, object]
    ) -> None:
        if self.hot_input:
            self.deps.finish_hot_mutation(self.mutation, receipt)
            return
        self.deps.store_action_receipt(
            self.device_id,
            self.mutation["receipt_scope"],
            self.client_action_id,
            self.mutation["body_hash"],
            receipt,
            action_kind=self.mutation["action_kind"],
            audit_action=audit_action,
        )

    def mark_running(
        self,
        *,
        binding_id: str,
        capability_generation: int,
        backend: str = "pty_broker",
    ) -> None:
        if self.hot_input:
            return
        self.deps.mark_receipted_mutation_running(
            self.mutation,
            provider_id=self.provider,
            provider_version="terminal-surface-v2",
            provider_channel=backend,
            operation_id=self.mutation["action_kind"],
            binding_id=binding_id,
            capability_generation=max(1, capability_generation),
            recovery_correlation={
                "provider_operation_id": self.client_action_id,
                "provider_cursor": None,
            },
        )

    def send_applied(
        self,
        *,
        response_fields: Mapping[str, object],
        audit_action: Mapping[str, object],
        pty_written: bool,
        backend: object,
        tty: object = None,
        pid: object = None,
        deduped: bool = False,
    ) -> None:
        receipt = self.deps.make_action_receipt(
            client_action_id=self.client_action_id,
            state="applied",
            idempotent=True,
            deduped=deduped,
            phases=self.deps.receipt_phases(
                validated=True, applied=True, pty_written=pty_written
            ),
            backend=backend,
            tty=tty,
            pid=pid,
        )
        self.deps.receipt_attach_response(receipt, http_status=200, fields=response_fields)
        self.store_receipt(receipt, audit_action=audit_action)
        self.deps.send_json({"ok": True, **response_fields, "receipt": receipt})

    def send_failure(
        self,
        code: str,
        message: str,
        status: int,
        *,
        state: str = "rejected",
        validated: bool = False,
        pty_written: bool | None = False,
        backend: object = None,
        tty: object = None,
        pid: object = None,
        write_outcome: str | None = None,
        receipt_fields: Mapping[str, object] | None = None,
        body_fields: Mapping[str, object] | None = None,
        audit_action: Mapping[str, object] | None = None,
    ) -> None:
        receipt = self.deps.make_action_receipt(
            client_action_id=self.client_action_id,
            state=state,
            idempotent=True,
            phases=self.deps.receipt_phases(
                validated=validated, applied=False, pty_written=pty_written
            ),
            backend=backend,
            tty=tty,
            pid=pid,
        )
        if write_outcome:
            raw_phases = receipt.get("phases")
            if isinstance(raw_phases, MutableMapping):
                cast(_Row, raw_phases)["pty_write_state"] = write_outcome
        self.deps.receipt_attach_response(
            receipt,
            http_status=status,
            error_code=code,
            error_message=message,
            fields=receipt_fields,
        )
        self.store_receipt(
            receipt,
            audit_action=audit_action
            or {"type": "terminal_input", "action": self.action, "error": code},
        )
        body = self.deps.terminal_control_error(code, message, status)
        if body_fields is not None:
            body.update(body_fields)
        else:
            body.update(as_map(receipt.get("response_fields")))
        body["receipt"] = receipt
        self.deps.send_json(body, status=status)

    def reject(self, code: str, message: str, status: int, *, state: str = "rejected") -> None:
        self.send_failure(
            code,
            message,
            status,
            state=state,
            validated=False,
            pty_written=None if state == "indeterminate" else False,
            receipt_fields={
                "session_id": self.raw_session or None,
                "input_epoch": text(self.payload.get("input_epoch")) or None,
                "outcome_indeterminate": True if state == "indeterminate" else None,
            },
        )

    def target_or_reject(self) -> Mapping[str, object] | None:
        try:
            return self.deps.terminal_control_target(self.session_key)
        except Exception as exc:  # allow-swallow: target errors map to structured rejection
            self.reject(
                *_terminal_input_ops.map_terminal_target_exception(
                    exc, drift_type=self.deps.drift_error_type
                )
            )
            return None

    def terminal_app_identity_or_reject(
        self, target: Mapping[str, object]
    ) -> Mapping[str, object] | None:
        try:
            return self.deps.terminal_app_input_identity(target)
        except self.deps.drift_error_type as exc:
            self.reject("process_identity_unverified", str(exc), 409)
        except Exception as exc:  # allow-swallow: identity lookup failures reject cleanly
            self.reject("terminal_identity_unavailable", str(exc)[:200], 502)
        return None

    def current_atomic_context(self, broker_id: str) -> Mapping[str, object] | None:
        try:
            pair = self.deps.broker_surface_pair_snapshot(self.session_key)
        except Exception:  # allow-swallow: unavailable pair falls back to None context
            pair = None
        return self.deps.broker_atomic_control_context(pair, broker_id=broker_id)


def execute_exit(ctx: InputContext) -> None:
    deps = ctx.deps
    requested_epoch = text(ctx.payload.get("input_epoch"))
    with deps.type_mode_lock:
        current = deps.type_mode_sessions.get(ctx.session_key)
        existing: dict[str, object] | None = dict(current) if isinstance(current, dict) else None
    if existing is not None and existing.get("device_id") != ctx.device_id:
        ctx.reject("type_mode_identity_changed", "Only the phone that entered type mode can exit it.", 409)
        return
    if existing is not None and requested_epoch != str(existing.get("input_epoch") or ""):
        ctx.reject("input_epoch_changed", "Type mode was replaced by a newer typing session.", 409)
        return
    if existing is not None and existing.get("backend") == "terminal_app":
        exit_target = ctx.target_or_reject()
        if exit_target is None:
            return
        exit_identity = ctx.terminal_app_identity_or_reject(exit_target)
        if exit_identity is None:
            return
        if exit_identity != existing.get("terminal_identity"):
            ctx.reject("type_mode_identity_changed", "The Terminal owner or window changed; enter type mode again.", 409)
            return
        delivery_lock = as_lock(existing.get("delivery_lock"))
        if delivery_lock is None:
            ctx.reject("type_mode_identity_changed", "The Terminal input lease is incomplete; enter type mode again.", 409)
            return
        with delivery_lock:
            ctx.mark_running(
                binding_id=str(existing.get("binding_id") or ""),
                capability_generation=coerce_int(existing.get("generation")) or 0,
                backend="terminal_app",
            )
            with deps.type_mode_lock:
                cur = deps.type_mode_sessions.get(ctx.session_key)
                if (
                    isinstance(cur, dict)
                    and cur.get("device_id") == ctx.device_id
                    and str(cur.get("input_epoch") or "") == requested_epoch
                    and cur.get("terminal_identity") == exit_identity
                ):
                    _ = deps.type_mode_sessions.pop(ctx.session_key, None)
        deps.append_terminal_control_audit({
            "ts": ctx.now,
            "path": "/terminal-input",
            "session_id": ctx.session_key,
            "device_id": ctx.device_id,
            "action": "exit",
            "backend": "terminal_app",
            "tty": exit_identity["tty"],
            "ok": True,
        })
        ctx.send_applied(
            response_fields={"session_id": ctx.raw_session, "mode": "steer", "input_epoch": requested_epoch},
            audit_action={"type": "terminal_input", "action": "exit", "backend": "terminal_app"},
            pty_written=False,
            backend="terminal_app",
            tty=exit_identity["tty"],
            pid=exit_identity["pid"],
        )
        return

    broker = deps.get_pty_broker()
    broker_id = str((existing or _EMPTY_MAP).get("broker_id") or "")
    if not broker_id:
        exit_target = ctx.target_or_reject()
        if exit_target is None:
            return
        if exit_target.get("source") != "broker_vt" or not exit_target.get("broker_id"):
            ctx.reject("type_mode_not_active", "Type mode is no longer active for this terminal.", 409)
            return
        if broker is None:
            ctx.reject("broker_unavailable", "The terminal broker is unavailable, so type mode was not cleared.", 503)
            return
        broker_id = str(exit_target.get("broker_id") or "")
        try:
            broker_mode = broker.control(
                broker_id, {"type": "input_mode_status", "device_id": str(ctx.device_id or "")}
            )
        except Exception as exc:  # allow-swallow: broker status error maps to 503
            ctx.reject("broker_unavailable", str(exc)[:200], 503)
            return
        if not broker_mode.get("ok"):
            ctx.reject(
                str(broker_mode.get("reason") or "type_mode_not_active"),
                "The terminal broker does not have this phone's type-mode lease.",
                409,
            )
            return
        if requested_epoch != str(broker_mode.get("input_epoch") or ""):
            ctx.reject("input_epoch_changed", "Type mode was replaced by a newer typing session.", 409)
            return
    if broker is None:
        ctx.reject("broker_unavailable", "The terminal broker is unavailable, so type mode was not cleared.", 503)
        return
    gen_val = _terminal_input_ops.strict_int(ctx.payload.get("generation"))
    ctx.mark_running(binding_id=broker_id, capability_generation=gen_val if gen_val is not None else 1)
    try:
        broker_exit = broker.control(
            broker_id,
            {
                "type": "input_mode_exit",
                "input_epoch": requested_epoch,
                "device_id": str(ctx.device_id or ""),
            },
        )
    except deps.broker_outcome_unknown_error_type:
        ctx.reject(
            "broker_apply_outcome_unknown",
            "The broker response was lost. Check type mode before trying again.",
            502,
            state="indeterminate",
        )
        return
    except Exception as exc:  # allow-swallow: broker exit error maps to 503
        ctx.reject("broker_unavailable", str(exc)[:200], 503)
        return
    if not broker_exit.get("ok"):
        ctx.reject(
            str(broker_exit.get("reason") or "type_mode_exit_failed"),
            "The terminal broker did not confirm that type mode was cleared.",
            409,
        )
        return
    with deps.type_mode_lock:
        cur = deps.type_mode_sessions.get(ctx.session_key)
        if (
            isinstance(cur, dict)
            and cur.get("device_id") == ctx.device_id
            and str(cur.get("input_epoch") or "") == requested_epoch
            and str(cur.get("broker_id") or "") == broker_id
        ):
            _ = deps.type_mode_sessions.pop(ctx.session_key, None)
    deps.append_terminal_control_audit({
        "ts": ctx.now,
        "path": "/terminal-input",
        "session_id": ctx.session_key,
        "device_id": ctx.device_id,
        "action": "exit",
        "broker_id": broker_id,
        "ok": True,
    })
    ctx.send_applied(
        response_fields={"session_id": ctx.raw_session, "mode": "steer", "input_epoch": requested_epoch},
        audit_action={"type": "terminal_input", "action": "exit"},
        pty_written=False,
        backend="pty_broker",
    )


def execute_enter(
    ctx: InputContext,
    *,
    target: Mapping[str, object],
    target_backend: str,
    terminal_identity: Mapping[str, object] | None,
) -> None:
    deps = ctx.deps
    allowed, _retry = deps.inject_rate_check(
        f"terminal-input-enter:{ctx.session_key}", max_per_min=12, min_interval_seconds=0.0
    )
    if not allowed:
        ctx.reject("rate_limited", "too many type-mode entries", 429)
        return
    if target_backend == "terminal_app" and terminal_identity is not None:
        _ver, proof_err = deps.terminal_control_surface_schema_version(ctx.payload)
        if proof_err is not None:
            ctx.reject(*_terminal_input_ops.extract_error_spec(proof_err))
            return
        input_epoch = _terminal_input_ops.compute_input_epoch(
            ctx.device_id, ctx.session_key, ctx.client_action_id
        )
        binding_id = deps.terminal_app_input_binding_id(terminal_identity)
        ctx.mark_running(binding_id=binding_id, capability_generation=0, backend="terminal_app")
        with deps.type_mode_lock:
            if deps.reap_expired_type_mode_sessions_locked is not None:
                deps.reap_expired_type_mode_sessions_locked(ctx.now)
            deps.type_mode_sessions[ctx.session_key] = {
                "device_id": ctx.device_id,
                "backend": "terminal_app",
                "binding_id": binding_id,
                "terminal_identity": dict(terminal_identity),
                "entered_at": ctx.now,
                "last_input_at": ctx.now,
                "input_epoch": input_epoch,
                "generation": 0,
                "next_sequence": 1,
                "delivery_lock": threading.RLock(),
            }
        deps.set_last_human_activity_at(ctx.now)
        ctx.send_applied(
            response_fields={
                "session_id": ctx.session_key,
                "mode": "type",
                "generation": 0,
                "input_epoch": input_epoch,
                "next_sequence": 1,
                "received_at": ctx.now,
            },
            audit_action={"type": "terminal_input", "action": "enter", "backend": "terminal_app"},
            pty_written=False,
            backend="terminal_app",
            tty=terminal_identity["tty"],
            pid=terminal_identity["pid"],
        )
        return

    broker_id = str(target.get("broker_id") or "")
    context = ctx.current_atomic_context(broker_id)
    if context is None:
        ctx.reject(
            "type_mode_requires_current_broker",
            "Type mode needs the current atomic terminal broker; update the helper and try again.",
            409,
        )
        return
    _ver, proof_err = deps.terminal_control_surface_schema_version(ctx.payload)
    if proof_err is not None:
        ctx.reject(*_terminal_input_ops.extract_error_spec(proof_err))
        return
    v2 = as_map(context.get("v2"))
    avail_err = deps.terminal_control_v2_availability_error(v2)
    if avail_err is not None:
        ctx.reject(*_terminal_input_ops.extract_error_spec(avail_err))
        return
    broker = deps.get_pty_broker()
    if broker is None:
        ctx.reject("broker_unavailable", "PTY broker is unavailable", 503)
        return
    input_epoch = _terminal_input_ops.compute_input_epoch(
        ctx.device_id, ctx.session_key, ctx.client_action_id
    )
    ctx.mark_running(binding_id=broker_id, capability_generation=coerce_int(v2.get("generation")) or 0)
    broker_mode: Mapping[str, object] = {"ok": False, "reason": "type_mode_unavailable"}
    for _attempt in range(3):
        try:
            broker_mode = broker.control(
                broker_id,
                {
                    "type": "input_mode_enter",
                    "input_epoch": input_epoch,
                    "device_id": str(ctx.device_id or ""),
                    "control_proof": dict(as_map(context.get("control_proof"))),
                },
            )
        except deps.broker_outcome_unknown_error_type:
            ctx.reject(
                "broker_apply_outcome_unknown",
                "The broker response was lost. Retry entering type mode.",
                502,
                state="indeterminate",
            )
            return
        except Exception as exc:  # allow-swallow: broker enter failure maps to 503
            ctx.reject("broker_unavailable", str(exc)[:200], 503)
            return
        if broker_mode.get("ok"):
            break
        if broker_mode.get("reason") == "stale_screen":
            refreshed = ctx.current_atomic_context(broker_id)
            if refreshed is not None:
                context = refreshed
                v2 = as_map(context.get("v2"))
                continue
        break
    if not broker_mode.get("ok"):
        ctx.reject(
            str(broker_mode.get("reason") or "type_mode_unavailable"),
            "The terminal broker could not start type mode.",
            409,
        )
        return
    next_seq = coerce_int(broker_mode.get("next_sequence")) or 1
    with deps.type_mode_lock:
        if deps.reap_expired_type_mode_sessions_locked is not None:
            deps.reap_expired_type_mode_sessions_locked(ctx.now)
        deps.type_mode_sessions[ctx.session_key] = {
            "device_id": ctx.device_id,
            "backend": "pty_broker",
            "broker_id": broker_id,
            "broker_pid": coerce_int(target.get("pid")) or 0,
            "entered_at": ctx.now,
            "last_input_at": ctx.now,
            "input_epoch": input_epoch,
            "next_sequence": next_seq,
        }
    deps.set_last_human_activity_at(ctx.now)
    ctx.send_applied(
        response_fields={
            "session_id": ctx.session_key,
            "mode": "type",
            "generation": v2.get("generation"),
            "input_epoch": input_epoch,
            "next_sequence": next_seq,
            "received_at": ctx.now,
        },
        audit_action={"type": "terminal_input", "action": "enter"},
        pty_written=False,
        backend=target.get("source"),
        tty=target.get("tty"),
        pid=target.get("pid"),
    )
