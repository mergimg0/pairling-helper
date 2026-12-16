"""Typed /sigint and /sigterm session signal delivery route."""

from __future__ import annotations

import os
import signal
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Protocol, cast

from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


class _PtyBrokerLike(Protocol):
    def terminate(self, broker_id: str, sig: int) -> Mapping[str, object]: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SessionSignalDeps:
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    send_unsupported_provider: Callable[[str, str], None]
    get_header: Callable[[str], object]
    get_device_id: Callable[[], object]
    broker_session_for: Callable[[str], tuple[str, object] | None]
    terminal_control_target: Callable[[str], Mapping[str, object]]
    terminal_control_run_in_terminal: Callable[
        [Mapping[str, object], Mapping[str, object]], Mapping[str, object]
    ]
    mark_session_closed: Callable[[str], None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    valid_provider_filter: Callable[..., bool]
    provider_supports: Callable[[str, str], bool]
    qualified_session_id: Callable[[str, str], str]
    session_mutation_receipt_scope: Callable[[object, str], str]
    resolve_alias: Callable[[str, str], str]
    valid_client_action_id: Callable[[str], bool]
    receipt_body_hash: Callable[[object], str]
    receipt_duplicate_response: Callable[
        ..., tuple[Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    receipt_replay_response: Callable[[Mapping[str, object], Mapping[str, object]], tuple[_Row, int]]
    store_action_receipt: Callable[..., None]
    mark_receipted_mutation_running: Callable[..., None]
    make_action_receipt: Callable[..., _Row]
    receipt_phases: Callable[..., _Row]
    receipt_attach_response: Callable[..., None]
    structured_interrupt_result: Callable[..., Mapping[str, object] | None]
    broker_pid: Callable[[object], int]
    broker_session_id: Callable[[object], str]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_runtime_relation: Callable[[], str]
    broker_interrupt_for_draining_runtime: Callable[[str], Mapping[str, object]]
    terminate_direct_session_process: Callable[[Mapping[str, object], str, int], Mapping[str, object]]
    write_agent_turn_state: Callable[..., None]
    registry_mark_closed: Callable[[str, str], None]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_row_for_broker_id: Callable[[str, str], Mapping[str, object] | None]
    promote_codex: Callable[[str, str, float], Mapping[str, object] | None]
    durable_broker_id_from_row: Callable[..., str | None]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object | None]
    process_alive: Callable[[int], bool]
    signal_target_verified: Callable[[Mapping[str, object], str, int], bool]
    verified_session_signal_target: Callable[..., tuple[Mapping[str, object] | None, int, str | None]]
    claude_session_record: Callable[[str], Mapping[str, object] | None]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    broker_outcome_unknown_error_type: type[Exception]


@dataclass(slots=True)
class _SignalContext:
    deps: SessionSignalDeps
    sig: int
    sig_name: str
    provider: str
    public_session_id: str
    receipt_session_id: str
    client_action_id: str
    device_id: object
    body_hash: str
    action_kind: str
    mutation: _Row
    signal_running: bool = False

    def mark_running(self) -> None:
        if self.signal_running:
            raise RuntimeError("signal action entered its execution boundary twice")
        self.deps.mark_receipted_mutation_running(
            self.mutation,
            provider_id=self.provider,
            provider_version="terminal-surface-v2",
            provider_channel="terminal",
            operation_id=self.action_kind,
            binding_id=f"{self.provider}:terminal-signal:{self.receipt_session_id}",
            capability_generation=1,
            recovery_correlation={
                "provider_operation_id": self.client_action_id,
                "provider_cursor": None,
            },
        )
        self.signal_running = True

    def send_result(
        self,
        ok: bool,
        pid: int | None,
        err: str | None,
        status: int,
        *,
        broker_id: str | None = None,
        error_code: str | None = None,
        already_closed: bool = False,
        pty_written: bool | None = False,
        write_outcome: str | None = None,
        outcome_indeterminate: bool = False,
        backend: str | None = None,
    ) -> None:
        if (ok or outcome_indeterminate) and not already_closed and not self.signal_running:
            raise RuntimeError("signal outcome recorded before its execution boundary")
        receipt = self.deps.make_action_receipt(
            client_action_id=self.client_action_id or None,
            state="applied" if ok else ("indeterminate" if outcome_indeterminate else "failed"),
            phases=self.deps.receipt_phases(validated=True, applied=ok, pty_written=pty_written),
            backend=backend or ("pty_broker" if broker_id else "process_signal"),
            pid=pid,
        )
        if write_outcome:
            raw_phases = receipt.get("phases")
            if isinstance(raw_phases, MutableMapping):
                cast(_Row, raw_phases)["pty_write_state"] = write_outcome
        if not ok:
            self.deps.receipt_attach_response(
                receipt, http_status=status, error_code=error_code or "session_signal_failed",
                error_message=err or "Session signal failed.",
                fields={"signal": self.sig_name, "pid": pid, "broker_id": broker_id, "outcome_indeterminate": outcome_indeterminate},
            )
        self.deps.store_action_receipt(
            self.device_id, self.receipt_session_id, self.client_action_id or None, self.body_hash,
            receipt, action_kind=self.action_kind,
            audit_action={"type": self.sig_name.lower(), "provider": self.provider, "ok": ok},
        )
        body: dict[str, object] = {
            "ok": ok, "session_id": self.public_session_id, "pid": pid, "signal": self.sig_name,
            "error": err, "outcome_indeterminate": outcome_indeterminate, "receipt": receipt,
        }
        if broker_id:
            body["broker_id"] = broker_id
        if error_code:
            body["error_code"] = error_code
        if already_closed:
            body["already_closed"] = True
        self.deps.send_json(body, status=status)

    def send_closed(self, label: str) -> None:
        if self.sig == int(signal.SIGTERM):
            self.send_result(True, None, None, 200, already_closed=True)
        else:
            self.send_result(
                False, None, f"{label} session is closed and cannot be interrupted.", 409,
                error_code="process_identity_unverified",
            )

    def send_broker_unavailable(self, label: str, durable_id: str, row_pid: object) -> None:
        self.send_result(
            False, coerce_int(row_pid) or None, f"{label} terminal broker is temporarily unavailable.",
            503, broker_id=durable_id, error_code="broker_unavailable",
            pty_written=False, write_outcome="none",
        )

    def check_owned_broker_relation(
        self, broker_session: object, broker_id: str, prov: str, nid: str, label: str
    ) -> bool:
        b_pid = self.deps.broker_pid(broker_session) or None
        if not self.deps.broker_session_owns_identity(broker_session, prov, nid):
            self.send_result(
                False, b_pid, f"{label} broker ownership changed; refresh before sending control",
                409, broker_id=broker_id, error_code="process_identity_unverified",
            )
            return False
        relation = self.deps.broker_runtime_relation()
        if self.sig == int(signal.SIGINT) and relation not in {"current", "stale_deferred"}:
            self.send_result(
                False, b_pid, "Interrupt requires an exactly identified current or draining terminal broker.",
                409, broker_id=broker_id, error_code="broker_runtime_identity_unverified",
                pty_written=False, write_outcome="none",
            )
            return False
        if self.sig != int(signal.SIGINT) and relation != "current":
            self.send_result(
                False, b_pid, "Termination requires the current terminal broker.", 409,
                broker_id=broker_id, error_code="broker_requires_current_runtime",
                pty_written=False, write_outcome="none",
            )
            return False
        return True

    def deliver_broker_signal(
        self, broker_session: object, broker_id: str, *,
        on_ok: Callable[[], None] | None = None, pass_error_code: bool = False,
    ) -> None:
        b_pid = self.deps.broker_pid(broker_session) or None
        broker = self.deps.get_pty_broker()
        try:
            self.mark_running()
            if self.sig == int(signal.SIGINT):
                res = self.deps.broker_interrupt_for_draining_runtime(broker_id)
            else:
                if broker is None:
                    raise RuntimeError("PTY broker is unavailable")
                res = broker.terminate(broker_id, self.sig)
        except self.deps.broker_outcome_unknown_error_type as exc:
            self.send_result(
                False, b_pid, str(exc)[:200], 502, broker_id=broker_id,
                error_code="broker_signal_outcome_unknown", pty_written=None,
                write_outcome="unknown", outcome_indeterminate=True,
            )
            return
        except Exception as exc:  # allow-swallow: broker signal failure returns 503
            self.send_result(
                False, b_pid, str(exc)[:200], 503, broker_id=broker_id,
                error_code="broker_unavailable", pty_written=False, write_outcome="none",
            )
            return
        ok = bool(res.get("ok"))
        if ok and on_ok is not None:
            on_ok()
        raw_err = res.get("error") or res.get("reason")
        raw_ec = res.get("error_code") if pass_error_code else None
        raw_wo = res.get("write_outcome")
        res_pid = coerce_int(res.get("pid")) or self.deps.broker_pid(broker_session)
        self.send_result(
            ok, res_pid, str(raw_err) if raw_err is not None else None,
            200 if ok else (coerce_int(res.get("status")) or 502),
            broker_id=broker_id, error_code=str(raw_ec) if raw_ec is not None else None,
            pty_written=(
                bool(res.get("pty_written")) if "pty_written" in res
                else bool(ok and self.sig == int(signal.SIGINT))
            ),
            write_outcome=str(raw_wo) if raw_wo is not None else None,
            outcome_indeterminate=bool(res.get("outcome_indeterminate")),
        )

    def deliver_direct_terminal_signal(
        self, target_row: Mapping[str, object], prov: str, nid: str, pid: int
    ) -> None:
        ok = True
        err: str | None = None
        error_code: str | None = None
        outcome_indeterminate = False
        signal_backend: str | None = None
        pty_written: bool | None = False
        write_outcome: str | None = None
        if self.sig == int(signal.SIGTERM):
            self.mark_running()
            termination = self.deps.terminate_direct_session_process(target_row, prov, pid)
            ok = bool(termination.get("ok"))
            err = str(termination["error"]) if termination.get("error") is not None else None
            error_code = (
                str(termination["error_code"]) if termination.get("error_code") is not None else None
            )
            outcome_indeterminate = bool(termination.get("outcome_indeterminate"))
        else:
            try:
                target = self.deps.terminal_control_target(self.public_session_id)
                self.mark_running()
                interrupt = self.deps.terminal_control_run_in_terminal(
                    target, {"type": "key", "key": "escape"}
                )
                ok = bool(interrupt.get("ok"))
                raw_err = interrupt.get("reason") or interrupt.get("error")
                err = str(raw_err) if raw_err is not None else None
                error_code = (
                    str(interrupt["error_code"]) if interrupt.get("error_code") is not None else None
                )
                outcome_indeterminate = bool(interrupt.get("outcome_indeterminate"))
                signal_backend = "terminal_automation"
                pty_written = True if ok else (None if outcome_indeterminate else False)
                write_outcome = "complete" if ok else ("unknown" if outcome_indeterminate else "none")
            except Exception as exc:  # allow-swallow: automation failure returns 502 receipt
                ok = False
                err = str(exc)[:300]
                error_code = "terminal_control_unavailable"
                signal_backend = "terminal_automation"
        if ok:
            self.deps.write_agent_turn_state(prov, nid, "idle", event=self.sig_name.lower())
        if ok and self.sig == int(signal.SIGTERM):
            self.deps.registry_mark_closed(prov, nid)
        status = 409 if error_code == "process_identity_unverified" else (200 if ok else 502)
        self.send_result(
            ok, pid, err, status, error_code=error_code,
            outcome_indeterminate=outcome_indeterminate, pty_written=pty_written,
            write_outcome=write_outcome, backend=signal_backend,
        )


def _signal_codex(ctx: _SignalContext, *, requested_native_id: str, control_native_id: str) -> None:
    deps = ctx.deps
    native_id = control_native_id
    reg = deps.registry_get("codex", native_id)
    if reg and reg.get("closed_at") is None:
        reg = (
            deps.promote_codex(
                native_id, str(reg.get("project") or ""), coerce_float(reg.get("started_at")) or 0.0
            )
            or reg
        )
        promoted = str(reg.get("native_id") or "")
        if promoted:
            native_id = promoted
    durable_broker_id = deps.durable_broker_id_from_row(reg, provider="codex", native_id=native_id)
    if reg and reg.get("closed_at") is not None:
        ctx.send_closed("Codex")
        return
    broker_found = deps.broker_session_for(deps.qualified_session_id("codex", requested_native_id))
    if broker_found and deps.get_pty_broker() is not None:
        _, broker_session = broker_found
        broker_id = deps.broker_session_id(broker_session)
        if not ctx.check_owned_broker_relation(broker_session, broker_id, "codex", native_id, "Codex"):
            return

        def on_codex_ok() -> None:
            deps.write_agent_turn_state("codex", native_id, "idle", event=ctx.sig_name.lower())
            if ctx.sig == int(signal.SIGTERM):
                deps.registry_mark_closed("codex", native_id)

        ctx.deliver_broker_signal(broker_session, broker_id, on_ok=on_codex_ok)
        return
    if durable_broker_id:
        ctx.send_broker_unavailable("Codex", durable_broker_id, (reg or _EMPTY_MAP).get("pid"))
        return
    if not reg:
        ctx.send_result(False, None, "no Codex control registry row for session", 404)
        return
    pid = coerce_int(reg.get("pid")) or 0
    if not pid or not deps.process_alive(pid) or not deps.signal_target_verified(reg, "codex", pid):
        ctx.send_result(
            False, pid or None, "Codex process identity changed; refresh before sending control",
            409, error_code="process_identity_unverified",
        )
        return
    ctx.deliver_direct_terminal_signal(reg, "codex", native_id, pid)


def _signal_omp_or_antigravity(ctx: _SignalContext, *, control_native_id: str) -> None:
    deps = ctx.deps
    provider = ctx.provider
    provider_label = "Antigravity" if provider == "antigravity" else "OMP"
    native_id = control_native_id
    reg = deps.registry_get(provider, native_id)
    if reg and reg.get("closed_at") is not None:
        ctx.send_closed(provider_label)
        return
    if not reg:
        ctx.send_result(
            False, None, f"No {provider_label} control record exists for this session.", 404,
            error_code="session_not_found",
        )
        return
    durable_broker_id = deps.durable_broker_id_from_row(reg, provider=provider, native_id=native_id)
    broker_session = deps.registry_owned_broker_session(provider, native_id, reg)
    if broker_session is None:
        if durable_broker_id:
            ctx.send_broker_unavailable(provider_label, durable_broker_id, reg.get("pid"))
            return
        current, pid, verification_error = deps.verified_session_signal_target(provider, native_id)
        if verification_error:
            ctx.send_result(
                False, pid or None, f"{provider_label} process identity changed; refresh before sending control.",
                409, error_code="process_identity_unverified",
            )
            return
        ctx.deliver_direct_terminal_signal(current or reg, provider, native_id, pid)
        return
    broker_id = deps.broker_session_id(broker_session)
    if deps.broker_runtime_relation() != "current":
        ctx.send_result(
            False, deps.broker_pid(broker_session) or None,
            f"{provider_label} control requires the current terminal broker.", 409,
            broker_id=broker_id, error_code="broker_requires_current_runtime",
            pty_written=False, write_outcome="none",
        )
        return

    def on_provider_ok() -> None:
        deps.write_agent_turn_state(provider, native_id, "idle", event=ctx.sig_name.lower())
        if ctx.sig == int(signal.SIGTERM):
            deps.registry_mark_closed(provider, native_id)

    ctx.deliver_broker_signal(broker_session, broker_id, on_ok=on_provider_ok, pass_error_code=True)


def _signal_claude(ctx: _SignalContext, *, control_native_id: str) -> None:
    deps = ctx.deps
    session_id = control_native_id
    if not session_id:
        deps.send_error(400, "session required")
        return
    record = deps.claude_session_record(session_id)
    broker_registry_row = deps.registry_get("claude", session_id) or deps.registry_row_for_broker_id(
        "claude", deps.qualified_session_id("claude", session_id)
    )
    durable_broker_id = deps.durable_broker_id_from_row(
        broker_registry_row, provider="claude", native_id=session_id
    )
    if (record and record.get("closed_at") is not None) or (
        broker_registry_row and broker_registry_row.get("closed_at") is not None
    ):
        ctx.send_closed("Claude")
        return
    broker_found = deps.broker_session_for(deps.qualified_session_id("claude", session_id))
    if broker_found and deps.get_pty_broker() is not None:
        _, broker_session = broker_found
        broker_id = deps.broker_session_id(broker_session)
        if not ctx.check_owned_broker_relation(broker_session, broker_id, "claude", session_id, "Claude"):
            return

        def on_claude_ok() -> None:
            if ctx.sig == int(signal.SIGTERM):
                deps.mark_session_closed(session_id)

        ctx.deliver_broker_signal(broker_session, broker_id, on_ok=on_claude_ok)
        return
    if durable_broker_id:
        ctx.send_broker_unavailable(
            "Claude", durable_broker_id, (broker_registry_row or _EMPTY_MAP).get("pid")
        )
        return
    pid = coerce_int((record or _EMPTY_MAP).get("pid") or (record or _EMPTY_MAP).get("claude_pid")) or 0
    if not record or not pid:
        ctx.send_result(False, None, "no claude_pid for session", 404)
        return
    if not deps.signal_target_verified(record, "claude", pid):
        ctx.send_result(
            False,
            pid,
            "Claude process identity changed; refresh before sending control",
            409,
            error_code="process_identity_unverified",
        )
        return
    ok = True
    err: str | None = None
    error_code: str | None = None
    if ctx.sig == int(signal.SIGTERM):
        ctx.mark_running()
        termination = deps.terminate_direct_session_process(record, "claude", pid)
        ok = bool(termination.get("ok"))
        err = str(termination["error"]) if termination.get("error") is not None else None
        error_code = (
            str(termination["error_code"]) if termination.get("error_code") is not None else None
        )
        outcome_indeterminate = bool(termination.get("outcome_indeterminate"))
    else:
        outcome_indeterminate = False
        try:
            ctx.mark_running()
            os.kill(pid, ctx.sig)
        except (ProcessLookupError, PermissionError, OSError) as exc:
            ok = False
            err = f"{type(exc).__name__}: {exc}"
    if ok and ctx.sig == int(signal.SIGTERM):
        deps.mark_session_closed(session_id)
    status = 409 if error_code == "process_identity_unverified" else (200 if ok else 502)
    ctx.send_result(
        ok, pid, err, status, error_code=error_code, outcome_indeterminate=outcome_indeterminate
    )


def send_signal_to_session(
    handler: object,
    q: _Query,
    sig: int,
    sig_name: str,
    *,
    deps: SessionSignalDeps,
) -> None:
    raw_sessions = q.get("session", [""])
    raw_session = raw_sessions[0] if raw_sessions else ""
    if not raw_session or ":" not in raw_session:
        deps.send_json(
            {"ok": False, "signal": sig_name, "error": "session must be provider-qualified", "error_code": "provider_required"},
            status=400,
        )
        return
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id or not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_json(
            {"ok": False, "signal": sig_name, "error": "session must be provider-qualified", "error_code": "bad_session"},
            status=400,
        )
        return
    capability = "terminate" if sig == int(signal.SIGTERM) else "interrupt"
    if not deps.provider_supports(provider, capability):
        deps.send_unsupported_provider(provider, capability)
        return
    public_session_id = deps.qualified_session_id(provider, native_id)
    receipt_session_id = deps.session_mutation_receipt_scope(handler, public_session_id)
    requested_native_id = native_id
    control_native_id = deps.resolve_alias(provider, native_id)
    signal_action_kind = "sigterm" if sig == int(signal.SIGTERM) else "sigint"
    client_action_id = _text(deps.get_header("X-Pairling-Action-Id"))
    if not deps.valid_client_action_id(client_action_id):
        deps.send_json(
            {
                "ok": False, "session_id": public_session_id, "signal": sig_name,
                "error": "A valid X-Pairling-Action-Id is required for session control.",
                "error_code": "action_id_required",
            },
            status=400,
        )
        return
    device_id = deps.get_device_id()
    body_hash = deps.receipt_body_hash({"session_id": receipt_session_id, "signal": sig_name})
    deduped_receipt, conflict = deps.receipt_duplicate_response(
        device_id, receipt_session_id, client_action_id, body_hash, action_kind=signal_action_kind
    )
    if conflict:
        conflict_err = _as_map(conflict.get("error"))
        deps.store_action_receipt(
            device_id, receipt_session_id, client_action_id, body_hash, conflict["receipt"],
            action_kind=signal_action_kind,
            audit_action={"type": "idempotency_conflict", "signal": sig_name}, persist=False,
        )
        err_code = conflict_err.get("code")
        err_obj = {k: v for k, v in (("code", err_code), ("message", conflict_err.get("message"))) if v is not None}
        deps.send_json(
            {"ok": False, "session_id": public_session_id, "pid": None, "signal": sig_name, "error": err_obj, "error_code": err_code, "receipt": conflict["receipt"]},
            status=coerce_int(conflict.get("status")) or 409,
        )
        return
    if deduped_receipt:
        replay, replay_status = deps.receipt_replay_response(
            deduped_receipt,
            {
                "ok": deduped_receipt.get("state") == "applied", "session_id": public_session_id,
                "pid": deduped_receipt.get("pid"), "signal": sig_name, "error": None,
            },
        )
        raw_err = replay.get("error")
        if isinstance(raw_err, Mapping):
            replay["error"] = cast(Mapping[str, object], raw_err).get("message")
        deps.send_json(replay, status=replay_status)
        return

    mutation: _Row = {
        "device_id": device_id, "receipt_scope": receipt_session_id,
        "client_action_id": client_action_id, "body_hash": body_hash,
        "action_kind": signal_action_kind, "execution_state": "queued",
    }
    ctx = _SignalContext(
        deps=deps, sig=sig, sig_name=sig_name, provider=provider,
        public_session_id=public_session_id, receipt_session_id=receipt_session_id,
        client_action_id=client_action_id, device_id=device_id, body_hash=body_hash,
        action_kind=signal_action_kind, mutation=mutation,
    )

    if sig == int(signal.SIGINT):
        structured = deps.structured_interrupt_result(
            handler, public_session_id, client_action_id, before_execute=ctx.mark_running
        )
        if structured is not None:
            raw_reason = structured.get("reason")
            raw_ec = structured.get("error_code")
            ctx.send_result(
                bool(structured.get("ok")), None, str(raw_reason) if raw_reason is not None else None,
                coerce_int(structured.get("status")) or 409,
                error_code=str(raw_ec) if raw_ec is not None else None, pty_written=False,
                outcome_indeterminate=bool(structured.get("outcome_indeterminate")),
                backend="provider_control",
            )
            return

    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            _signal_codex(
                ctx, requested_native_id=requested_native_id, control_native_id=control_native_id
            )
        case ProviderId.OMP | ProviderId.ANTIGRAVITY:
            _signal_omp_or_antigravity(ctx, control_native_id=control_native_id)
        case ProviderId.CLAUDE:
            _signal_claude(ctx, control_native_id=control_native_id)
        case None:
            deps.send_unsupported_provider(provider, sig_name.lower())
