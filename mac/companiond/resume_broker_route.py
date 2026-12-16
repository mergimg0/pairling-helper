"""Typed PTY broker session-resume route handler."""

from __future__ import annotations

import secrets
import shlex
import signal
from collections.abc import Callable, Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import spawn_helpers as _spawn_helpers
from daemon_infra import coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}


class _PtyBrokerLike(Protocol):
    def get(self, session_id: str) -> object | None: ...
    def spawn(self, **kwargs: object) -> object: ...
    def terminate(self, session_id: str, sig: int) -> Mapping[str, object]: ...


class _ProbeDiagLike(Protocol):
    cli_path: object


class _ProbeResultLike(Protocol):
    diagnostics: _ProbeDiagLike


class _ProviderAdapterLike(Protocol):
    def probe(self) -> _ProbeResultLike: ...


@dataclass(frozen=True, slots=True)
class ResumeBrokerDeps:
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    qualified_session_id: Callable[[str, str], str]
    finalize_receipted_mutation: Callable[..., _Row]
    mark_receipted_mutation_running: Callable[..., None]
    broker_is_current_runtime: Callable[[], bool]
    provider_get: Callable[[str], _ProviderAdapterLike | None]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_session_matches_spawn_request: Callable[..., bool]
    broker_reconcile_session_after_unknown: Callable[..., object | None]
    wait_for_omp_resume_terminal_identity: Callable[..., Mapping[str, object] | None]
    broker_spawn_provider_identity: Callable[..., Mapping[str, object] | None]
    broker_slave_tty: Callable[[object], str]
    broker_raw_log_path: Callable[[object], Path | str | None]
    broker_pid: Callable[[object], int]
    broker_session_id: Callable[[object], str]
    registry_upsert: Callable[..., bool]
    write_terminal_capture_mapping: Callable[..., None]
    write_agent_turn_state: Callable[..., None]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    get_pty_broker_socket: Callable[[], object]
    drift_error_type: type[Exception]
    broker_outcome_unknown_error_type: type[Exception]
    home: Path
    time_fn: Callable[[], float]
    direct_claude_phone_command: Callable[[], str | None] | None = None
    resolve_antigravity_executable: Callable[[], str | None] | None = None
    antigravity_trusted_settings_arg: Callable[[str], str] | None = None
    schedule_first_prompt_delivery: Callable[..., bool] | None = None
    get_source_install_id: Callable[[], str] | None = None
    get_auth_device_id: Callable[[], str] | None = None


def _cleanup_failed_resume(
    *,
    broker: _PtyBrokerLike,
    broker_session_id: str,
    base_reason: str | None,
    reconciled_after_unknown: bool,
    deps: ResumeBrokerDeps,
) -> tuple[str | None, bool]:
    if reconciled_after_unknown:
        return base_reason, True
    try:
        termination = broker.terminate(broker_session_id, int(signal.SIGTERM))
        if termination.get("outcome_indeterminate"):
            return (
                str(
                    termination.get("error")
                    or termination.get("reason")
                    or base_reason
                    or "resume cleanup outcome unknown"
                ),
                True,
            )
    except deps.broker_outcome_unknown_error_type as exc:
        return f"resume cleanup outcome unknown: {str(exc)[:180]}", True
    except Exception as exc:  # allow-swallow: cleanup error marks resume indeterminate
        return f"{base_reason or 'resume verification failed'}; cleanup failed: {type(exc).__name__}: {exc}", True
    return base_reason, False


def handle_resume_session_broker(
    *,
    provider: str,
    project: str,
    native_id: str,
    prompt: str,
    receipt_context: Mapping[str, object],
    deps: ResumeBrokerDeps,
) -> None:
    audit_action: dict[str, object] = {"type": "resume_session", "provider": provider}
    broker_session_id = deps.qualified_session_id(provider, native_id)
    broker_socket_str = str(deps.get_pty_broker_socket())

    def fail_broker_resume(
        status: int,
        code: str,
        message: str,
        *,
        state: str = "failed",
        fields: Mapping[str, object] | None = None,
        pty_written_supplied: bool = False,
        pty_written: bool | None = None,
    ) -> None:
        kwargs: dict[str, object] = {"audit_action": audit_action}
        if fields is not None:
            kwargs["fields"] = fields
        if pty_written_supplied:
            kwargs["pty_written"] = pty_written
        receipt = deps.finalize_receipted_mutation(
            receipt_context,
            state=state,
            http_status=status,
            backend="pty_broker",
            error_code=code,
            error_message=message,
            **kwargs,
        )
        extra: dict[str, object] = {**(fields or _EMPTY_MAP), "receipt": receipt}
        deps.reply_error(status, code, message, extra=extra)

    def send_resume_applied(response: MutableMapping[str, object]) -> None:
        response["receipt"] = deps.finalize_receipted_mutation(
            receipt_context,
            state="applied",
            http_status=200,
            backend="pty_broker",
            fields=response,
            audit_action=audit_action,
        )
        deps.send_json(response)

    broker = deps.get_pty_broker()
    if broker is None:
        fail_broker_resume(503, "broker_unavailable", "PTY broker unavailable")
        return
    if not deps.broker_is_current_runtime():
        fail_broker_resume(
            409,
            "broker_requires_current_runtime",
            "Resume requires the current terminal broker. Control remains unavailable for a session owned by the previous runtime until it finishes.",
            state="rejected",
        )
        return

    resume_running = False

    def mark_resume_running() -> None:
        nonlocal resume_running
        if resume_running:
            raise RuntimeError("resume action entered its execution boundary twice")
        deps.mark_receipted_mutation_running(
            receipt_context,
            provider_id=provider,
            provider_version="terminal-surface-v2",
            provider_channel="pty_broker",
            operation_id="session.resume",
            binding_id=f"pty-broker:{broker_session_id}",
            capability_generation=1,
            recovery_correlation={
                "provider_operation_id": str(receipt_context["client_action_id"]),
                "provider_cursor": broker_session_id,
            },
        )
        resume_running = True

    omp_path = ""
    if provider == "omp":
        adapter = deps.provider_get("omp")
        omp_path = str(adapter.probe().diagnostics.cli_path or "") if adapter else ""

    existing = broker.get(broker_session_id)
    if existing is not None:
        if not deps.broker_session_owns_identity(existing, provider, native_id):
            fail_broker_resume(
                409,
                "process_identity_unverified",
                "Existing broker session identity does not match the requested resume.",
                state="rejected",
                fields={"session_id": broker_session_id},
            )
            return
        existing_tty = deps.broker_slave_tty(existing)
        identity = (
            deps.wait_for_omp_resume_terminal_identity(
                native_id, terminal_tty=existing_tty, canonical_project=project
            )
            if provider == "omp"
            else deps.broker_spawn_provider_identity(
                existing,
                broker_id=broker_session_id,
                provider=provider,
                native_id=native_id,
                project=project,
            )
        )
        if identity is None:
            fail_broker_resume(
                409,
                "process_identity_unverified",
                f"Existing {provider} broker session has no exact provider process identity proof.",
                state="rejected",
                fields={"session_id": broker_session_id},
            )
            return
        mark_resume_running()
        existing_log = deps.broker_raw_log_path(existing)
        existing_pid = coerce_int(identity.get("pid")) or 0
        capture_id = secrets.token_hex(12)
        registry_ok = deps.registry_upsert(
            provider,
            native_id,
            project,
            pid=existing_pid,
            terminal_tty=existing_tty,
            metadata={
                "spawned_by": "phone-companion",
                "resume_target": native_id,
                "terminal_log": str(existing_log) if existing_log else None,
                "capture_backend": "pty_broker",
                "capture_id": capture_id,
                "terminal_source": "broker_vt",
                "broker_id": broker_session_id,
                "send_scope_id": broker_session_id,
                "broker_socket": broker_socket_str,
                "resume_identity_verified": True,
                "broker_owner_pid": deps.broker_pid(existing),
            },
        )
        if not registry_ok:
            fail_broker_resume(
                502,
                "broker_resume_registry_failed",
                "Existing broker ownership could not be stored durably.",
                fields={"session_id": broker_session_id, "outcome_indeterminate": False},
                pty_written_supplied=True,
                pty_written=False,
            )
            return
        if existing_tty and existing_log:
            deps.write_terminal_capture_mapping(
                existing_tty, existing_log, provider=provider, project=project, capture_id=capture_id
            )
        send_resume_applied(
            _spawn_helpers.build_broker_resume_response(
                provider=provider,
                native_id=native_id,
                broker_session_id=broker_session_id,
                project=project,
                tty=existing_tty,
                pid=existing_pid,
                terminal_log=existing_log,
                broker_id=deps.broker_session_id(existing),
                broker_socket=broker_socket_str,
                source_install_id=deps.get_source_install_id() if deps.get_source_install_id is not None else None,
            )
        )
        return

    match ProviderId.parse(provider):
        case ProviderId.OMP:
            command = f"exec {shlex.quote(omp_path)} --cwd {shlex.quote(project)} --resume {shlex.quote(native_id)}"
        case ProviderId.CLAUDE:
            claude_cmd = (
                deps.direct_claude_phone_command()
                if deps.direct_claude_phone_command is not None
                else None
            ) or "claude"
            command = f"{claude_cmd} --resume {shlex.quote(native_id)}"
        case ProviderId.ANTIGRAVITY:
            agy_bin = (
                deps.resolve_antigravity_executable()
                if deps.resolve_antigravity_executable is not None
                else None
            ) or "agy"
            settings_arg = (
                deps.antigravity_trusted_settings_arg(project)
                if deps.antigravity_trusted_settings_arg is not None
                else ""
            )
            command = f"exec {shlex.quote(agy_bin)} --resume {shlex.quote(native_id)}{settings_arg}"
        case ProviderId.CODEX | None:
            command = (
                f"exec codex resume -C {shlex.quote(project)} --add-dir {shlex.quote(project)} {shlex.quote(native_id)}"
                + (f" {shlex.quote(prompt)}" if prompt else "")
            )

    session: object | None = None
    ok = False
    reason: str | None = None
    outcome_indeterminate = False
    reconciled_after_unknown = False
    mark_resume_running()
    try:
        resume_env = {
            "PAIRLING_PHONE_SESSION": "1",
            "PAIRLING_BROKER_SESSION_ID": broker_session_id,
            "PAIRLING_AGENT_PROVIDER": provider,
        }
        if native_id and not native_id.startswith(("launch-", "pending-")):
            resume_env["PAIRLING_AGENT_SESSION_ID"] = native_id
        session = broker.spawn(
            session_id=broker_session_id,
            provider=provider,
            native_id=native_id,
            project=project,
            command=command,
            rows=30,
            columns=120,
            env=resume_env,
        )
        if not deps.broker_session_matches_spawn_request(
            session, broker_id=broker_session_id, provider=provider, native_id=native_id
        ):
            raise deps.drift_error_type(
                "spawned broker session identity does not match resume action"
            )
        ok = True
    except deps.broker_outcome_unknown_error_type as exc:
        session = deps.broker_reconcile_session_after_unknown(
            broker_session_id, provider=provider, native_id=native_id
        )
        if session is not None:
            reconciled_after_unknown = True
            ok = True
            reason = "resume response lost; reconciled by broker session id"
        else:
            outcome_indeterminate = True
            reason = f"resume outcome unknown: {str(exc)[:180]}"
    except Exception as exc:  # allow-swallow: broker resume failure logged and returned cleanly
        reason = f"{type(exc).__name__}: {exc}"

    if ok and session is not None:
        capture_id = secrets.token_hex(12)
        session_tty = deps.broker_slave_tty(session)
        session_log = deps.broker_raw_log_path(session)
        if provider == "omp":
            identity = (
                deps.wait_for_omp_resume_terminal_identity(
                    native_id, terminal_tty=session_tty, canonical_project=project
                )
                if session_tty
                else None
            )
        else:
            identity = deps.broker_spawn_provider_identity(
                session,
                broker_id=broker_session_id,
                provider=provider,
                native_id=native_id,
                project=project,
            )
        session_pid = coerce_int((identity or _EMPTY_MAP).get("pid")) or 0
        if identity is None:
            ok = False
            reason = f"{provider} resume could not prove one live exact provider process identity."
            outcome_indeterminate = reconciled_after_unknown
        if ok:
            registry_ok = deps.registry_upsert(
                provider,
                native_id,
                project,
                pid=session_pid,
                terminal_tty=session_tty,
                metadata={
                    "spawned_by": "phone-companion",
                    "resume_target": native_id,
                    "terminal_log": str(session_log) if session_log else None,
                    "capture_backend": "pty_broker",
                    "capture_id": capture_id,
                    "terminal_source": "broker_vt",
                    "broker_id": broker_session_id,
                    "send_scope_id": broker_session_id,
                    "broker_socket": broker_socket_str,
                    "resume_identity_verified": True,
                },
            )
            if not registry_ok:
                ok = False
                reason = "Resumed broker ownership could not be stored durably."
                outcome_indeterminate = reconciled_after_unknown
        if not ok:
            reason, outcome_indeterminate = _cleanup_failed_resume(
                broker=broker,
                broker_session_id=broker_session_id,
                base_reason=reason,
                reconciled_after_unknown=reconciled_after_unknown,
                deps=deps,
            )
        else:
            if session_tty and session_log:
                deps.write_terminal_capture_mapping(
                    session_tty,
                    session_log,
                    provider=provider,
                    project=project,
                    capture_id=capture_id,
                )
            deps.write_agent_turn_state(provider, native_id, "idle", event="resume")

    raw_log = deps.broker_raw_log_path(session) if session is not None else None
    _spawn_helpers.append_jsonl_audit(
        deps.home / ".claude" / "audit" / "resume-sessions.jsonl",
        {
            "ts": deps.time_fn(),
            "provider": provider,
            "project": project,
            "native_id": native_id,
            "tty": deps.broker_slave_tty(session) if session is not None else "",
            "pid": deps.broker_pid(session) if session is not None else 0,
            "terminal_log": str(raw_log) if raw_log else None,
            "capture_backend": "pty_broker",
            "terminal_source": "broker_vt",
            "broker_id": broker_session_id,
            "broker_socket": broker_socket_str,
            "ok": ok,
            "reason": reason,
            "via": "phone-companion",
        },
    )

    if not ok or session is None:
        fail_broker_resume(
            502,
            "broker_resume_outcome_unknown" if outcome_indeterminate else "broker_resume_failed",
            reason or "PTY broker resume failed",
            state="indeterminate" if outcome_indeterminate else "failed",
            fields={"session_id": broker_session_id, "outcome_indeterminate": outcome_indeterminate},
            pty_written_supplied=True,
            pty_written=None if outcome_indeterminate else False,
        )
        return

    first_prompt_scheduled = False
    if (
        prompt
        and provider in {"antigravity", "claude", "omp"}
        and deps.schedule_first_prompt_delivery is not None
    ):
        first_prompt_scheduled = deps.schedule_first_prompt_delivery(
            provider=provider,
            native_id=native_id,
            text=prompt,
            client_action_id=str(receipt_context.get("client_action_id") or ""),
            device_id=deps.get_auth_device_id() if deps.get_auth_device_id is not None else "",
        )

    send_resume_applied(
        _spawn_helpers.build_broker_resume_response(
            provider=provider,
            native_id=native_id,
            broker_session_id=broker_session_id,
            project=project,
            tty=deps.broker_slave_tty(session),
            pid=deps.broker_pid(session),
            terminal_log=raw_log,
            broker_id=broker_session_id,
            broker_socket=broker_socket_str,
            source_install_id=deps.get_source_install_id() if deps.get_source_install_id is not None else None,
            first_prompt_scheduled=first_prompt_scheduled,
        )
    )
