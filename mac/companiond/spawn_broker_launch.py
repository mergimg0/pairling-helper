"""Typed PTY broker session-spawn execution route."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, MutableMapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import spawn_helpers as _spawn_helpers
from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}


class _PtyBrokerLike(Protocol):
    def get(self, session_id: str) -> object | None: ...
    def spawn(self, **kwargs: object) -> object: ...
    def terminate(self, session_id: str, sig: int = ...) -> Mapping[str, object]: ...
    def register_alias(self, alias_id: str, target_id: str) -> object: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SpawnBrokerDeps:
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    get_device_id: Callable[[], object]
    spawn_source_install_id: Callable[[], str]
    wait_for_codex_spawn_identity: Callable[..., Mapping[str, object] | None]
    resolve_antigravity_spawn_native_id: Callable[..., str | None]
    resolve_omp_spawn_model: Callable[[Mapping[str, object] | None], str | None]
    schedule_spawn_first_prompt: Callable[..., tuple[bool, Mapping[str, object] | None]]
    invalidate_recent_projects_cache: Callable[[], None]
    bump_catalog_epoch: Callable[[], None]
    configured_spawn_model: Callable[[str], str | None]
    finalize_spawn_action: Callable[..., _Row]
    broker_is_current_runtime: Callable[[], bool]
    reserve_omp_terminal_session: Callable[[str], Mapping[str, object]]
    discard_omp_terminal_reservation: Callable[[str | None], None]
    qualified_session_id: Callable[[str, str], str]
    aperture_cli_command_for_context: Callable[[Mapping[str, object], str], str] | None
    reviewed_provider_launch_command: Callable[..., tuple[str, bool]]
    pretrust_claude_project: Callable[[str], None]
    claude_project_trust_error_type: type[Exception]
    broker_session_matches_spawn_request: Callable[..., bool]
    broker_reconcile_session_after_unknown: Callable[..., object | None]
    broker_spawn_provider_identity: Callable[..., Mapping[str, object] | None]
    wait_for_omp_spawn_terminal_identity: Callable[..., Mapping[str, object] | None]
    wait_for_codex_fresh_terminal_identity: Callable[..., Mapping[str, object] | None]
    promote_spawned_codex_identity: Callable[..., Mapping[str, object] | None]
    safe_agent_native_id: Callable[[str], bool]
    normalize_terminal_tty: Callable[[str], str]
    broker_slave_tty: Callable[[object], str]
    broker_raw_log_path: Callable[[object], Path | str | None]
    broker_pid: Callable[[object], int]
    registry_upsert: Callable[..., bool]
    write_terminal_capture_mapping: Callable[..., None]
    write_agent_turn_state: Callable[..., None]
    complete_spawn_success_fields: Callable[..., Mapping[str, object]]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    get_pty_broker_socket: Callable[[], object]
    drift_error_type: type[Exception]
    broker_outcome_unknown_error_type: type[Exception]
    broker_launch_meta: Mapping[str, str]
    home: Path
    time_fn: Callable[[], float]


def _resolve_broker_launch_command(
    *,
    provider: str,
    project: str,
    native_id: str,
    launch_context: Mapping[str, object] | None,
    reviewed_command: str,
    resolved_model: str | None,
    deps: SpawnBrokerDeps,
) -> tuple[str, Mapping[str, object] | None, str, str]:
    if launch_context is not None:
        generated = _as_map(launch_context.get("generated"))
        raw_env = generated.get("env")
        broker_env = cast(Mapping[str, object], raw_env) if isinstance(raw_env, dict) else None
        cmd = (
            deps.aperture_cli_command_for_context(launch_context, project)
            if deps.aperture_cli_command_for_context is not None
            else ""
        )
        return (
            cmd,
            broker_env,
            "aperture_cli_launch_unavailable",
            "Aperture CLI launch command unavailable",
        )
    if reviewed_command and provider != "omp":
        cmd = reviewed_command
    else:
        try:
            cmd, _interactive = deps.reviewed_provider_launch_command(
                provider,
                project,
                "broker",
                native_id=native_id,
                resolved_model=resolved_model,
            )
        except ValueError:
            cmd = ""
    return (
        cmd,
        None,
        "provider_spawn_backend_unavailable",
        f"{provider} has no reviewed broker launch command",
    )


def _verify_provider_spawn_identity(
    *,
    provider: str,
    project: str,
    native_id: str,
    session: object,
    provider_identity: Mapping[str, object],
    deps: SpawnBrokerDeps,
) -> tuple[bool, str | None, Mapping[str, object], str, Mapping[str, object] | None, bool]:
    """Return (ok, abort_or_reason, updated_identity, published_native_id, omp_identity, needs_abort)."""
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            codex_id = deps.wait_for_codex_spawn_identity(
                provider_identity, native_id=native_id, project=project
            )
            if codex_id is None:
                return (False, "broker launch did not produce one exact Codex terminal session identity", provider_identity, native_id, None, True)
            return True, None, codex_id, str(codex_id["native_id"]), None, False
        case ProviderId.OMP:
            omp_id = deps.wait_for_omp_spawn_terminal_identity(
                provider_identity, canonical_project=project, expected_native_id=native_id
            )
            probe_state = str((omp_id or _EMPTY_MAP).get("identity_probe_state") or "")
            adopted = str((omp_id or _EMPTY_MAP).get("native_id") or "")
            if probe_state != "exact" or not deps.safe_agent_native_id(adopted):
                return (False, "broker launch did not produce one exact OMP session identity", provider_identity, native_id, omp_id, True)
            return True, None, provider_identity, adopted, omp_id, False
        case ProviderId.ANTIGRAVITY:
            session_tty = deps.normalize_terminal_tty(
                str(provider_identity.get("tty") or deps.broker_slave_tty(session) or "")
            )
            agy_native = deps.resolve_antigravity_spawn_native_id(
                pid=coerce_int(provider_identity.get("pid")) or 0,
                tty=session_tty,
                project=project,
                started_at=coerce_float(provider_identity.get("started_at")) or 0.0,
            )
            if not agy_native:
                return (False, "broker launch did not produce an Antigravity terminal identity", provider_identity, native_id, None, False)
            return True, None, provider_identity, agy_native, None, False
        case ProviderId.CLAUDE | None:
            return True, None, provider_identity, native_id, None, False


def handle_spawn_session_broker(
    *,
    project: str,
    provider: str,
    launch_context: Mapping[str, object] | None = None,
    native_id_override: str | None = None,
    first_prompt: str = "",
    spawn_action_id: str = "",
    spawn_body_hash: str = "",
    requested_session_mode: str = "terminal",
    structured_fallback_reason: str | None = None,
    resolved_model: str | None = None,
    reviewed_command: str = "",
    deps: SpawnBrokerDeps,
) -> None:
    resolved_model = _text(resolved_model) or deps.configured_spawn_model(provider)
    spawn_device_id = deps.get_device_id()

    def fail_broker_spawn(
        status: int,
        code: str,
        message: str,
        *,
        state: str = "failed",
        backend: str = "pty_broker",
        outcome_indeterminate: bool = False,
        session_id: str | None = None,
        include_indeterminate_in_receipt: bool = True,
    ) -> None:
        receipt_fields: dict[str, object] = {}
        if session_id is not None:
            receipt_fields["session_id"] = session_id
        if include_indeterminate_in_receipt:
            receipt_fields["outcome_indeterminate"] = outcome_indeterminate
        receipt = deps.finalize_spawn_action(
            device_id=spawn_device_id, provider=provider, client_action_id=spawn_action_id or None,
            body_hash=spawn_body_hash, state=state, http_status=status, backend=backend,
            error_code=code, error_message=message, fields=receipt_fields,
        )
        extra: dict[str, object] = {"error_code": code, "outcome_indeterminate": outcome_indeterminate, "receipt": receipt}
        if session_id is not None:
            extra["session_id"] = session_id
        deps.reply_error(status, code, message, extra=extra)

    broker = deps.get_pty_broker()
    if broker is None:
        fail_broker_spawn(503, "broker_unavailable", "PTY broker unavailable")
        return
    if not deps.broker_is_current_runtime():
        fail_broker_spawn(
            409,
            "broker_requires_current_runtime",
            "New sessions require the current terminal broker. Control remains unavailable for a session owned by the previous runtime until it finishes.",
            state="rejected",
        )
        return

    capture_id = secrets.token_hex(12)
    native_id = native_id_override or ("launch-" + secrets.token_hex(8))
    omp_reservation_path: str | None = None
    if provider == "omp" and launch_context is None and native_id.startswith("launch-"):
        try:
            reservation = deps.reserve_omp_terminal_session(project)
        except Exception as error:  # allow-swallow: reservation failure returns 503 receipt
            fail_broker_spawn(
                503,
                "omp_session_reservation_failed",
                str(error)[:200] or "OMP could not reserve a final session identity.",
            )
            return
        native_id = str(reservation["native_session_id"])
        omp_reservation_path = str(reservation["session_path"])

    published_native_id = native_id
    omp_session_identity: Mapping[str, object] | None = None
    broker_session_id = deps.qualified_session_id(provider, native_id)
    command, broker_env, unavail_code, unavail_msg = _resolve_broker_launch_command(
        provider=provider,
        project=project,
        native_id=native_id,
        launch_context=launch_context,
        reviewed_command=reviewed_command,
        resolved_model=resolved_model,
        deps=deps,
    )
    if not command:
        deps.discard_omp_terminal_reservation(omp_reservation_path)
        fail_broker_spawn(503, unavail_code, unavail_msg)
        return

    if provider == "claude":
        try:
            deps.pretrust_claude_project(project)
        except deps.claude_project_trust_error_type as error:
            status = coerce_int(getattr(error, "status", None)) or 500
            code = str(getattr(error, "code", None) or "claude_project_trust_failed")
            fail_broker_spawn(
                status,
                code,
                str(error),
                state="rejected" if status == 409 else "failed",
                backend="claude_config",
            )
            return

    ok = False
    reason: str | None = None
    outcome_indeterminate = False
    session: object | None = None
    provider_identity: Mapping[str, object] | None = None
    reconciled_existing = False
    try:
        session = broker.get(broker_session_id)
        if session is not None:
            if not deps.broker_session_matches_spawn_request(
                session, broker_id=broker_session_id, provider=provider, native_id=native_id
            ):
                raise deps.drift_error_type(
                    "existing broker session identity does not match spawn action"
                )
            ok = True
            reconciled_existing = True
            reason = "existing spawn action reconciled by broker session id"
        else:
            spawn_env = {
                **(broker_env or _EMPTY_MAP),
                "PAIRLING_PHONE_SESSION": "1",
                "PAIRLING_BROKER_SESSION_ID": broker_session_id,
                "PAIRLING_AGENT_PROVIDER": provider,
            }
            if native_id and not native_id.startswith(("launch-", "pending-")):
                spawn_env["PAIRLING_AGENT_SESSION_ID"] = native_id
            session = broker.spawn(
                session_id=broker_session_id,
                provider=provider,
                native_id=native_id,
                project=project,
                command=command,
                rows=30,
                columns=120,
                env=spawn_env,
            )
            if not deps.broker_session_matches_spawn_request(
                session, broker_id=broker_session_id, provider=provider, native_id=native_id
            ):
                raise deps.drift_error_type(
                    "spawned broker session identity does not match spawn action"
                )
            ok = True
    except deps.broker_outcome_unknown_error_type as exc:
        session = deps.broker_reconcile_session_after_unknown(
            broker_session_id, provider=provider, native_id=native_id
        )
        if session is not None:
            reconciled_existing = True
            ok = True
            reason = "spawn response lost; reconciled by broker session id"
        else:
            outcome_indeterminate = True
            reason = f"spawn outcome unknown: {str(exc)[:180]}"
    except Exception as exc:  # allow-swallow: broker spawn exceptions recorded in audit and receipt
        reason = f"{type(exc).__name__}: {exc}"

    def abort_broker_spawn(base_reason: str) -> None:
        nonlocal ok, reason, outcome_indeterminate
        ok = False
        cleanup = _spawn_helpers.cleanup_failed_broker_spawn(
            broker,
            broker_session_id,
            base_reason=base_reason,
            reconciled_existing=reconciled_existing,
        )
        reason = cleanup.reason
        if isinstance(cleanup, _spawn_helpers.CleanupIndeterminate):
            outcome_indeterminate = True

    if ok and session is not None:
        provider_identity = deps.broker_spawn_provider_identity(
            session,
            broker_id=broker_session_id,
            provider=provider,
            native_id=native_id,
            project=project,
        )
        if provider_identity is None:
            abort_broker_spawn("broker launch did not produce one live exact provider process")
        else:
            id_ok, id_reason, provider_identity, published_native_id, omp_session_identity, needs_abort = (
                _verify_provider_spawn_identity(
                    provider=provider,
                    project=project,
                    native_id=native_id,
                    session=session,
                    provider_identity=provider_identity,
                    deps=deps,
                )
            )
            if not id_ok:
                if needs_abort:
                    abort_broker_spawn(id_reason or "broker launch identity check failed")
                else:
                    ok = False
                    reason = id_reason

    process_started_at = coerce_float((provider_identity or _EMPTY_MAP).get("started_at")) or 0.0
    source_install_id = deps.spawn_source_install_id()
    if not resolved_model and launch_context is not None:
        resolved_model = _text(_as_map(launch_context.get("model")).get("fqn")) or None
    if ok and provider == "omp" and not resolved_model:
        resolved_model = deps.resolve_omp_spawn_model(omp_session_identity)
    codex_pending_identity = _spawn_helpers.is_codex_pending_identity(
        provider, published_native_id, provider_identity
    )
    codex_final_identity = _spawn_helpers.is_codex_final_identity(provider, provider_identity)
    if ok and (
        process_started_at <= 0
        or (provider not in {"omp", "antigravity"} and not _text(resolved_model))
        or not source_install_id
        or (published_native_id.startswith(("pending-", "launch-")) and not codex_pending_identity)
        or (provider == "codex" and not (codex_pending_identity or codex_final_identity))
    ):
        ok = False
        reason = "provider launch did not produce complete model and process birth evidence"

    broker_socket_str = str(deps.get_pty_broker_socket())
    if ok and session is not None and provider_identity is not None:
        session_tty = deps.broker_slave_tty(session)
        session_log = deps.broker_raw_log_path(session)
        session_pid = coerce_int(provider_identity.get("pid")) or 0
        launch_meta = _spawn_helpers.build_aperture_launch_meta(provider, launch_context)
        codex_metadata = (
            _spawn_helpers.build_codex_registry_metadata(
                provider_identity,
                native_id=native_id,
                published_native_id=published_native_id,
                session_tty=session_tty,
                broker_mode=True,
                codex_pending_identity=codex_pending_identity,
            )
            if provider == "codex"
            else _EMPTY_MAP
        )
        omp_metadata = _spawn_helpers.build_omp_registry_metadata(
            omp_session_identity,
            launch_native_id=native_id,
            fallback_tty=str(
                provider_identity.get("provider_tty") or provider_identity.get("tty") or session_tty
            ),
            include_broker_native_id=True,
        )
        antigravity_metadata = (
            _spawn_helpers.build_antigravity_registry_metadata(
                published_native_id,
                launch_native_id=native_id,
                provider_tty=deps.normalize_terminal_tty(
                    str(
                        provider_identity.get("provider_tty")
                        or provider_identity.get("tty")
                        or session_tty
                    )
                ),
                include_broker_native_id=True,
            )
            if provider == "antigravity"
            else _EMPTY_MAP
        )
        registry_ok = deps.registry_upsert(
            provider, published_native_id, project, pid=session_pid, terminal_tty=session_tty,
            metadata={
                "terminal_log": str(session_log) if session_log else None,
                "capture_backend": "pty_broker", "capture_id": capture_id,
                "broker_id": broker_session_id, "send_scope_id": broker_session_id,
                "broker_socket": broker_socket_str, "spawn_action_id": spawn_action_id or None,
                "model": resolved_model, "first_prompt": first_prompt or None,
                "terminal_title": Path(project).name or provider.title(),
                "process_started_at": process_started_at, "source_install_id": source_install_id,
                "transcript_state": _spawn_helpers.transcript_state_for_spawn(
                    provider, codex_pending_identity=codex_pending_identity
                ),
                "spawn_body_hash": spawn_body_hash or None,
                **codex_metadata, **omp_metadata, **antigravity_metadata, **launch_meta,
                "broker_owner_pid": deps.broker_pid(session),
            },
        )
        if not registry_ok:
            abort_broker_spawn("Spawned broker ownership could not be stored durably.")
        else:
            if session_tty and session_log:
                deps.write_terminal_capture_mapping(
                    session_tty, session_log, provider=provider, project=project, capture_id=capture_id,
                )
            if provider in {"codex", "omp", "antigravity"}:
                with suppress(Exception):
                    _ = broker.register_alias(
                        deps.qualified_session_id(provider, published_native_id), broker_session_id
                    )
            if provider == "codex":
                deps.write_agent_turn_state("codex", published_native_id, "idle", event="spawn")

    raw_log = deps.broker_raw_log_path(session) if session is not None else None
    _spawn_helpers.append_jsonl_audit(
        deps.home / ".claude" / "audit" / "spawn-sessions.jsonl",
        {
            "ts": deps.time_fn(), "project": project, "provider": provider,
            "native_id": published_native_id,
            "tty": deps.broker_slave_tty(session) if session is not None else "",
            "pid": coerce_int((provider_identity or _EMPTY_MAP).get("pid")) or 0,
            "terminal_log": str(raw_log) if raw_log else None,
            "capture_backend": "pty_broker", "broker_id": broker_session_id,
            "broker_socket": broker_socket_str, "ok": ok, "reason": reason,
            "via": "pairling" if launch_context is not None else "phone-companion",
            "launch_strategy": "aperture_cli" if launch_context is not None else "direct_pairling",
            "aperture": _spawn_helpers.build_aperture_summary(launch_context),
        },
    )

    if not ok or session is None or provider_identity is None:
        deps.discard_omp_terminal_reservation(omp_reservation_path)
        fail_broker_spawn(
            502,
            "broker_spawn_outcome_unknown" if outcome_indeterminate else "broker_spawn_failed",
            reason or "PTY broker spawn failed",
            state="indeterminate" if outcome_indeterminate else "failed",
            outcome_indeterminate=outcome_indeterminate,
            session_id=broker_session_id,
        )
        return

    first_prompt_scheduled, first_prompt_delivery = deps.schedule_spawn_first_prompt(
        provider=provider,
        native_id=published_native_id,
        first_prompt=first_prompt,
        client_action_id=spawn_action_id or None,
        device_id=spawn_device_id,
        sync_wait=provider == "codex" and codex_pending_identity,
    )
    if provider == "codex" and codex_pending_identity and first_prompt:
        exact_codex_id = deps.wait_for_codex_fresh_terminal_identity(
            provider_identity, canonical_project=project
        )
        promoted_row = (
            deps.promote_spawned_codex_identity(exact_codex_id, project, process_started_at)
            if exact_codex_id is not None
            else None
        )
        if promoted_row is None or exact_codex_id is None:
            fail_broker_spawn(
                502,
                "spawn_identity_outcome_unknown",
                "Codex accepted the initial terminal write, but its final session identity could not be confirmed.",
                state="indeterminate",
                outcome_indeterminate=True,
                session_id=broker_session_id,
            )
            return
        provider_identity = exact_codex_id
        published_native_id = str(exact_codex_id["native_id"])
        codex_pending_identity = False
        with suppress(Exception):
            _ = broker.register_alias(
                deps.qualified_session_id("codex", published_native_id), broker_session_id
            )

    response: dict[str, object] = {
        "ok": True, "deduped": reconciled_existing,
        "first_prompt_scheduled": first_prompt_scheduled,
        "first_prompt_delivery_state": (
            first_prompt_delivery.get("state") if isinstance(first_prompt_delivery, dict) else None
        ),
        "project": project, "provider": provider, "native_id": published_native_id,
        "session_id": deps.qualified_session_id(provider, published_native_id),
        "send_scope_id": broker_session_id, "session_mode": "terminal",
        "requested_session_mode": requested_session_mode,
        "structured_fallback_reason": structured_fallback_reason,
        "terminal_backed": True, "spawn_backend": "broker",
        "tty": deps.broker_slave_tty(session),
        "pid": coerce_int(provider_identity.get("pid")) or 0,
        "terminal_log": str(raw_log) if raw_log else None,
        **deps.broker_launch_meta,
        "broker_id": broker_session_id, "broker_socket": broker_socket_str,
        "launch_strategy": "aperture_cli" if launch_context is not None else "direct_pairling",
        "aperture": _spawn_helpers.build_aperture_summary(launch_context, include_generated=True),
        "attach_command": f"pairling attach {broker_session_id}",
    }
    try:
        response.update(
            deps.complete_spawn_success_fields(
                provider=provider,
                native_id=published_native_id,
                project=project,
                resolved_model=str(resolved_model or ""),
                first_prompt=first_prompt,
                initial_turn_state="idle",
                source_install_id=source_install_id,
                started_at=process_started_at,
                transcript_state=_spawn_helpers.transcript_state_for_spawn(
                    provider, codex_pending_identity=codex_pending_identity
                ),
                process_identity={
                    "pid": coerce_int(provider_identity.get("pid")) or 0,
                    "process_started_at": process_started_at,
                    "broker_id": broker_session_id,
                    "identity_probe_state": provider_identity.get("identity_probe_state"),
                    "identity_probe_source": provider_identity.get("identity_probe_source"),
                },
            )
        )
    except ValueError as error:
        fail_broker_spawn(
            502,
            "spawn_identity_incomplete",
            str(error),
            session_id=broker_session_id,
            include_indeterminate_in_receipt=False,
        )
        return

    receipt = deps.finalize_spawn_action(
        device_id=spawn_device_id,
        provider=provider,
        client_action_id=spawn_action_id or None,
        body_hash=spawn_body_hash,
        state="applied",
        http_status=200,
        backend="pty_broker",
        fields={key: value for key, value in response.items() if key != "deduped"},
    )
    deps.bump_catalog_epoch()
    deps.invalidate_recent_projects_cache()
    response["receipt"] = receipt
    deps.send_json(response)
