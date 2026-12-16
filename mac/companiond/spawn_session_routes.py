"""Typed /spawn-session entrypoint and Terminal.app spawn execution."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

import spawn_helpers as _spawn_helpers
import terminal_input_ops as _terminal_input_ops
from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId
from spawn_session_plan import (
    SpawnContext,
    SpawnPlan,
    SpawnSessionDeps,
    as_map,
    earlier_start_left_nothing_running,
    handle_existing_registry_spawn,
    handle_managed_spawn,
    text,
    validate_spawn_request,
)

type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


def _verify_terminal_app_identity(
    *,
    ctx: SpawnContext,
    plan: SpawnPlan,
    tty: str,
    omp_reserved_native_id: str | None,
) -> tuple[
    Mapping[str, object],
    Mapping[str, object] | None,
    Mapping[str, object] | None,
    str,
    int,
]:
    deps = ctx.deps
    native_id = plan.deterministic_native_id
    terminal_identity = deps.wait_for_provider_terminal_identity(tty, ctx.provider) if tty else None
    pid = coerce_int((terminal_identity or _EMPTY_MAP).get("pid")) or 0
    if pid <= 0:
        return (
            _spawn_helpers.indeterminate_terminal_result(
                "Terminal opened, but the provider process identity could not be verified."
            ),
            terminal_identity,
            None,
            native_id,
            pid,
        )
    match ProviderId.parse(ctx.provider):
        case ProviderId.CODEX:
            codex_id = deps.wait_for_codex_spawn_identity(
                terminal_identity, native_id=native_id, project=plan.project
            )
            if codex_id is None:
                return (
                    _spawn_helpers.indeterminate_terminal_result(
                        "Terminal opened, but Codex's exact session identity could not be verified."
                    ),
                    terminal_identity,
                    None,
                    native_id,
                    pid,
                )
            return (
                {"ok": True},
                codex_id,
                None,
                str(codex_id["native_id"]),
                coerce_int(codex_id.get("pid")) or pid,
            )
        case ProviderId.OMP:
            omp_id = deps.wait_for_omp_spawn_terminal_identity(
                terminal_identity,
                canonical_project=plan.project,
                expected_native_id=omp_reserved_native_id,
            )
            probe_state = str((omp_id or _EMPTY_MAP).get("identity_probe_state") or "")
            adopted = str((omp_id or _EMPTY_MAP).get("native_id") or "")
            if probe_state != "exact" or not deps.safe_agent_native_id(adopted):
                return (
                    _spawn_helpers.indeterminate_terminal_result(
                        "Terminal opened, but OMP's exact session identity could not be verified."
                    ),
                    terminal_identity,
                    omp_id,
                    native_id,
                    pid,
                )
            return {"ok": True}, terminal_identity, omp_id, adopted, pid
        case ProviderId.ANTIGRAVITY:
            agy_tty = deps.normalize_terminal_tty(
                str((terminal_identity or _EMPTY_MAP).get("provider_tty") or tty)
            )
            agy_native = deps.resolve_antigravity_spawn_native_id(
                pid=pid,
                tty=agy_tty,
                project=plan.project,
                started_at=coerce_float((terminal_identity or _EMPTY_MAP).get("started_at")) or 0.0,
            )
            if not agy_native:
                return (
                    _spawn_helpers.indeterminate_terminal_result(
                        "Terminal opened, but Antigravity's terminal identity could not be verified."
                    ),
                    terminal_identity,
                    None,
                    native_id,
                    pid,
                )
            return {"ok": True}, terminal_identity, None, agy_native, pid
        case ProviderId.CLAUDE | None:
            return {"ok": True}, terminal_identity, None, native_id, pid


def _handle_terminal_app_spawn(
    *,
    ctx: SpawnContext,
    plan: SpawnPlan,
    reviewed_terminal_command: str,
    reviewed_terminal_interactive_shell: bool,
) -> None:
    deps = ctx.deps
    omp_reservation_path: str | None = None
    omp_reserved_native_id: str | None = None
    resolved_model = plan.resolved_model
    if ctx.provider == "omp":
        try:
            reservation = deps.reserve_omp_terminal_session(plan.project)
            omp_reservation_path = str(reservation["session_path"])
            omp_reserved_native_id = str(reservation["native_session_id"])
            reviewed_terminal_command, reviewed_terminal_interactive_shell = (
                deps.reviewed_provider_launch_command(
                    ctx.provider,
                    plan.project,
                    plan.spawn_backend,
                    native_id=omp_reserved_native_id,
                    resolved_model=resolved_model,
                )
            )
        except (OSError, ValueError) as error:
            deps.discard_omp_terminal_reservation(omp_reservation_path)
            ctx.reject(
                503,
                "omp_session_reservation_failed",
                str(error)[:200] or "OMP could not reserve a final session identity.",
                state="failed",
            )
            return

    capture_id = hashlib.sha256(
        f"{ctx.device_id}\0{ctx.client_action_id}\0{ctx.provider}".encode()
    ).hexdigest()[:24]
    capture_log_path: Path = deps.terminal_capture_dir / f"{ctx.provider}-{capture_id}.log"
    terminal_env: dict[str, str] = {
        "PAIRLING_PHONE_SESSION": "1",
        "PAIRLING_AGENT_PROVIDER": ctx.provider,
    }
    known_native_id = omp_reserved_native_id or plan.deterministic_native_id
    if known_native_id and not known_native_id.startswith(("launch-", "pending-")):
        terminal_env["PAIRLING_AGENT_SESSION_ID"] = known_native_id
    shell_cmd = deps.terminal_script_command(
        capture_log_path,
        reviewed_terminal_command,
        interactive_shell=reviewed_terminal_interactive_shell,
        extra_env=terminal_env,
    )
    basename = os.path.basename(plan.project.rstrip("/")) or ctx.provider
    title = f"{ctx.provider}:{basename}" if ctx.provider == "codex" else basename
    result: Mapping[str, object] = deps.start_pairling_terminal_session(shell_cmd, title)
    if not result.get("ok") and not result.get("outcome_indeterminate"):
        deps.discard_omp_terminal_reservation(omp_reservation_path)

    tty = text(result.get("tty")) if result.get("ok") else ""
    pid = 0
    terminal_identity: Mapping[str, object] | None = None
    omp_session_identity: Mapping[str, object] | None = None
    native_id = plan.deterministic_native_id
    if result.get("ok"):
        id_res, terminal_identity, omp_session_identity, native_id, pid = (
            _verify_terminal_app_identity(
                ctx=ctx, plan=plan, tty=tty, omp_reserved_native_id=omp_reserved_native_id
            )
        )
        if not id_res.get("ok"):
            result = id_res

    spawn_success_fields: Mapping[str, object] = _EMPTY_MAP
    process_started_at = coerce_float((terminal_identity or _EMPTY_MAP).get("started_at")) or 0.0
    source_install_id = deps.spawn_source_install_id()
    codex_pending_identity = _spawn_helpers.is_codex_pending_identity(
        ctx.provider, str(native_id), terminal_identity
    )
    if result.get("ok") and ctx.provider == "omp" and not resolved_model:
        resolved_model = deps.resolve_omp_spawn_model(omp_session_identity)
    if result.get("ok"):
        try:
            spawn_success_fields = deps.complete_spawn_success_fields(
                provider=ctx.provider,
                native_id=native_id,
                project=plan.project,
                resolved_model=str(resolved_model or ""),
                first_prompt=plan.first_prompt,
                initial_turn_state="idle",
                source_install_id=source_install_id,
                started_at=process_started_at,
                transcript_state=_spawn_helpers.transcript_state_for_spawn(
                    ctx.provider, codex_pending_identity=codex_pending_identity
                ),
                process_identity={
                    "pid": pid,
                    "process_started_at": process_started_at,
                    "identity_probe_state": (terminal_identity or _EMPTY_MAP).get(
                        "identity_probe_state"
                    ),
                    "identity_probe_source": (terminal_identity or _EMPTY_MAP).get(
                        "identity_probe_source"
                    ),
                    "terminal_tty": tty,
                },
            )
        except ValueError as error:
            result = _spawn_helpers.indeterminate_terminal_result(str(error))

    if result.get("ok"):
        if tty:
            deps.write_terminal_capture_mapping(
                tty, capture_log_path, provider=ctx.provider, project=plan.project, capture_id=capture_id,
            )
        send_scope_id = deps.qualified_session_id(ctx.provider, native_id)
        codex_metadata = (
            _spawn_helpers.build_codex_registry_metadata(
                terminal_identity,
                native_id=plan.deterministic_native_id,
                published_native_id=native_id,
                session_tty=tty,
                broker_mode=False,
                codex_pending_identity=codex_pending_identity,
            )
            if ctx.provider == "codex"
            else _EMPTY_MAP
        )
        omp_metadata = _spawn_helpers.build_omp_registry_metadata(
            omp_session_identity,
            launch_native_id=plan.deterministic_native_id,
            fallback_tty=str((terminal_identity or _EMPTY_MAP).get("provider_tty") or ""),
            include_broker_native_id=False,
        )
        antigravity_metadata = (
            _spawn_helpers.build_antigravity_registry_metadata(
                str(native_id), launch_native_id=plan.deterministic_native_id
            )
            if ctx.provider == "antigravity"
            else _EMPTY_MAP
        )
        registry_written = deps.registry_upsert(
            ctx.provider,
            native_id,
            plan.project,
            pid=pid,
            terminal_tty=tty,
            metadata={
                "spawned_by": "pairling", "launch_strategy": "direct_pairling",
                "launch_visibility": "visible_terminal", "terminal_title": title,
                "terminal_log": str(capture_log_path), "capture_backend": "script",
                "terminal_source": "terminal_app_contents", "capture_id": capture_id or None,
                "send_scope_id": send_scope_id, "spawn_action_id": ctx.client_action_id,
                "spawn_body_hash": ctx.spawn_body_hash, "model": resolved_model,
                "first_prompt": plan.first_prompt or None, "process_started_at": process_started_at,
                "source_install_id": source_install_id, **codex_metadata,
                "transcript_state": _spawn_helpers.transcript_state_for_spawn(
                    ctx.provider, codex_pending_identity=codex_pending_identity
                ),
                **deps.provider_terminal_identity_metadata(terminal_identity),
                **omp_metadata, **antigravity_metadata,
            },
            working_on=f"New {ctx.provider.title()} session",
        )
        if not registry_written:
            result = _spawn_helpers.indeterminate_terminal_result(
                "Terminal opened, but Pairling could not store its control identity. Do not launch it again.",
                registry_unavailable=True,
            )
        elif ctx.provider == "codex":
            deps.write_agent_turn_state("codex", native_id, "idle", event="spawn")

    _spawn_helpers.append_jsonl_audit(
        deps.home / ".claude" / "audit" / "spawn-sessions.jsonl",
        {
            "ts": deps.time_fn(), "project": plan.project, "provider": ctx.provider,
            "native_id": native_id, "tty": tty, "pid": pid,
            "terminal_log": str(capture_log_path), "capture_backend": "script",
            "ok": result.get("ok", False), "reason": result.get("reason"),
            "via": "phone-companion",
        },
    )

    if not result.get("ok"):
        outcome_indeterminate = bool(result.get("outcome_indeterminate"))
        error_code = (
            "terminal_spawn_registry_unavailable"
            if result.get("registry_unavailable")
            else ("terminal_spawn_outcome_unknown" if outcome_indeterminate else "terminal_spawn_failed")
        )
        message = str(result.get("reason") or "Terminal session launch failed.")
        qualified_id = deps.qualified_session_id(ctx.provider, native_id)
        receipt = deps.finalize_spawn_action(
            device_id=ctx.device_id,
            provider=ctx.provider,
            client_action_id=ctx.client_action_id,
            body_hash=ctx.spawn_body_hash,
            state="indeterminate" if outcome_indeterminate else "failed",
            http_status=502,
            backend="terminal_app",
            error_code=error_code,
            error_message=message,
            fields={
                "native_id": native_id,
                "session_id": qualified_id,
                "outcome_indeterminate": outcome_indeterminate,
            },
        )
        deps.reply_error(
            502,
            error_code,
            message,
            extra={
                "error_code": error_code,
                "native_id": native_id,
                "session_id": qualified_id,
                "outcome_indeterminate": outcome_indeterminate,
                "receipt": receipt,
            },
        )
        return

    fp_scheduled, fp_delivery = deps.schedule_spawn_first_prompt(
        provider=ctx.provider,
        native_id=native_id,
        first_prompt=plan.first_prompt,
        client_action_id=ctx.client_action_id,
        device_id=ctx.device_id,
        sync_wait=ctx.provider == "codex" and codex_pending_identity,
    )
    if ctx.provider == "codex" and codex_pending_identity and plan.first_prompt:
        exact_codex_id = deps.wait_for_codex_fresh_terminal_identity(
            terminal_identity, canonical_project=plan.project
        )
        promoted_row = (
            deps.promote_spawned_codex_identity(exact_codex_id, plan.project, process_started_at)
            if exact_codex_id is not None
            else None
        )
        if promoted_row is None or exact_codex_id is None:
            message = "Codex accepted the initial terminal write, but its final session identity could not be confirmed."
            qualified_id = deps.qualified_session_id(ctx.provider, native_id)
            receipt = deps.finalize_spawn_action(
                device_id=ctx.device_id,
                provider=ctx.provider,
                client_action_id=ctx.client_action_id,
                body_hash=ctx.spawn_body_hash,
                state="indeterminate",
                http_status=502,
                backend="terminal_app",
                error_code="spawn_identity_outcome_unknown",
                error_message=message,
                fields={"session_id": qualified_id, "outcome_indeterminate": True},
            )
            deps.reply_error(
                502,
                "spawn_identity_outcome_unknown",
                message,
                extra={
                    "error_code": "spawn_identity_outcome_unknown",
                    "native_id": native_id,
                    "session_id": qualified_id,
                    "outcome_indeterminate": True,
                    "receipt": receipt,
                },
            )
            return
        terminal_identity = exact_codex_id
        native_id = str(exact_codex_id["native_id"])
        spawn_success_fields = deps.complete_spawn_success_fields(
            provider=ctx.provider,
            native_id=native_id,
            project=plan.project,
            resolved_model=str(resolved_model or ""),
            first_prompt=plan.first_prompt,
            initial_turn_state="idle",
            source_install_id=source_install_id,
            started_at=process_started_at,
            transcript_state="created",
            process_identity={
                "pid": pid,
                "process_started_at": process_started_at,
                "identity_probe_state": "exact",
                "identity_probe_source": "fresh_terminal_process",
                "terminal_tty": tty,
            },
        )

    response: dict[str, object] = {
        "ok": True,
        "deduped": bool(result.get("reconciled_after_unknown")),
        "first_prompt_scheduled": fp_scheduled,
        "first_prompt_delivery_state": (
            fp_delivery.get("state") if isinstance(fp_delivery, dict) else None
        ),
        "project": plan.project,
        "provider": ctx.provider,
        "native_id": native_id,
        "session_id": deps.qualified_session_id(ctx.provider, native_id),
        "send_scope_id": deps.qualified_session_id(ctx.provider, native_id),
        "session_mode": "terminal",
        "requested_session_mode": ctx.session_mode,
        "structured_fallback_reason": None,
        "terminal_backed": True,
        "spawn_backend": "terminal_app",
        "tty": tty,
        "pid": pid,
        "terminal_log": str(capture_log_path), "capture_backend": "script",
        "terminal_source": "terminal_app_contents",
        "launch_strategy": "direct_pairling",
        "launch_visibility": "visible_terminal",
        "attach_command": None,
        **spawn_success_fields,
    }
    deps.bump_catalog_epoch()
    deps.invalidate_recent_projects_cache()
    ctx.send_applied(response, backend="terminal_app")


def handle_spawn_session(handler: object, q: _Query, *, deps: SpawnSessionDeps) -> None:
    content_type = str(deps.get_header("Content-Type") or "").lower()
    raw_body = deps.read_body() or b"{}" if "application/json" in content_type else b"{}"
    payload: Mapping[str, object] = _EMPTY_MAP
    payload_error: tuple[str, str] | None = None
    if "application/json" in content_type:
        payload, payload_error = _terminal_input_ops.parse_json_object_body(raw_body)

    query_material = {
        key: list(q.get(key, []))
        for key in (
            "project",
            "provider",
            "provider_id",
            "launch_strategy",
            "spawn_backend",
            "provider_profile_id",
        )
        if q.get(key)
    }
    aperture_payload = as_map(payload.get("aperture"))
    body_provider = text(payload.get("provider")).lower()
    body_provider_id = text(payload.get("provider_id")).lower()
    q_prov = q.get("provider", ["claude"])
    provider = (
        body_provider_id
        or body_provider
        or str(aperture_payload.get("client_id") or "").lower()
        or str(q_prov[0] if q_prov else "claude").lower()
    )

    def settle(earlier: Mapping[str, object]) -> bool:
        return earlier_start_left_nothing_running(earlier, provider=provider, deps=deps)

    mutation = deps.begin_receipted_mutation(
        handler,
        receipt_scope="spawn_session",
        action_kind="spawn_session",
        material={"body_sha256": hashlib.sha256(raw_body).hexdigest(), "query": query_material},
        action_label="session launch",
        settle_indeterminate=settle,
    )
    if mutation is None:
        return

    q_ls = q.get("launch_strategy", ["direct_pairling"])
    q_sm = q.get("session_mode", ["terminal"])
    q_proj = q.get("project", [""])
    ctx = SpawnContext(
        deps=deps,
        payload=payload,
        aperture_payload=aperture_payload,
        mutation=mutation,
        provider=provider,
        launch_strategy=text(
            payload.get("launch_strategy") or (q_ls[0] if q_ls else "direct_pairling") or "direct_pairling"
        ).lower(),
        session_mode=text(
            payload.get("session_mode") or (q_sm[0] if q_sm else "terminal") or "terminal"
        ).lower(),
        requested_spawn_backend=text(payload.get("spawn_backend")).lower(),
        provider_profile_id=text(payload.get("provider_profile_id")),
        project=text(payload.get("project") or (q_proj[0] if q_proj else "")),
        client_action_id=str(mutation["client_action_id"]),
        spawn_body_hash=str(mutation["body_hash"]),
        device_id=str(mutation["device_id"]),
    )

    plan = validate_spawn_request(
        ctx,
        payload_error=payload_error,
        body_provider=body_provider,
        body_provider_id=body_provider_id,
    )
    if plan is None:
        return
    if handle_existing_registry_spawn(ctx, plan):
        return

    allowed, retry = deps.inject_rate_check("__spawn_session__")
    if not allowed:
        ctx.reject(
            429,
            "rate_limited",
            f"rate limited, retry in {retry}s",
            fields={"retry_after": retry},
        )
        return

    reviewed_terminal_command = ""
    reviewed_terminal_interactive_shell = False
    if not plan.managed_spawn and ctx.launch_strategy == "direct_pairling" and ctx.provider != "omp":
        try:
            reviewed_terminal_command, reviewed_terminal_interactive_shell = (
                deps.reviewed_provider_launch_command(
                    ctx.provider,
                    plan.project,
                    plan.spawn_backend,
                    native_id=plan.deterministic_native_id,
                    resolved_model=plan.resolved_model,
                )
            )
        except ValueError:
            ctx.reject(
                503,
                "provider_spawn_backend_unavailable",
                f"{ctx.provider} has no available reviewed {plan.spawn_backend} launch command",
                state="failed",
            )
            return

    if plan.managed_spawn:
        handle_managed_spawn(ctx, plan)
        return

    aperture_launch_context: Mapping[str, object] | None = None
    if ctx.launch_strategy == "aperture_cli":
        try:
            aperture_launch_context = deps.aperture_cli_validate_launch_context(
                aperture_payload,
                plan.deterministic_native_id,
                home=deps.home,
                env=os.environ,
                write_config=True,
            )
        except Exception as exc:  # allow-swallow: aperture launch validation returns 400 receipt
            ctx.reject(400, "invalid_aperture_launch_context", str(exc)[:200])
            return

    if ctx.launch_strategy == "aperture_cli" or plan.spawn_backend == "broker":
        deps.handle_spawn_session_broker(
            plan.project,
            ctx.provider,
            launch_context=aperture_launch_context,
            native_id_override=plan.deterministic_native_id,
            first_prompt=plan.first_prompt,
            spawn_action_id=ctx.client_action_id,
            spawn_body_hash=ctx.spawn_body_hash,
            requested_session_mode=ctx.session_mode,
            structured_fallback_reason=None,
            resolved_model=plan.resolved_model,
            reviewed_command=reviewed_terminal_command
            if ctx.launch_strategy == "direct_pairling"
            else "",
        )
        return

    _handle_terminal_app_spawn(
        ctx=ctx,
        plan=plan,
        reviewed_terminal_command=reviewed_terminal_command,
        reviewed_terminal_interactive_shell=reviewed_terminal_interactive_shell,
    )
