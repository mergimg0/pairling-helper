"""Typed /spawn-session request planning, deduplication, and managed-provider dispatch."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Collection, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import spawn_helpers as _spawn_helpers
from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_FORBIDDEN_MANAGED_FIELDS = frozenset({
    "cwd",
    "profile",
    "provider_version",
    "provider_channel",
    "argv",
    "command",
    "env",
    "credentials",
})
_MODEL_RE = re.compile(r"[A-Za-z0-9._:/+-]{1,256}")


class _LaunchContractLike(Protocol):
    @property
    def backends(self) -> Collection[str]: ...


class _ManagedStoreLike(Protocol):
    def find_launch(
        self, client_action_id: str, spawn_body_hash: str
    ) -> Mapping[str, object] | None: ...


class _ManagedManagerLike(Protocol):
    def launch(self, **kwargs: object) -> Mapping[str, object]: ...


def text(value: object) -> str:
    return str(value).strip() if value else ""


def as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SpawnSessionDeps:
    read_body: Callable[[], bytes | None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    get_header: Callable[[str], object]
    handle_spawn_session_broker: Callable[..., None]
    spawn_source_install_id: Callable[[], str]
    wait_for_codex_spawn_identity: Callable[..., Mapping[str, object] | None]
    resolve_antigravity_spawn_native_id: Callable[..., str | None]
    resolve_omp_spawn_model: Callable[[Mapping[str, object] | None], str | None]
    schedule_spawn_first_prompt: Callable[..., tuple[bool, Mapping[str, object] | None]]
    invalidate_recent_projects_cache: Callable[[], None]
    bump_catalog_epoch: Callable[[], None]
    scan_provider_process_rows: Callable[[str], tuple[bool, Sequence[Mapping[str, object]]]]
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None]
    finalize_spawn_action: Callable[..., _Row]
    receipt_replay_response: Callable[[Mapping[str, object], Mapping[str, object]], tuple[_Row, int]]
    mark_receipted_mutation_running: Callable[..., None]
    sanitize_terminal_text_input: Callable[..., tuple[str, Mapping[str, object] | None]]
    terminal_text_max_chars: int
    valid_provider_filter: Callable[..., bool]
    unknown_provider_payload: Callable[[str], Mapping[str, object]]
    provider_supports: Callable[[str, str], bool]
    unsupported_provider_payload: Callable[[str, str], Mapping[str, object]]
    provider_visible: Callable[[str], bool]
    reviewed_terminal_launch_contract: Callable[[str], _LaunchContractLike | None]
    canonical_user_directory: Callable[..., str]
    spawn_claude_native_id: Callable[[str, str], str]
    configured_spawn_model: Callable[[str], str | None]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_row_for_spawn_action: Callable[[str, str, str], Mapping[str, object] | None]
    resolve_alias: Callable[[str, str], str]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    qualified_session_id: Callable[[str, str], str]
    complete_spawn_success_fields: Callable[..., Mapping[str, object]]
    durable_send_scope_id_from_row: Callable[..., str | None]
    inject_rate_check: Callable[..., tuple[bool, int]]
    reviewed_provider_launch_command: Callable[..., tuple[str, bool]]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    ensure_managed_manager: Callable[[], _ManagedManagerLike | None]
    managed_spawn_success_fields: Callable[[Mapping[str, object]], Mapping[str, object]]
    publish_session_event: Callable[[str, Mapping[str, object]], None]
    session_catalog_topic: str
    aperture_cli_validate_launch_context: Callable[..., Mapping[str, object]]
    reserve_omp_terminal_session: Callable[[str], Mapping[str, object]]
    discard_omp_terminal_reservation: Callable[[str | None], None]
    terminal_script_command: Callable[..., str]
    start_pairling_terminal_session: Callable[[str, str], Mapping[str, object]]
    wait_for_provider_terminal_identity: Callable[[str, str], Mapping[str, object] | None]
    wait_for_omp_spawn_terminal_identity: Callable[..., Mapping[str, object] | None]
    wait_for_codex_fresh_terminal_identity: Callable[..., Mapping[str, object] | None]
    promote_spawned_codex_identity: Callable[..., Mapping[str, object] | None]
    safe_agent_native_id: Callable[[str], bool]
    normalize_terminal_tty: Callable[[str], str]
    write_terminal_capture_mapping: Callable[..., None]
    provider_terminal_identity_metadata: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    registry_upsert: Callable[..., bool]
    write_agent_turn_state: Callable[..., None]
    managed_collision_error_type: type[Exception]
    managed_driver_unavailable_type: type[Exception]
    terminal_capture_dir: Path
    default_spawn_backend: Callable[[], str]
    home: Path
    time_fn: Callable[[], float]


@dataclass(slots=True)
class SpawnContext:
    deps: SpawnSessionDeps
    payload: Mapping[str, object]
    aperture_payload: Mapping[str, object]
    mutation: Mapping[str, object]
    provider: str
    launch_strategy: str
    session_mode: str
    requested_spawn_backend: str
    provider_profile_id: str
    project: str
    client_action_id: str
    spawn_body_hash: str
    device_id: str

    def reject(
        self,
        status: int,
        code: str,
        message: str,
        *,
        fields: Mapping[str, object] | None = None,
        state: str = "rejected",
    ) -> None:
        response_fields: dict[str, object] = {
            "provider": self.provider or None,
            "project": self.project or None,
            "launch_strategy": self.launch_strategy or None,
            "spawn_backend": self.requested_spawn_backend or None,
            "provider_profile_id": self.provider_profile_id or None,
            "outcome_indeterminate": state == "indeterminate",
            **(fields or _EMPTY_MAP),
        }
        receipt = self.deps.finalize_spawn_action(
            device_id=self.device_id,
            provider=self.provider or "unknown",
            client_action_id=self.client_action_id,
            body_hash=self.spawn_body_hash,
            state=state,
            http_status=status,
            backend="session_launcher",
            error_code=code,
            error_message=message,
            fields=response_fields,
        )
        body, response_status = self.deps.receipt_replay_response(
            receipt, {"ok": False, "deduped": False}
        )
        self.deps.send_json(body, status=response_status)

    def send_applied(self, response: MutableMapping[str, object], *, backend: str) -> None:
        response["receipt"] = self.deps.finalize_spawn_action(
            device_id=self.device_id,
            provider=self.provider,
            client_action_id=self.client_action_id,
            body_hash=self.spawn_body_hash,
            state="applied",
            http_status=200,
            backend=backend,
            fields={key: value for key, value in response.items() if key != "deduped"},
        )
        self.deps.send_json(response)


@dataclass(frozen=True, slots=True)
class SpawnPlan:
    first_prompt: str
    managed_spawn: bool
    spawn_backend: str
    project: str
    deterministic_native_id: str
    resolved_model: str | None


def earlier_start_left_nothing_running(
    earlier: Mapping[str, object],
    *,
    provider: str,
    deps: SpawnSessionDeps,
) -> bool:
    if as_map(earlier.get("receipt")).get("backend") not in {"terminal_app", "pty_broker"}:
        return False
    scan_ok, rows = deps.scan_provider_process_rows(provider)
    if not scan_ok:
        return False
    window_start = (coerce_float(earlier.get("created_at")) or 0.0) - 5.0
    window_end = (coerce_float(earlier.get("updated_at")) or 0.0) + 30.0
    for row in rows:
        started_at = coerce_float(row.get("started_at")) or 0.0
        if started_at <= 0 or window_start <= started_at <= window_end:
            return False
    return True


def validate_spawn_request(
    ctx: SpawnContext,
    *,
    payload_error: tuple[str, str] | None,
    body_provider: str,
    body_provider_id: str,
) -> SpawnPlan | None:
    deps = ctx.deps
    payload = ctx.payload
    if payload_error is not None:
        ctx.reject(400, payload_error[0], payload_error[1])
        return None
    if "native_id" in payload:
        ctx.reject(
            400,
            "server_owned_session_identity",
            "Provider session identity is assigned and verified by the Mac.",
        )
        return None
    first_prompt = text(payload.get("first_prompt"))
    if first_prompt:
        first_prompt, fp_err = deps.sanitize_terminal_text_input(
            first_prompt, allow_newline=True, max_chars=deps.terminal_text_max_chars
        )
        if fp_err:
            ctx.reject(
                coerce_int(fp_err.get("status")) or 400,
                str(fp_err["code"]),
                str(fp_err["message"]),
            )
            return None
    if ctx.launch_strategy not in {"direct_pairling", "aperture_cli"}:
        ctx.reject(
            400,
            "invalid_launch_strategy",
            "launch_strategy must be direct_pairling or aperture_cli",
        )
        return None
    if ctx.session_mode != "terminal":
        ctx.reject(
            400,
            "invalid_session_mode",
            "session_mode is terminal-only; use spawn_backend=managed_provider",
        )
        return None
    if body_provider and body_provider_id and body_provider != body_provider_id:
        ctx.reject(409, "provider_mismatch", "provider_id does not match provider")
        return None
    if ctx.requested_spawn_backend not in {"", "terminal_app", "broker", "managed_provider"}:
        ctx.reject(
            400,
            "invalid_spawn_backend",
            "spawn_backend must be terminal_app, broker, or managed_provider",
        )
        return None
    managed_spawn = ctx.requested_spawn_backend == "managed_provider"
    if managed_spawn and ctx.launch_strategy != "direct_pairling":
        ctx.reject(
            400,
            "managed_provider_launch_strategy_conflict",
            "managed_provider requires direct_pairling launch_strategy",
        )
        return None
    if managed_spawn and not ctx.provider_profile_id:
        ctx.reject(
            400,
            "managed_provider_profile_required",
            "provider_profile_id is required for managed_provider",
        )
        return None
    if not managed_spawn and ctx.provider_profile_id:
        ctx.reject(
            400,
            "provider_profile_backend_mismatch",
            "provider_profile_id is supported only by managed_provider",
        )
        return None
    if managed_spawn and _FORBIDDEN_MANAGED_FIELDS.intersection(payload):
        ctx.reject(
            400,
            "managed_provider_unsafe_override_rejected",
            "managed provider runtime identity is server-owned",
        )
        return None
    if not deps.valid_provider_filter(ctx.provider, allow_all=False):
        error = as_map(deps.unknown_provider_payload(ctx.provider or "empty").get("error"))
        ctx.reject(400, str(error["code"]), str(error["message"]), fields={"error": error})
        return None
    if not managed_spawn and not deps.provider_supports(ctx.provider, "spawn"):
        error = as_map(deps.unsupported_provider_payload(ctx.provider, "spawn").get("error"))
        ctx.reject(400, str(error["code"]), str(error["message"]), fields={"error": error})
        return None
    if not deps.provider_visible(ctx.provider):
        ctx.reject(409, "provider_hidden", f"{ctx.provider} is hidden in Pairling")
        return None
    if managed_spawn:
        spawn_backend = "managed_provider"
    elif ctx.launch_strategy == "aperture_cli":
        if ctx.requested_spawn_backend not in {"", "broker"}:
            ctx.reject(
                409,
                "aperture_spawn_backend_mismatch",
                "aperture_cli launches require the broker backend",
            )
            return None
        spawn_backend = "broker"
    else:
        spawn_backend = (
            ctx.requested_spawn_backend or deps.default_spawn_backend()
        ).lower()
        if spawn_backend not in {"terminal_app", "broker"}:
            ctx.reject(400, "invalid_spawn_backend", "spawn_backend must be terminal_app or broker")
            return None
        launch_contract = deps.reviewed_terminal_launch_contract(ctx.provider)
        if launch_contract is None or spawn_backend not in launch_contract.backends:
            ctx.reject(
                409,
                "provider_spawn_backend_unavailable",
                f"{ctx.provider} has no reviewed {spawn_backend} launch command",
            )
            return None
    if not ctx.project:
        ctx.reject(400, "project_required", "project required")
        return None
    if not ctx.project.startswith("/"):
        ctx.reject(400, "invalid_project", "project must be absolute path")
        return None
    if ".." in ctx.project.split("/"):
        ctx.reject(400, "path_traversal_rejected", "path traversal rejected")
        return None
    try:
        canonical_project = deps.canonical_user_directory(ctx.project, allow_tmp=True)
    except (ValueError, OSError) as exc:
        status, code, msg = _spawn_helpers.map_project_dir_exception(exc, ctx.project, style="spawn")
        ctx.reject(status, code, msg)
        return None
    ctx.project = canonical_project

    launch_native_id = (
        "launch-"
        + hashlib.sha256(f"{ctx.device_id}\0{ctx.client_action_id}".encode()).hexdigest()[:16]
    )
    match ProviderId.parse(ctx.provider):
        case ProviderId.CLAUDE:
            deterministic_native_id = deps.spawn_claude_native_id(ctx.device_id, ctx.client_action_id)
        case ProviderId.CODEX:
            deterministic_native_id = "pending-" + launch_native_id.removeprefix("launch-")
        case ProviderId.OMP | ProviderId.ANTIGRAVITY | None:
            deterministic_native_id = launch_native_id

    candidate_model = text(payload.get("model"))
    if candidate_model:
        if not _MODEL_RE.fullmatch(candidate_model) or candidate_model.startswith("-"):
            ctx.reject(400, "invalid_model", "model contains unsupported characters")
            return None
        resolved_model: str | None = candidate_model
    else:
        resolved_model = deps.configured_spawn_model(ctx.provider)

    return SpawnPlan(
        first_prompt=first_prompt,
        managed_spawn=managed_spawn,
        spawn_backend=spawn_backend,
        project=canonical_project,
        deterministic_native_id=deterministic_native_id,
        resolved_model=resolved_model,
    )


def handle_existing_registry_spawn(ctx: SpawnContext, plan: SpawnPlan) -> bool:
    deps = ctx.deps
    existing_native_id = plan.deterministic_native_id
    existing_row = deps.registry_get(ctx.provider, plan.deterministic_native_id)
    if existing_row is not None:
        existing_native_id = str(existing_row.get("native_id") or plan.deterministic_native_id)
    if existing_row is None:
        existing_row = deps.registry_row_for_spawn_action(
            ctx.provider, ctx.client_action_id, ctx.spawn_body_hash
        )
        if existing_row is not None:
            existing_native_id = str(existing_row.get("native_id") or "")
    if existing_row is None and ctx.provider in {"omp", "antigravity"}:
        existing_native_id = deps.resolve_alias(ctx.provider, plan.deterministic_native_id)
        existing_row = deps.registry_get(ctx.provider, existing_native_id)
    if existing_row is None:
        return False

    existing_metadata = deps.registry_metadata_from_row(existing_row)
    if (
        existing_metadata.get("spawn_action_id") != ctx.client_action_id
        or existing_metadata.get("spawn_body_hash") != ctx.spawn_body_hash
    ):
        ctx.reject(
            409,
            "idempotency_conflict",
            "This launch action ID is already bound to different session data.",
            fields={
                "native_id": plan.deterministic_native_id,
                "session_id": deps.qualified_session_id(ctx.provider, plan.deterministic_native_id),
            },
        )
        return True
    existing_broker_id = str(existing_metadata.get("broker_id") or "")
    try:
        existing_success_fields = deps.complete_spawn_success_fields(
            provider=ctx.provider,
            native_id=existing_native_id,
            project=plan.project,
            resolved_model=str(existing_metadata.get("model") or ""),
            first_prompt=plan.first_prompt,
            initial_turn_state=str(existing_row.get("state") or "idle"),
            source_install_id=str(existing_metadata.get("source_install_id") or ""),
            started_at=coerce_float(
                existing_metadata.get("process_started_at") or existing_row.get("started_at")
            )
            or 0.0,
            transcript_state=str(existing_metadata.get("transcript_state") or ""),
            process_identity={
                "pid": coerce_int(existing_row.get("pid")) or 0,
                "process_started_at": coerce_float(existing_metadata.get("process_started_at")) or 0.0,
                "broker_id": existing_broker_id or None,
            },
        )
    except ValueError as error:
        ctx.reject(409, "spawn_identity_incomplete", str(error), state="failed")
        return True
    fp_scheduled, fp_delivery = deps.schedule_spawn_first_prompt(
        provider=ctx.provider,
        native_id=existing_native_id,
        first_prompt=plan.first_prompt,
        client_action_id=ctx.client_action_id,
        device_id=ctx.device_id,
        sync_wait=True,
    )
    response: dict[str, object] = {
        "spawn_backend": "broker" if existing_broker_id else "terminal_app",
        "ok": True,
        "deduped": True,
        "first_prompt_scheduled": fp_scheduled,
        "first_prompt_delivery_state": (
            fp_delivery.get("state") if isinstance(fp_delivery, dict) else None
        ),
        "project": plan.project,
        "provider": ctx.provider,
        "native_id": existing_native_id,
        "session_id": deps.qualified_session_id(ctx.provider, existing_native_id),
        "send_scope_id": (
            deps.durable_send_scope_id_from_row(
                existing_row, provider=ctx.provider, native_id=existing_native_id
            )
            or deps.qualified_session_id(ctx.provider, existing_native_id)
        ),
        "tty": existing_row.get("terminal_tty") or "",
        "pid": coerce_int(existing_row.get("pid")) or 0,
        "terminal_log": existing_metadata.get("terminal_log"),
        "capture_backend": existing_metadata.get("capture_backend"),
        "terminal_source": existing_metadata.get("terminal_source")
        or ("broker_vt" if existing_broker_id else "terminal_app_contents"),
        "broker_id": existing_broker_id or None,
        "broker_socket": existing_metadata.get("broker_socket"),
        "launch_strategy": existing_metadata.get("launch_strategy") or ctx.launch_strategy,
        "launch_visibility": existing_metadata.get("launch_visibility"),
        "attach_command": f"pairling attach {existing_broker_id}" if existing_broker_id else None,
        **existing_success_fields,
    }
    ctx.send_applied(response, backend="pty_broker" if existing_broker_id else "terminal_app")
    return True


def handle_managed_spawn(ctx: SpawnContext, plan: SpawnPlan) -> None:
    deps = ctx.deps
    managed_store = deps.ensure_managed_store()
    manager = deps.ensure_managed_manager()
    try:
        existing_managed = (
            managed_store.find_launch(ctx.client_action_id, ctx.spawn_body_hash)
            if managed_store is not None
            else None
        )
    except deps.managed_collision_error_type as exc:
        ctx.reject(409, "managed_launch_idempotency_conflict", str(exc)[:200])
        return
    if existing_managed is not None:
        try:
            managed_fields = deps.managed_spawn_success_fields(existing_managed)
        except ValueError as error:
            ctx.reject(409, "spawn_identity_incomplete", str(error), state="failed")
            return
        response = _spawn_helpers.build_managed_spawn_response(
            existing_managed, deduped=True, success_fields=managed_fields
        )
        ctx.send_applied(response, backend="managed_provider")
        return
    try:
        if manager is None:
            raise deps.managed_driver_unavailable_type("managed provider session runtime is unavailable")
        source_install_id = deps.spawn_source_install_id()
        title = text(ctx.payload.get("title") or Path(plan.project).name or f"{ctx.provider} session")[
            :500
        ]

        def commit_managed_first_prompt(proof: Mapping[str, object]) -> None:
            deps.mark_receipted_mutation_running(
                ctx.mutation,
                provider_id=str(proof["provider_id"]),
                provider_version=str(proof["provider_version"]),
                provider_channel=str(proof["provider_channel"]),
                operation_id=str(proof["operation_id"]),
                binding_id=str(proof["binding_id"]),
                capability_generation=coerce_int(proof.get("capability_generation")) or 0,
                recovery_correlation={
                    "provider_operation_id": str(proof["provider_operation_id"]),
                    "provider_cursor": proof.get("provider_cursor"),
                },
            )

        managed_row = manager.launch(
            provider=ctx.provider,
            project=plan.project,
            title=title,
            source_install_id=source_install_id,
            provider_profile_id=ctx.provider_profile_id,
            first_prompt=plan.first_prompt or "",
            launch_action_id=ctx.client_action_id,
            launch_body_hash=ctx.spawn_body_hash,
            before_first_prompt=commit_managed_first_prompt,
        )
    except deps.managed_collision_error_type as exc:
        ctx.reject(409, "managed_session_id_collision", str(exc)[:200], state="failed")
        return
    except Exception as exc:  # allow-swallow: managed driver failures return structured rejection
        error_code = str(getattr(exc, "code", None) or "managed_provider_unavailable")
        outcome_indeterminate = bool(getattr(exc, "outcome_indeterminate", False))
        session_id = text(getattr(exc, "session_id", None))
        ctx.reject(
            409 if outcome_indeterminate else 503,
            error_code,
            str(exc)[:200] or "Managed provider launch is unavailable.",
            state="indeterminate" if outcome_indeterminate else "failed",
            fields={"session_id": session_id or None},
        )
        return
    try:
        managed_fields = deps.managed_spawn_success_fields(managed_row)
    except ValueError as error:
        ctx.reject(503, "spawn_identity_incomplete", str(error), state="failed")
        return
    deps.bump_catalog_epoch()
    deps.publish_session_event(
        deps.session_catalog_topic,
        {
            "type": "managed_session_registered",
            "session_id": managed_row["id"],
            "provider": ctx.provider,
        },
    )
    response = _spawn_helpers.build_managed_spawn_response(
        managed_row,
        deduped=False,
        success_fields=managed_fields,
        first_prompt=plan.first_prompt,
    )
    ctx.send_applied(response, backend="managed_provider")
