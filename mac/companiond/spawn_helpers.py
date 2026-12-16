"""Typed session spawn and resume helpers for companiond.

Centralizes broker cleanup, provider registry metadata builders, Aperture CLI
launch metadata summaries, project-path exception mapping, and response shaping
shared across broker spawn, visible-terminal spawn, managed spawn, and resume.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol, TypedDict, cast


class SpawnBackend(StrEnum):
    TERMINAL_APP = "terminal_app"
    BROKER = "broker"
    MANAGED_PROVIDER = "managed_provider"


class BrokerTerminator(Protocol):
    def terminate(self, session_id: str) -> object: ...


class TerminalSpawnResult(TypedDict, total=False):
    ok: bool
    reason: str
    outcome_indeterminate: bool
    registry_unavailable: bool
    pty_written: bool | None
    write_outcome: str


@dataclass(frozen=True, slots=True)
class CleanupConfirmed:
    reason: str
    kind: Literal["confirmed"] = "confirmed"


@dataclass(frozen=True, slots=True)
class CleanupIndeterminate:
    reason: str
    kind: Literal["indeterminate"] = "indeterminate"


type SpawnCleanupOutcome = CleanupConfirmed | CleanupIndeterminate


def cleanup_failed_broker_spawn(
    broker: BrokerTerminator,
    broker_session_id: str,
    *,
    base_reason: str,
    reconciled_existing: bool,
) -> SpawnCleanupOutcome:
    """Terminate an unverified broker spawn and classify cleanup certainty."""
    if reconciled_existing:
        return CleanupConfirmed(reason=base_reason)
    try:
        cleanup = broker.terminate(broker_session_id)
    except Exception as error:
        return CleanupIndeterminate(
            reason=f"{base_reason}; broker cleanup failed: {type(error).__name__}: {str(error)[:120]}"
        )
    if not isinstance(cleanup, Mapping) or not cast(Mapping[str, object], cleanup).get("ok"):
        return CleanupIndeterminate(reason=f"{base_reason}; broker cleanup could not be confirmed")
    return CleanupConfirmed(reason=base_reason)


def append_jsonl_audit(audit_path: Path, record: Mapping[str, object]) -> None:
    """Best-effort append of one JSONL audit line without breaking caller flows."""
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("a", encoding="utf-8") as fh:
            _ = fh.write(json.dumps(dict(record)) + "\n")
    except (OSError, TypeError, ValueError):
        return


def _submap(mapping: Mapping[str, object], key: str) -> Mapping[str, object]:
    raw = mapping.get(key)
    return cast(Mapping[str, object], raw) if isinstance(raw, Mapping) else {}


def build_aperture_launch_meta(  # allow-wire-dict
    provider: str,
    launch_context: Mapping[str, object] | None,
) -> dict[str, object]:
    """Build registry launch metadata for either Aperture CLI or direct launches."""
    if launch_context is None:
        return {
            "spawned_by": "pairling",
            "launch_strategy": "direct_pairling",
            "danger_mode": True,
        }
    endpoint = _submap(launch_context, "endpoint")
    provider_obj = _submap(launch_context, "provider")
    backend_obj = _submap(launch_context, "backend")
    model_obj = _submap(launch_context, "model")
    danger_obj = _submap(launch_context, "danger_mode")
    generated = _submap(launch_context, "generated")
    return {
        "spawned_by": "pairling",
        "launch_strategy": "aperture_cli",
        "client_id": provider,
        "aperture_endpoint_url": endpoint.get("url"),
        "aperture_endpoint_mode": endpoint.get("mode"),
        "aperture_provider_id": provider_obj.get("id"),
        "aperture_backend_id": backend_obj.get("id"),
        "aperture_model": model_obj.get("fqn") if launch_context.get("model") else None,
        "aperture_cli_version": launch_context.get("aperture_cli_version"),
        "danger_mode": bool(danger_obj.get("enabled")),
        "generated_env_redacted": generated.get("env_redacted"),
        "generated_args": generated.get("args"),
        "config_writes": generated.get("config_writes"),
    }


def build_aperture_summary(  # allow-wire-dict
    launch_context: Mapping[str, object] | None,
    *,
    include_generated: bool = False,
) -> dict[str, object] | None:
    """Build the public or audit Aperture summary object from a launch context."""
    if launch_context is None:
        return None
    summary: dict[str, object] = {
        "endpoint": launch_context.get("endpoint"),
        "provider": launch_context.get("provider"),
        "backend": launch_context.get("backend"),
        "model": launch_context.get("model"),
        "danger_mode": launch_context.get("danger_mode"),
    }
    if include_generated:
        generated = _submap(launch_context, "generated")
        summary["generated"] = {"env_redacted": generated.get("env_redacted")}
    return summary


def is_codex_pending_identity(
    provider: str,
    native_id: str,
    identity: Mapping[str, object] | None,
) -> bool:
    """Return True when a freshly spawned Codex process holds a verified pending-* ID."""
    if provider != "codex" or not native_id.startswith("pending-") or identity is None:
        return False
    return (
        identity.get("identity_probe_state") == "pairling_pending_process"
        and identity.get("identity_probe_source") == "fresh_terminal_process"
    )


def is_codex_final_identity(
    provider: str,
    identity: Mapping[str, object] | None,
) -> bool:
    """Return True when Codex process identity has an attested rollout output path."""
    if provider != "codex" or identity is None:
        return False
    return (
        identity.get("identity_probe_state") == "exact"
        and identity.get("identity_probe_source")
        in {"reserved_resume_process", "fresh_terminal_process", "attested_first_prompt"}
        and bool(identity.get("output_path"))
    )


def transcript_state_for_spawn(provider: str, *, codex_pending_identity: bool) -> str:
    """Initial transcript state recorded in registry and spawn response."""
    if codex_pending_identity:
        return "not_created"
    return "created" if provider in {"codex", "omp"} else "not_created"


def build_codex_registry_metadata(  # allow-wire-dict
    provider_identity: Mapping[str, object] | None,
    *,
    native_id: str,
    published_native_id: str,
    session_tty: str,
    broker_mode: bool,
    codex_pending_identity: bool,
) -> dict[str, object]:
    """Build Codex-specific registry metadata for broker or visible-terminal spawns."""
    if provider_identity is None:
        return {}
    if broker_mode:
        return {
            "identity_probe_state": str(provider_identity.get("identity_probe_state") or ""),
            "identity_probe_source": str(provider_identity.get("identity_probe_source") or ""),
            "provider_tty": str(
                provider_identity.get("provider_tty")
                or provider_identity.get("tty")
                or session_tty
            ),
            "output_path": str(provider_identity.get("output_path") or ""),
            "launch_native_id": native_id,
            "broker_native_id": native_id,
            "pending_native_id": native_id if native_id != published_native_id else None,
        }
    return {
        "identity_probe_state": str(provider_identity.get("identity_probe_state") or ""),
        "identity_probe_source": str(provider_identity.get("identity_probe_source") or ""),
        "output_path": str(provider_identity.get("output_path") or ""),
        "process_project": str(provider_identity.get("process_project") or ""),
        "pending_native_id": published_native_id if codex_pending_identity else None,
    }


def _float_field(mapping: Mapping[str, object], key: str) -> float:
    raw = mapping.get(key)
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    return 0.0


def build_omp_registry_metadata(  # allow-wire-dict
    omp_session_identity: Mapping[str, object] | None,
    *,
    launch_native_id: str,
    fallback_tty: str,
    include_broker_native_id: bool,
) -> dict[str, object]:
    """Build OMP-specific registry metadata."""
    if omp_session_identity is None:
        return {}
    meta: dict[str, object] = {
        "launch_native_id": launch_native_id,
        "identity_probe_state": str(omp_session_identity.get("identity_probe_state") or ""),
        "provider_tty": str(omp_session_identity.get("provider_tty") or fallback_tty),
        "process_started_at": _float_field(omp_session_identity, "process_started_at"),
        "executable_path": str(omp_session_identity.get("executable_path") or ""),
        "source": str(omp_session_identity.get("source") or ""),
        "output_path": str(omp_session_identity.get("output_path") or ""),
        "session_path": str(omp_session_identity.get("session_path") or ""),
        "record_mtime": _float_field(omp_session_identity, "record_mtime"),
    }
    if include_broker_native_id:
        meta["broker_native_id"] = launch_native_id
    return meta


def build_antigravity_registry_metadata(  # allow-wire-dict
    published_native_id: str,
    *,
    launch_native_id: str,
    provider_tty: str | None = None,
    include_broker_native_id: bool = False,
) -> dict[str, object]:
    """Build Antigravity-specific registry metadata."""
    is_standin = published_native_id.startswith("terminal-")
    meta: dict[str, object] = {
        "launch_native_id": launch_native_id,
        "source": "antigravity_terminal_process" if is_standin else "antigravity_presence_lock",
    }
    if include_broker_native_id:
        meta["broker_native_id"] = launch_native_id
    if provider_tty is not None:
        meta["provider_tty"] = provider_tty
    if is_standin:
        meta["terminal_only"] = True
    return meta


def indeterminate_terminal_result(
    reason: str,
    *,
    registry_unavailable: bool = False,
) -> TerminalSpawnResult:
    """Build a standardized indeterminate visible-terminal launch result."""
    payload: TerminalSpawnResult = {
        "ok": False,
        "reason": reason,
        "outcome_indeterminate": True,
        "pty_written": None,
        "write_outcome": "unknown",
    }
    if registry_unavailable:
        payload["registry_unavailable"] = True
    return payload


def map_project_dir_exception(
    exc: Exception,
    project: str,
    *,
    style: Literal["spawn", "resume"],
) -> tuple[int, str, str]:
    """Map _canonical_user_directory exceptions to (status, code, message)."""
    if isinstance(exc, ValueError):
        msg = "project path is invalid" if style == "spawn" else str(exc)
        return (400, "invalid_project", msg)
    if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
        return (404, "project_not_found", f"directory not found: {project}")
    if isinstance(exc, PermissionError):
        msg = (
            f"project path must be a real directory under $HOME or /tmp: {project}"
            if style == "spawn"
            else str(exc)
        )
        return (403, "project_not_allowed", msg)
    if style == "spawn":
        return (
            403,
            "project_not_allowed",
            f"project path must be a real directory under $HOME or /tmp: {project}",
        )
    return (400, "invalid_project", str(exc))


def build_managed_spawn_response(  # allow-wire-dict
    row: Mapping[str, object],
    *,
    deduped: bool,
    success_fields: Mapping[str, object],
    first_prompt: str | None = None,
) -> dict[str, object]:
    """Build the response dict for a managed-provider launch (fresh or deduped)."""
    cap_gen_raw = row.get("capability_generation")
    cap_gen = cap_gen_raw if isinstance(cap_gen_raw, int) and not isinstance(cap_gen_raw, bool) else 0
    response: dict[str, object] = {
        "ok": True,
        "deduped": deduped,
        "project": row["project"],
        "provider": row["provider"],
        "native_id": row["native_id"],
        "session_id": row["id"],
        "send_scope_id": row["id"],
        "spawn_backend": "managed_provider",
        "provider_profile_id": row["provider_profile_id"],
        "terminal_backed": False,
        "binding_id": row["binding_id"],
        "capability_generation": cap_gen,
        "capabilities": row["capabilities"],
        "control_state": row["control_state"],
    }
    if first_prompt is not None:
        response["first_prompt_scheduled"] = bool(first_prompt)
        response["first_prompt_delivery_state"] = "provider_submitted" if first_prompt else None
    response.update(success_fields)
    return response


def build_broker_resume_response(  # allow-wire-dict
    *,
    provider: str,
    native_id: str,
    broker_session_id: str,
    project: str,
    tty: str,
    pid: int,
    terminal_log: object,
    broker_id: str,
    broker_socket: str,
    source_install_id: str | None = None,
    first_prompt_scheduled: bool | None = None,
) -> dict[str, object]:
    """Build the 200 OK response dict for a broker-backed session resume."""
    response: dict[str, object] = {
        "ok": True,
        "provider": provider,
        "native_id": native_id,
        "session_id": broker_session_id,
        "send_scope_id": broker_session_id,
        "project": project,
        "tty": tty,
        "pid": pid,
        "terminal_log": str(terminal_log) if terminal_log else None,
        "capture_backend": "pty_broker",
        "terminal_source": "broker_vt",
        "broker_id": broker_id,
        "broker_socket": broker_socket,
        "attach_command": f"pairling attach {broker_session_id}",
    }
    if source_install_id is not None:
        response["source_install_id"] = source_install_id
    if first_prompt_scheduled is not None:
        response["first_prompt_scheduled"] = first_prompt_scheduled
    return response
