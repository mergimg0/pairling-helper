"""Pure session lifecycle projection and device catalog row construction."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import background_activity
from daemon_types import ProviderId

_RUNNING_TURN_STATES = frozenset({
    "active", "in_progress", "running", "streaming", "thinking", "tool", "working",
})
_ACTIVE_MANAGED_LIFECYCLES = frozenset({"launching", "running", "waiting", "blocked", "closing"})
_TURN_PROVIDERS = frozenset({"claude", "codex", "omp", "antigravity"})
_TERMINAL_ONLY_CAPABILITIES = (
    "live_state", "send_text", "upload", "commands", "interrupt", "terminate",
    "terminal_output", "terminal_surface", "terminal_control",
)
_ANTIGRAVITY_CAPABILITIES = (
    "transcript", "live_state", "send_text", "upload", "commands", "resume", "interrupt",
    "terminate", "terminal_output", "terminal_surface", "terminal_control", "export",
)


def _text(value: object) -> str:
    return str(value or "").strip()


def _float_or(value: object, default: float) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


class _PtyBrokerLike(Protocol):
    def get(self, broker_id: str) -> object: ...


class _ActivityStoreLike(Protocol):
    def latest_outcome(self, session_id: str) -> Mapping[str, object] | None: ...


class _DriverStoreLike(Protocol):
    def projection_for_session(
        self,
        session_id: str,
        *,
        send_scope_id: object = None,
        broker_id: object = None,
    ) -> Mapping[str, object]: ...


@dataclass(frozen=True, slots=True)
class CatalogSessionDeps:
    home: Path
    detect_only_providers: frozenset[str]
    supported_transcript_providers: frozenset[str]
    placeholder_native_id_prefixes: tuple[str, ...]
    codex_control_capabilities: Sequence[str]
    claude_session_capabilities: Sequence[str]
    pty_broker: _PtyBrokerLike | None
    agent_activity_store: _ActivityStoreLike | None
    ensure_session_driver_store: Callable[[], _DriverStoreLike | None]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    process_alive: Callable[[int], bool]
    registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object]
    session_signal_target_is_verified: Callable[..., bool]
    managed_turn_state_payload: Callable[..., Mapping[str, object] | None]
    resolve_codex_transcript: Callable[[str], Path | None]
    encode_project_dir: Callable[[str], str]
    antigravity_transcript_path: Callable[..., Path | None] | None
    session_transcript_stats: Callable[[Path | None, str, str], Mapping[str, object]]
    session_workspace_identity: Callable[[str], Mapping[str, object]]
    qualified_session_id: Callable[[str, str], str]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_snapshot_or_none: Callable[..., object]
    terminal_attention_from_snapshot: Callable[[object], Mapping[str, object] | None]
    session_live_pending_approval: Callable[[str, str], Mapping[str, object] | None]
    time_now: Callable[[], float]
    compact_background_summary: Callable[..., Mapping[str, object] | None] | None = None


def session_lifecycle_projection(
    deps: CatalogSessionDeps,
    row: Mapping[str, object],
    *,
    provider: str,
    native_id: str,
    inventory_rows: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Derive public lifecycle only from exact runtime-owned evidence."""
    closed_at = row.get("closed_at")
    managed_lifecycle = _text(row.get("lifecycle")).lower()
    if closed_at is not None or managed_lifecycle == "closed":
        return {
            "lifecycle_state": "terminal", "is_active": False, "is_terminal": True,
            "is_removable": True, "control_attachment": "none", "control_allowed": False,
        }
    _ = deps.registry_metadata_from_row(row)
    if provider in deps.detect_only_providers:
        pid = _int_or(row.get("pid"))
        alive = bool(pid and deps.process_alive(pid) and deps.registry_process_birth_matches(row, pid))
        turn = "running_turn" if str(row.get("state") or "") == "thinking" else "idle"
        return {
            "lifecycle_state": turn if alive else "unavailable", "is_active": alive,
            "is_terminal": False, "is_removable": not alive, "control_attachment": "none",
            "control_allowed": False,
        }

    if managed_lifecycle:
        driver_available = bool(row.get("driver_available"))
        if driver_available and managed_lifecycle in _ACTIVE_MANAGED_LIFECYCLES:
            turn_state = _text(row.get("turn_state")).lower()
            if managed_lifecycle == "launching":
                lifecycle_state = "starting"
            elif managed_lifecycle == "closing":
                lifecycle_state = "terminating"
            elif turn_state in _RUNNING_TURN_STATES:
                lifecycle_state = "running_turn"
            else:
                lifecycle_state = "idle"
            return {
                "lifecycle_state": lifecycle_state, "is_active": True, "is_terminal": False,
                "is_removable": False, "control_attachment": "managed_provider_driver",
                "control_allowed": row.get("control_state") == "controllable",
            }
        return {
            "lifecycle_state": "unavailable", "is_active": False, "is_terminal": False,
            "is_removable": True, "control_attachment": "none", "control_allowed": False,
        }

    broker_session: object = None
    try:
        broker_session = deps.registry_owned_broker_session(provider, native_id, row)
    except Exception:  # allow-swallow: unavailable broker falls back to process truth
        broker_session = None
    if broker_session is not None:
        attachment = "pty_broker"
        verified_active = True
    else:
        pid = _int_or(row.get("pid") or row.get("claude_pid"))
        try:
            verified_active = bool(
                pid
                and deps.process_alive(pid)
                and (
                    deps.session_signal_target_is_verified(
                        row, provider, pid, inventory_rows=inventory_rows,
                    )
                    if inventory_rows is not None
                    else deps.session_signal_target_is_verified(row, provider, pid)
                )
            )
        except Exception:  # allow-swallow: signal verification failure treats process as unverified
            verified_active = False
        attachment = "provider_process" if verified_active else "none"

    if not verified_active:
        return {
            "lifecycle_state": "unavailable", "is_active": False, "is_terminal": False,
            "is_removable": True, "control_attachment": "none", "control_allowed": False,
        }

    state = _text(row.get("state")).lower()
    lifecycle_state = "running_turn" if state in _RUNNING_TURN_STATES else "idle"
    return {
        "lifecycle_state": lifecycle_state, "is_active": True, "is_terminal": False,
        "is_removable": False, "control_attachment": attachment, "control_allowed": True,
    }


def device_catalog_row_with_turn_state(
    deps: CatalogSessionDeps,
    row: Mapping[str, object],
    *,
    provider: str,
    native_id: str,
    published_event: Mapping[str, object] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Overlay the newest live turn fact without mutating registry storage."""
    projected: dict[str, object] = dict(row)
    candidates: list[Mapping[str, object]] = []
    if published_event is not None and isinstance(published_event.get("observed_turn"), Mapping):
        candidates.append(cast(Mapping[str, object], published_event["observed_turn"]))
    elif provider in _TURN_PROVIDERS:
        try:
            payload = deps.managed_turn_state_payload(
                provider, native_id, apply_boundary=False,
                row=row if "metadata_json" in row else None,
            )
        except Exception:  # allow-swallow: turn state lookup failure leaves base row intact
            payload = None
        if isinstance(payload, Mapping):
            candidates.append(payload)
    if published_event is not None and published_event.get("type") == "turn_state":
        candidates.append(published_event)
    if not candidates:
        return projected

    turn = max(
        candidates,
        key=lambda item: _float_or(
            item.get("last_update") or item.get("observed_at") or item.get("updated_at"), 0.0,
        ),
    )
    if (
        projected.get("last_meaningful_turn_at") is None
        and turn.get("last_meaningful_turn_at") is not None
    ):
        projected["last_meaningful_turn_at"] = turn.get("last_meaningful_turn_at")
    state = _text(turn.get("state")).lower()
    if not state:
        return projected
    projected["turn_state"] = state
    projected["state"] = state
    projected["turn_state_last_update"] = turn.get("last_update")
    busy = state in {"thinking", "tool"}
    projected["tool"] = turn.get("tool") if busy else None
    projected["turn_started_at"] = turn.get("started_at") if busy else None
    projected["turn_detail"] = turn.get("detail") if busy else None
    if isinstance(turn.get("attention"), Mapping) and not isinstance(
        projected.get("terminal_attention"), Mapping
    ):
        projected["terminal_attention"] = turn["attention"]
    return projected


def _capabilities_for_provider(
    deps: CatalogSessionDeps, provider: str, metadata: Mapping[str, object],
) -> list[str]:
    if provider in deps.detect_only_providers:
        return ["live_state"]
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            return list(deps.codex_control_capabilities)
        case ProviderId.CLAUDE:
            return list(deps.claude_session_capabilities)
        case ProviderId.ANTIGRAVITY:
            if metadata.get("terminal_only") is True:
                return list(_TERMINAL_ONLY_CAPABILITIES)
            return list(_ANTIGRAVITY_CAPABILITIES)
        case ProviderId.OMP:
            if metadata.get("terminal_only") is True:
                return list(_TERMINAL_ONLY_CAPABILITIES)
            return [
                "transcript", "live_state", "send_text", "upload", "commands", "interrupt",
                "terminate", "terminal_output", "terminal_surface", "terminal_control",
                "export", "resume",
            ]
        case None:
            return [
                "transcript", "live_state", "send_text", "upload", "interrupt", "terminate",
                "terminal_output", "terminal_surface", "terminal_control", "export", "resume",
            ]


def _resolve_ordering_transcript_path(
    deps: CatalogSessionDeps,
    provider: str,
    native_id: str,
    project: str,
    row: Mapping[str, object],
    metadata: Mapping[str, object],
) -> Path | None:
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            return deps.resolve_codex_transcript(native_id) if native_id else None
        case ProviderId.CLAUDE:
            if not (project and native_id):
                return None
            claude_uuid = str(row.get("claude_uuid") or native_id)
            return (
                deps.home / ".claude" / "projects"
                / deps.encode_project_dir(project) / f"{claude_uuid}.jsonl"
            )
        case ProviderId.OMP:
            raw_path = str(metadata.get("session_path") or metadata.get("output_path") or "")
            return Path(raw_path) if raw_path else None
        case ProviderId.ANTIGRAVITY:
            raw_path = str(metadata.get("session_path") or "")
            if raw_path:
                return Path(raw_path)
            if (
                native_id
                and not native_id.startswith(deps.placeholder_native_id_prefixes)
                and deps.antigravity_transcript_path is not None
            ):
                return deps.antigravity_transcript_path(native_id, home=deps.home)
            return None
        case None:
            return None


def _overlay_pending_approval(
    terminal_attention: Mapping[str, object] | None,
    live_approval: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    approval_tool = _text(live_approval.get("tool_name")) or "Tool"
    approval_preview = _text(live_approval.get("command_preview")) or None
    approval_mode = _text(live_approval.get("permission_mode")) or None
    raw_created = live_approval.get("created_at")
    approval_created_at: float | None = None
    if raw_created is not None:
        with suppress(TypeError, ValueError):
            approval_created_at = float(cast(float, raw_created))
    approval_summary = (
        f"{approval_tool}: {approval_preview}" if approval_preview else f"Approve {approval_tool}"
    )[:512]
    pending_payload: dict[str, object] = {
        "request_nonce": str(live_approval["request_nonce"]),
        "tool_name": approval_tool,
        "command_preview": approval_preview,
        "summary": approval_summary,
        "permission_mode": approval_mode,
        "created_at": approval_created_at,
    }
    if terminal_attention is not None:
        updated = dict(terminal_attention)
        updated["needs_input"] = True
        if updated.get("kind") != "question":
            updated["kind"] = "approval"
        if not updated.get("state"):
            updated["state"] = "awaiting_approval"
        existing_prompt = _text(updated.get("prompt"))
        if not existing_prompt or existing_prompt.lower() in {"permission", "approval", "waiting"}:
            updated["prompt"] = approval_summary
        if approval_created_at is not None and updated.get("changed_at") is None:
            updated["changed_at"] = approval_created_at
        updated["pending_approval"] = pending_payload
        return updated
    return {
        "needs_input": True,
        "state": "awaiting_approval",
        "source": "pending_approval",
        "changed_at": approval_created_at,
        "prompt": approval_summary,
        "confidence": "exact",
        "kind": "approval",
        "pending_approval": pending_payload,
    }


def device_catalog_session(
    deps: CatalogSessionDeps,
    row: Mapping[str, object],
    *,
    enrich_ordering: bool = False,
    enrich_ordering_when_active: bool = False,
    published_event: Mapping[str, object] | None = None,
    inventory_rows: Sequence[Mapping[str, object]] | None = None,
    lifecycle_fn: Callable[..., Mapping[str, object]] | None = None,
    turn_state_fn: Callable[..., Mapping[str, object]] | None = None,
    proc_snapshot: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    provider = _text(row.get("provider") or "claude").lower()
    native_id = _text(row.get("native_id") or row.get("session_id") or row.get("id"))
    if ":" in native_id and native_id.startswith(f"{provider}:"):
        native_id = native_id.split(":", 1)[1]
    closed = row.get("closed_at") is not None or _text(row.get("lifecycle")).lower() == "closed"
    working_row: Mapping[str, object] = (
        row
        if closed
        else (
            turn_state_fn(row, provider=provider, native_id=native_id, published_event=published_event)
            if turn_state_fn is not None
            else device_catalog_row_with_turn_state(
                deps, row, provider=provider, native_id=native_id, published_event=published_event,
            )
        )
    )
    metadata = deps.registry_metadata_from_row(working_row)
    closed_at = working_row.get("closed_at")
    lifecycle = (
        lifecycle_fn(working_row, provider=provider, native_id=native_id, inventory_rows=inventory_rows)
        if lifecycle_fn is not None
        else session_lifecycle_projection(
            deps, working_row, provider=provider, native_id=native_id, inventory_rows=inventory_rows,
        )
    )
    active = bool(lifecycle["is_active"])
    is_terminal = bool(lifecycle["is_terminal"])
    broker_id = _text(working_row.get("broker_id") or metadata.get("broker_id"))
    send_scope_id = _text(
        working_row.get("send_scope_id") or metadata.get("send_scope_id") or broker_id,
    )
    capabilities = _capabilities_for_provider(deps, provider, metadata)
    can_control = bool(lifecycle["control_allowed"])
    if is_terminal:
        control_reason: object = "Session ended; its transcript remains readable."
    elif not active:
        control_reason = (
            "Pairling cannot verify a live process or control attachment for this session."
        )
    elif provider in deps.detect_only_providers:
        control_reason = "Pairling lists this session. It cannot read or control it yet."
    else:
        control_reason = working_row.get("control_reason") or working_row.get("blocked_reason")

    project = str(working_row.get("project") or "")
    should_enrich_ordering = enrich_ordering or (enrich_ordering_when_active and active)
    raw_meaningful = (
        working_row.get("last_meaningful_turn_at")
        if working_row.get("last_meaningful_turn_at") is not None
        else metadata.get("last_meaningful_turn_at")
    )
    if (
        raw_meaningful is None
        and should_enrich_ordering
        and provider in deps.supported_transcript_providers
    ):
        t_path = _resolve_ordering_transcript_path(
            deps, provider, native_id, project, working_row, metadata,
        )
        raw_meaningful = deps.session_transcript_stats(t_path, provider, native_id).get(
            "last_meaningful_turn_at",
        )
    meaningful_at: float | None = None
    if raw_meaningful is not None:
        with suppress(TypeError, ValueError):
            meaningful_at = float(cast(float, raw_meaningful))

    workspace: Mapping[str, object] = (
        deps.session_workspace_identity(project)
        if should_enrich_ordering
        else {"branch": None, "worktree": None}
    )
    raw_att = working_row.get("terminal_attention")
    meta_att = metadata.get("terminal_attention")
    terminal_attention: dict[str, object] | None = (
        dict(cast(Mapping[str, object], raw_att))
        if isinstance(raw_att, Mapping)
        else (dict(cast(Mapping[str, object], meta_att)) if isinstance(meta_att, Mapping) else None)
    )
    qualified_id = deps.qualified_session_id(provider, native_id)
    if (
        active
        and not is_terminal
        and broker_id
        and deps.pty_broker is not None
        and not (terminal_attention is not None and terminal_attention.get("needs_input"))
    ):
        try:
            broker_obj = deps.pty_broker.get(broker_id)
        except Exception:  # allow-swallow: broker miss falls through without attention
            broker_obj = None
        if broker_obj is not None and deps.broker_session_owns_identity(
            broker_obj, provider, native_id,
        ):
            broker_att = deps.terminal_attention_from_snapshot(
                deps.broker_snapshot_or_none(broker_id, public_session_id=qualified_id),
            )
            if isinstance(broker_att, Mapping):
                terminal_attention = dict(broker_att)

    if active and not is_terminal and native_id:
        try:
            live_approval = deps.session_live_pending_approval(provider, native_id)
        except Exception:  # allow-swallow: approval lookup failure must not break catalog row
            live_approval = None
        if isinstance(live_approval, Mapping) and live_approval.get("request_nonce"):
            terminal_attention = _overlay_pending_approval(terminal_attention, live_approval)

    now_ts = deps.time_now()
    started_ts = _float_or(working_row.get("started_at"), now_ts)
    heartbeat_ts = _float_or(working_row.get("last_heartbeat") or working_row.get("started_at"), now_ts)
    result: dict[str, object] = {
        "id": qualified_id,
        "provider": provider,
        "native_id": native_id,
        "broker_id": broker_id or None,
        "send_scope_id": send_scope_id or None,
        "project": project,
        "working_on": working_row.get("working_on") or metadata.get("working_on"),
        "started_at": int(started_ts),
        "last_heartbeat": int(heartbeat_ts),
        "first_prompt": (
            working_row.get("first_prompt")
            if working_row.get("first_prompt") is not None
            else metadata.get("first_prompt")
        ),
        "terminal_title": (
            working_row.get("terminal_title")
            or metadata.get("terminal_title")
            or (Path(project).name if project else None)
            or provider.title()
        ),
        "branch": working_row.get("branch") or metadata.get("branch") or workspace.get("branch"),
        "worktree": working_row.get("worktree") or metadata.get("worktree") or workspace.get("worktree"),
        "last_meaningful_turn_at": meaningful_at,
        "state": (
            "terminated"
            if is_terminal
            else str(working_row.get("turn_state") or working_row.get("state") or lifecycle["lifecycle_state"])
        ),
        "model": working_row.get("model") or metadata.get("model"),
        "effort": working_row.get("effort") or metadata.get("effort"),
        "tool": None if is_terminal else working_row.get("tool"),
        "turn_started_at": None if is_terminal else working_row.get("turn_started_at"),
        "turn_detail": None if is_terminal else working_row.get("turn_detail"),
        "stale_seconds": 0 if active else max(0, int(now_ts - heartbeat_ts)),
        "capabilities": capabilities,
        "controllability": {
            "can_send_text": can_control, "can_interrupt": can_control,
            "can_terminate": can_control, "reason": control_reason,
        },
        "lifecycle_state": lifecycle["lifecycle_state"],
        "is_active": active,
        "is_terminal": is_terminal,
        "is_removable": bool(lifecycle["is_removable"]),
        "control_attachment": lifecycle["control_attachment"],
        "readable_state": "closed" if is_terminal else ("live" if active else "offline"),
        "control_state": (
            "controllable"
            if can_control
            else ("read_only" if active or is_terminal else "unavailable")
        ),
        "control_reason": control_reason,
        "closed_at": int(_float_or(closed_at, 0.0)) if closed_at is not None else None,
    }
    if deps.agent_activity_store is not None:
        outcome = deps.agent_activity_store.latest_outcome(qualified_id)
        if outcome is not None:
            if outcome.get("last_reply_preview"):
                result["last_reply_preview"] = outcome["last_reply_preview"]
            if outcome.get("last_turn_duration_ms") is not None:
                result["last_turn_duration_ms"] = outcome["last_turn_duration_ms"]
    driver_store = deps.ensure_session_driver_store()
    if driver_store is not None:
        driver_proj = driver_store.projection_for_session(
            qualified_id, send_scope_id=result.get("send_scope_id"),
            broker_id=result.get("broker_id"),
        )
        for key in ("parent_session_id", "child_session_ids", "drive_state", "drive_goal"):
            if driver_proj.get(key):
                result[key] = driver_proj[key]
        if (
            driver_proj.get("drive_state") == "needs_user"
            and driver_proj.get("drive_escalated_question")
            and not driver_proj.get("parent_session_id")
            and not (terminal_attention is not None and terminal_attention.get("needs_input"))
        ):
            terminal_attention = {
                "needs_input": True, "state": "awaiting_text",
                "source": "session_driver_escalation", "changed_at": deps.time_now(),
                "prompt": driver_proj["drive_escalated_question"],
                "confidence": "exact", "kind": "question",
            }
    if terminal_attention is not None:
        result["terminal_attention"] = terminal_attention
    if deps.compact_background_summary is not None and not is_terminal:
        with suppress(Exception):
            row_pid = _int_or(row.get("pid") or metadata.get("pid")) or None
            raw_session_path = _text(metadata.get("session_path") or row.get("session_path"))
            transcript_hint = Path(raw_session_path) if raw_session_path else None
            active_scope = (
                background_activity.active_proc_snapshot_scope() if proc_snapshot is None else None
            )
            resolved_snap = (
                proc_snapshot
                if proc_snapshot is not None
                else (active_scope.snapshot if active_scope is not None and active_scope.has_snapshot else None)
            )
            bg_kwargs: dict[str, object] = {
                "session_id": str(result["id"]), "provider": provider, "native_id": native_id,
                "root_pid": row_pid, "parent_transcript_path": transcript_hint,
                "turn_state": result.get("state"), "home": deps.home,
            }
            if resolved_snap is not None:
                bg_kwargs["proc_snapshot"] = resolved_snap
            bg_summary = deps.compact_background_summary(**bg_kwargs)
            if bg_summary:
                result["background_activity"] = bg_summary
    return result
