"""Terminal surface source resolution and unified session runtime truth assembly."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import session_truth as _session_truth
from daemon_types import ProviderId

_PROVIDER_RE = re.compile(r"[a-z0-9_]{1,48}")
_REAL_TTY_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")


def _text(value: object) -> str:
    return str(value or "").strip()


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


def _parse_metadata_json(reg: Mapping[str, object]) -> Mapping[str, object]:
    try:
        parsed = cast(object, json.loads(str(reg.get("metadata_json") or "{}")))
        return cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
    except Exception:  # allow-swallow: malformed metadata_json falls back to empty mapping
        return {}


class _PtyBrokerLike(Protocol):
    def get(self, broker_id: str) -> object: ...
    def register_alias(self, alias: str, session_id: str) -> object: ...


@dataclass(frozen=True, slots=True)
class TerminalSurfaceDeps:
    pty_broker: _PtyBrokerLike | None
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    provider_supports: Callable[[str, str], bool]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_session_id: Callable[[object], str]
    broker_slave_tty: Callable[[object], str]
    broker_pid: Callable[[object], int]
    broker_runtime_relation: Callable[[], str]
    broker_supports_current_atomic_control: Callable[[str], bool]
    terminal_capture_from_metadata: Callable[[Mapping[str, object]], Path | None]
    terminal_capture_for_tty: Callable[[str, object], Path | None]
    codex_terminal_tty_candidates: Callable[[Mapping[str, object]], Sequence[str]]
    direct_terminal_action_profile: Callable[..., Mapping[str, object]]
    capture_sessions_provider_inventory: Callable[[str], Mapping[str, object]]
    omp_pairling_pending_terminal: Callable[[Mapping[str, object], Sequence[Mapping[str, object]]], object]
    omp_inventory_registry_process_matches: Callable[..., bool]
    antigravity_live_terminal_rows: Callable[[], list[Mapping[str, object]]]
    session_has_verified_provider_process: Callable[..., bool]


def _broker_vt_source(
    deps: TerminalSurfaceDeps,
    session: object,
    qualified: str,
    *,
    allow_draining_interrupt: bool,
) -> dict[str, object]:  # allow-wire-dict
    if deps.pty_broker is not None:
        with suppress(Exception):
            _ = deps.pty_broker.register_alias(qualified, deps.broker_session_id(session))
    broker_relation = deps.broker_runtime_relation()
    current_atomic = (
        broker_relation == "current"
        and deps.broker_supports_current_atomic_control(broker_relation)
    )
    draining = allow_draining_interrupt and broker_relation == "stale_deferred"
    return {
        "available": True,
        "source": "broker_vt",
        "reason": "broker_vt",
        "broker_id": deps.broker_session_id(session),
        "tty": deps.broker_slave_tty(session),
        "pid": deps.broker_pid(session),
        "can_control": current_atomic,
        "can_send_text": current_atomic,
        "can_interrupt": current_atomic or draining,
        "can_terminate": current_atomic,
        "control_profile": (
            "current_atomic_v2"
            if current_atomic
            else ("draining_broker_interrupt_only" if draining else "read_only")
        ),
    }


def _direct_terminal_result(
    tty: str, pid: int, direct_actions: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    if direct_actions.get("control_profile") == "read_only":
        return {
            "available": False, "source": "unavailable",
            "reason": "process_identity_unverified", "tty": tty, "pid": pid, **direct_actions,
        }
    return {
        "available": True, "source": "terminal_app_contents", "reason": "terminal_app_contents",
        "tty": tty, "pid": pid, **direct_actions,
    }


def terminal_surface_source(
    deps: TerminalSurfaceDeps,
    raw_session: str,
    *,
    inventory_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    qualified = deps.qualified_session_id(provider, native_id) if native_id else ""
    if not native_id or not _PROVIDER_RE.fullmatch(provider or ""):
        return {"available": False, "source": "unavailable", "reason": "bad_session"}
    if not deps.provider_supports(provider, "terminal_surface"):
        return {"available": False, "source": "unavailable", "reason": "unsupported_provider"}

    broker_error = ""
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            reg_native = deps.agent_registry_resolve_native_alias("codex", native_id)
            reg = deps.agent_registry_get("codex", reg_native) or {}
            metadata = _parse_metadata_json(reg)
            broker_id = _text(metadata.get("broker_id"))
            if broker_id and deps.pty_broker is not None:
                try:
                    session = deps.pty_broker.get(broker_id)
                except Exception as exc:
                    session = None
                    broker_error = str(exc)[:160]
                if session is not None and deps.broker_session_owns_identity(session, "codex", native_id):
                    return _broker_vt_source(deps, session, qualified, allow_draining_interrupt=True)
            capture_path = deps.terminal_capture_from_metadata(metadata)
            tty = str(reg.get("terminal_tty") or "")
            if not tty:
                candidates = deps.codex_terminal_tty_candidates(reg)
                tty = candidates[0] if candidates else ""
            pid = _int_or(reg.get("pid"))
            if capture_path and capture_path.exists():
                direct_actions = deps.direct_terminal_action_profile(
                    "codex", reg, tty, allowed=not broker_id,
                    inventory_live_terminal_rows=inventory_live_terminal_rows,
                )
                return {
                    "available": True, "source": "script_capture", "reason": "script_capture",
                    "terminal_log": str(capture_path), "tty": tty, "pid": pid, **direct_actions,
                }
            if not tty:
                return {"available": False, "source": "unavailable", "reason": "no_terminal_tty"}
            if not _REAL_TTY_RE.match(tty):
                return {"available": False, "source": "unavailable", "reason": "invalid_tty", "tty": tty}
            direct_actions = deps.direct_terminal_action_profile(
                "codex", reg, tty, allowed=not broker_id,
                inventory_live_terminal_rows=inventory_live_terminal_rows,
            )
            return _direct_terminal_result(tty, pid, direct_actions)

        case ProviderId.OMP | ProviderId.ANTIGRAVITY:
            reg = deps.agent_registry_get(provider, native_id) or {}
            metadata = deps.registry_metadata_from_row(reg)
            broker_id = _text(metadata.get("broker_id"))
            broker_session = deps.registry_owned_broker_session(provider, native_id, reg)
            if broker_session is not None:
                return _broker_vt_source(deps, broker_session, qualified, allow_draining_interrupt=False)
            tty = str(reg.get("terminal_tty") or "")
            if not _REAL_TTY_RE.match(tty):
                return {
                    "available": False, "source": "unavailable",
                    "reason": "invalid_tty" if tty else "no_terminal_tty", "tty": tty,
                }
            live_rows: Sequence[Mapping[str, object]] | None = inventory_live_terminal_rows
            pid = _int_or(reg.get("pid"))
            if provider == "omp":
                if live_rows is None:
                    inv = deps.capture_sessions_provider_inventory("omp")
                    if inv.get("probe_state") == "exact" and bool(inv.get("membership_complete")):
                        raw_terms = inv.get("terminals")
                        live_rows = (
                            list(cast(Sequence[Mapping[str, object]], raw_terms))
                            if isinstance(raw_terms, Sequence)
                            else []
                        )
                    else:
                        live_rows = []
                identity_matches = (
                    deps.omp_pairling_pending_terminal(reg, live_rows) is not None
                    if native_id.startswith("pending-")
                    else deps.omp_inventory_registry_process_matches(
                        reg, live_rows, require_direct_control=False,
                    )
                )
            else:
                if live_rows is None:
                    live_rows = deps.antigravity_live_terminal_rows()
                identity_matches = bool(
                    pid > 0
                    and deps.session_has_verified_provider_process(
                        reg, "antigravity", inventory_rows=live_rows,
                    )
                )
            if not identity_matches:
                return {
                    "available": False, "source": "unavailable",
                    "reason": "process_identity_unverified", "tty": tty, "pid": pid,
                    "can_control": False, "can_send_text": False, "can_interrupt": False,
                    "can_terminate": False, "control_profile": "read_only",
                }
            direct_actions = deps.direct_terminal_action_profile(
                provider, reg, tty, allowed=not broker_id, inventory_live_terminal_rows=live_rows,
            )
            return _direct_terminal_result(tty, pid, direct_actions)

        case ProviderId.CLAUDE:
            reg_native = deps.agent_registry_resolve_native_alias("claude", native_id)
            reg = deps.agent_registry_get("claude", reg_native) or {}
            metadata = _parse_metadata_json(reg)
            broker_id = _text(metadata.get("broker_id"))
            if broker_id and deps.pty_broker is not None:
                try:
                    session = deps.pty_broker.get(broker_id)
                except Exception as exc:
                    session = None
                    broker_error = str(exc)[:160]
                if session is not None and deps.broker_session_owns_identity(session, "claude", native_id):
                    return _broker_vt_source(deps, session, qualified, allow_draining_interrupt=True)
            tty = str(reg.get("terminal_tty") or "")
            if not tty:
                return {"available": False, "source": "unavailable", "reason": broker_error or "no_terminal_tty"}
            if not _REAL_TTY_RE.match(tty):
                return {"available": False, "source": "unavailable", "reason": "invalid_tty", "tty": tty}
            pid = _int_or(reg.get("pid"))
            capture_path = deps.terminal_capture_for_tty(tty, reg.get("project"))
            if capture_path and capture_path.exists():
                direct_actions = deps.direct_terminal_action_profile("claude", reg, tty, allowed=not broker_id)
                return {
                    "available": True, "source": "script_capture", "reason": "script_capture",
                    "terminal_log": str(capture_path), "tty": tty, "pid": pid, **direct_actions,
                }
            direct_actions = deps.direct_terminal_action_profile("claude", reg, tty, allowed=not broker_id)
            return _direct_terminal_result(tty, pid, direct_actions)

        case None:
            return {"available": False, "source": "unavailable", "reason": broker_error or "no_terminal_tty"}


@dataclass(frozen=True, slots=True)
class RuntimeTruthDeps:
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    surface_pending_input_state: Callable[..., str]
    surface_detection: Callable[..., Mapping[str, object]]
    truth_issue: Callable[..., dict[str, object]]
    time_now: Callable[[], float]


def session_runtime_truth_from_parts(
    deps: RuntimeTruthDeps,
    *,
    session_id: str,
    registry: Mapping[str, object] | None,
    turn: Mapping[str, object] | None,
    transcript: Mapping[str, object] | None,
    v1_surface: Mapping[str, object] | None,
    v2_surface: Mapping[str, object] | None,
    runtime: Mapping[str, object] | None,
    stream: Mapping[str, object] | None,
    process: Mapping[str, object] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    provider, native_id = deps.parse_agent_session_ref(session_id)
    reg_d: dict[str, object] = dict(registry or {})
    proc_d: dict[str, object] = dict(process or {})
    turn_d: dict[str, object] = dict(turn or {})
    tr_d: dict[str, object] = dict(transcript or {})
    rt_d: dict[str, object] = dict(runtime or {})
    st_d: dict[str, object] = dict(stream or {})
    if reg_d.get("readable_state") == "closed" or reg_d.get("state") == "terminated":
        turn_d.update({
            "state": "terminated", "source": "registry-closed",
            "observed_at": reg_d.get("last_seen_at") or turn_d.get("observed_at"),
        })
    contradictions: list[dict[str, object]] = []
    degradations: list[dict[str, object]] = []

    v1_pending_state = deps.surface_pending_input_state(v1_surface, version="v1")
    v2_pending_state = deps.surface_pending_input_state(v2_surface, version="v2")
    v1_pending = v1_surface.get("pending_input") if isinstance(v1_surface, Mapping) else None
    v2_pending = v2_surface.get("pending_input") if isinstance(v2_surface, Mapping) else None
    v2_detection = deps.surface_detection(v2_surface, version="v2")
    surface_res = _session_truth.resolve_terminal_surface(
        v1_surface=dict(v1_surface) if isinstance(v1_surface, Mapping) else None,
        v2_surface=dict(v2_surface) if isinstance(v2_surface, Mapping) else None,
        stream=st_d,
        v1_pending_state=v1_pending_state,
        v2_pending_state=v2_pending_state,
    )
    contradictions.extend(surface_res.contradictions)
    degradations.extend(surface_res.degradations)
    selected_surface = surface_res.selected_surface
    selected: Mapping[str, object] = surface_res.selected_payload
    terminal_backend = surface_res.terminal_backend
    surface_agreement = surface_res.surface_agreement
    stream_source = str(st_d.get("source") or st_d.get("terminal_source") or "")
    v2_capabilities: set[str] = (
        set(surface_res.resolved.capabilities) if surface_res.resolved.kind == "v2" else set()
    )

    if any(issue.get("code") == "terminal_v1_v2_generation_mismatch" for issue in contradictions):
        selected_surface, terminal_state, surface_agreement = (
            "blocked_by_contradiction", "contradictory", "render_mismatch",
        )
    elif any(issue.get("code") == "terminal_v1_v2_pending_input_mismatch" for issue in contradictions):
        selected_surface, terminal_state, surface_agreement = (
            "blocked_by_contradiction", "contradictory", "pending_input_mismatch",
        )
    elif selected_surface == "v2" and v2_detection.get("status") not in {"ran", "not_applicable"}:
        terminal_state = "degraded"
        degradations.append(deps.truth_issue(
            "v2_pending_input_detection_unavailable", "warning",
            "Terminal input detection is unavailable on this helper.",
            sources=["terminal_surface_v2"], blocks_control=True,
        ))
    elif isinstance(selected.get("pending_input"), Mapping):
        terminal_state = "needs_input"
    elif selected_surface == "none":
        terminal_state = "unavailable"
        if surface_res.unavailable_reason or surface_res.unavailable_sources:
            reason_suffix = f" - {surface_res.unavailable_reason}" if surface_res.unavailable_reason else ""
            degradations.append(deps.truth_issue(
                "terminal_surface_unavailable", "warning", f"Terminal unavailable{reason_suffix}",
                sources=list(surface_res.unavailable_sources) or ["terminal_surface"],
                blocks_control=True,
            ))
    elif selected.get("degraded_reason"):
        terminal_state = "degraded"
    else:
        terminal_state = "live"

    transcript_state = str(tr_d.get("state") or "unknown")
    if transcript_state in {"missing", "unresolvable", "unavailable"}:
        _ = tr_d.setdefault("durable", False)
        _ = tr_d.setdefault("searchable", False)
        _ = tr_d.setdefault("user_message", "Live terminal only - not in transcript")
        degradations.append(deps.truth_issue(
            f"transcript_{transcript_state}" if transcript_state != "missing" else "transcript_missing",
            "warning", str(tr_d.get("user_message") or "Live terminal only - not in transcript"),
            sources=["transcript"],
        ))
    else:
        _ = tr_d.setdefault("durable", True)
        _ = tr_d.setdefault("searchable", True)

    if rt_d.get("runtime_matches_app_source") is False:
        mm_code = str(rt_d.get("mismatch_reason") or "runtime_source_mismatch")
        mm_msg = (
            "Runtime source has uncommitted changes"
            if mm_code == "runtime_source_dirty"
            else "Runtime stale - source mismatch"
        )
        degradations.append(deps.truth_issue(mm_code, "warning", mm_msg, sources=["runtime"]))
    elif rt_d.get("runtime_match_confidence") == "revision_drift":
        degradations.append(deps.truth_issue(
            "runtime_revision_drift", "warning",
            "Mac runtime is from a different commit than the app", sources=["runtime"],
        ))
    elif rt_d.get("runtime_matches_app_source") is None or rt_d.get("runtime_match_confidence") == "unknown":
        degradations.append(deps.truth_issue(
            "runtime_source_unknown", "warning", "Runtime source parity unknown", sources=["runtime"],
        ))

    if not proc_d:
        proc_d = {"state": "unknown", "source": "unverified", "reason": "process_truth_not_sampled"}
    if proc_d.get("state") in {None, "", "unknown"}:
        degradations.append(deps.truth_issue(
            "process_truth_missing", "warning", "Process truth unavailable", sources=["process"],
        ))
    elif proc_d.get("state") == "identity_unverified":
        degradations.append(deps.truth_issue(
            "process_identity_unverified", "warning",
            "The recorded process no longer matches this provider session.", sources=["process"],
        ))

    native_broker_v2 = bool(
        selected_surface == "v2" and selected.get("source") == "broker_vt"
        and selected.get("backend") not in {"pty_broker_text_snapshot", "terminal_app"}
        and "control_receipts" in v2_capabilities
    )
    direct_terminal_actions = bool(
        stream_source in {"terminal_app_contents", "script_capture"}
        and st_d.get("control_profile") == "direct_terminal_receipted"
        and any(st_d.get(name) is True for name in ("can_send_text", "can_interrupt", "can_terminate"))
    )
    if terminal_state == "contradictory":
        control_state = "blocked"
        blocked_reason: object = contradictions[0]["code"] if contradictions else "terminal_surface_contradictory"
    elif direct_terminal_actions and selected_surface in {"v2", "text_snapshot", "live_events"}:
        control_state, blocked_reason = "eligible", None
    elif selected_surface == "v2" and terminal_state in {"live", "needs_input"}:
        eligible = bool(native_broker_v2 and selected.get("screen_hash") and selected.get("nonce"))
        control_state = "eligible" if eligible else "read_only"
        blocked_reason = None if eligible else "surface_not_controllable"
    elif selected_surface == "live_events" and terminal_state in {"live", "needs_input"}:
        control_state = "eligible" if direct_terminal_actions else "read_only"
        blocked_reason = None if direct_terminal_actions else "live_events_read_only"
    elif terminal_state == "degraded":
        control_state, blocked_reason = "blocked", "terminal_surface_degraded"
    elif selected_surface == "text_snapshot":
        control_state = "eligible" if direct_terminal_actions else "read_only"
        blocked_reason = None if direct_terminal_actions else "text_snapshot_read_only"
    else:
        control_state, blocked_reason = "unavailable", "terminal_surface_unavailable"

    if control_state == "eligible" and str(reg_d.get("control_state") or "") in {"read_only", "unavailable"}:
        control_state, blocked_reason = "read_only", "session_control_identity_unverified"
        degradations.append(deps.truth_issue(
            "session_control_identity_unverified", "warning",
            "Session control identity is not verified on this Mac.",
            sources=["registry", "process"], blocks_control=True,
        ))

    supported_actions: list[str] = []
    if control_state == "eligible":
        if native_broker_v2:
            supported_actions = ["choice", "text", "key", "interrupt"]
        elif direct_terminal_actions:
            if st_d.get("can_send_text") is True:
                supported_actions.append("text")
            if st_d.get("can_interrupt") is True:
                supported_actions.append("interrupt")
        proc_can_term = bool(
            proc_d.get("state") == "alive" and proc_d.get("pid")
            and proc_d.get("process_alive") is True and proc_d.get("identity_verified") is True
        )
        if proc_can_term and (native_broker_v2 or st_d.get("can_terminate") is True):
            supported_actions.append("terminate")
    elif st_d.get("source") == "broker_vt" and st_d.get("can_interrupt") is True:
        supported_actions = ["interrupt"]

    control: dict[str, object] = {
        "state": control_state, "basis_surface": selected_surface,
        "schema_version": 2 if selected_surface == "v2" else 1,
        "screen_hash": selected.get("screen_hash"), "nonce": selected.get("nonce"),
        "generation": selected.get("generation"),
        "visible_surface_matches_control_basis": control_state == "eligible",
        "blocked_reason": blocked_reason, "supported_actions": supported_actions,
    }

    if contradictions:
        primary, tone = "Terminal state inconsistent", "error"
    elif terminal_state == "needs_input":
        primary, tone = "Terminal awaiting selection", "attention"
    elif rt_d.get("runtime_matches_app_source") is False:
        primary, tone = "Runtime stale", "warning"
    elif any(issue.get("code") == "terminal_surface_unavailable" for issue in degradations):
        primary, tone = str(reg_d.get("working_on") or "Terminal unavailable"), "warning"
    elif terminal_state == "degraded" and transcript_state not in {"live", "archived", "stale"}:
        primary, tone = "Terminal degraded", "warning"
    elif reg_d.get("working_on"):
        primary, tone = str(reg_d.get("working_on")), "normal"
    elif transcript_state in {"live", "archived", "stale"}:
        primary = "Live transcript" if transcript_state == "live" else "Transcript available"
        tone = "normal"
    elif terminal_state == "degraded":
        primary, tone = "Terminal degraded", "warning"
    elif terminal_state == "live":
        primary, tone = "Live terminal", "normal"
    else:
        primary, tone = "Terminal unavailable", "muted"

    secondary_parts: list[str] = [
        str(issue["user_message"])
        for issue in degradations
        if issue.get("code") in {"terminal_surface_unavailable", "terminal_surface_v2_unavailable"}
        and issue.get("user_message")
    ]
    if tr_d.get("user_message"):
        secondary_parts.append(str(tr_d["user_message"]))
    secondary = " · ".join(dict.fromkeys(part for part in secondary_parts if part))
    if not secondary and reg_d.get("readable_state") == "stale":
        secondary = "Registry stale"

    turn_d["reconciled_role"] = (
        "secondary"
        if terminal_state in {"needs_input", "contradictory"}
        else turn_d.get("reconciled_role", "primary")
    )
    terminal: dict[str, object] = {
        "state": terminal_state,
        "backend": terminal_backend,
        "selected_surface": selected_surface,
        "surface_agreement": surface_agreement,
        "v1": v1_surface,
        "v2": v2_surface,
        "pending_input": (
            selected.get("pending_input")
            if selected_surface != "blocked_by_contradiction"
            else (v1_pending or v2_pending)
        ),
        "pending_input_detection": (
            v2_detection
            if selected_surface in {"v2", "blocked_by_contradiction"}
            else (
                {
                    "status": "not_applicable", "parser_version": None, "surface": "live_events",
                    "confidence": None,
                    "reason": "live event stream does not expose pending input semantics",
                }
                if selected_surface == "live_events"
                else deps.surface_detection(v1_surface, version="v1")
            )
        ),
        "stream": st_d,
        "user_message": primary,
    }
    summary_blocks_control = bool(
        control_state == "blocked"
        or any(issue.get("blocks_control") for issue in [*contradictions, *degradations])
    )
    return {
        "schema_version": 1, "session_id": session_id, "provider": provider, "native_id": native_id,
        "project": reg_d.get("project"), "checked_at": deps.time_now(), "runtime": rt_d,
        "registry": reg_d, "process": proc_d, "turn": turn_d, "transcript": tr_d,
        "terminal": terminal, "control": control,
        "summary": {
            "primary_label": primary, "secondary_label": secondary, "tone": tone,
            "requires_attention": terminal_state == "needs_input",
            "blocks_control": summary_blocks_control, "selected_surface": selected_surface,
            "degradation_codes": [issue["code"] for issue in degradations],
            "contradiction_codes": [issue["code"] for issue in contradictions],
        },
        "contradictions": contradictions, "degradations": degradations,
    }
