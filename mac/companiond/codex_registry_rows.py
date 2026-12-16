"""Codex registry control overlay, pending rows, and recent closed registry rows."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

type _Row = MutableMapping[str, object]

_READ_ONLY_CAPS = frozenset({"transcript", "export", "live_state"})


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


@dataclass(frozen=True, slots=True)
class CodexRowsDeps:
    home: Path
    preverified_unset: object
    codex_control_capabilities: Sequence[str]
    codex_read_only_capabilities: Sequence[str]
    current_preverified_registry_row: Callable[[str], object]
    agent_registry_promote_codex: Callable[..., Mapping[str, object] | None]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    agent_registry_live: Callable[..., list[Mapping[str, object]]]
    agent_registry_recent: Callable[..., list[Mapping[str, object]]]
    agent_registry_mark_closed: Callable[[str, str], object]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    apply_launch_context_to_session_row: Callable[[_Row, Mapping[str, object]], object]
    process_alive: Callable[[int], bool]
    codex_turn_state_payload: Callable[..., Mapping[str, object] | None]
    terminal_surface_capabilities: Callable[..., Mapping[str, object]]
    qualified_session_id: Callable[[str, str], str]
    durable_broker_id_from_row: Callable[..., str]
    durable_send_scope_id_from_row: Callable[..., str]
    normalized_send_scope_id: Callable[[str, object], str]
    codex_terminal_capture_for_registry: Callable[[Mapping[str, object]], object]
    terminal_attention_from_snapshot: Callable[[object], Mapping[str, object] | None]
    broker_snapshot_or_none: Callable[[object], object]
    codex_inventory_registry_process_matches: Callable[
        [Mapping[str, object], Sequence[Mapping[str, object]] | None], bool
    ]
    session_launch_context_from_metadata: Callable[[Mapping[str, object]], Mapping[str, object] | None]
    resolve_codex_transcript: Callable[[str], Path | None]
    approved_codex_transcript_path: Callable[[Path, str], Path | None]
    session_transcript_stats: Callable[[Path | None, str, str], Mapping[str, object]]
    codex_first_prompt: Callable[[Path, str, Mapping[str, object]], str | None]
    codex_history_map: Callable[[], Mapping[str, object]]
    time_now: Callable[[], float]


def _closed_codex_row(row: _Row, closed_at: int) -> _Row:
    row["closed_at"] = closed_at
    row["state"] = "terminated"
    raw_caps = row.get("capabilities")
    caps = list(cast(Sequence[object], raw_caps)) if isinstance(raw_caps, Sequence) else []
    row["capabilities"] = [cap for cap in caps if cap in _READ_ONLY_CAPS]
    row["controllability"] = {
        "can_send_text": False, "can_interrupt": False, "can_terminate": False,
        "reason": "Session is closed; transcript remains readable.",
    }
    return row


def _codex_control_reason(
    surface_caps: Mapping[str, object], can_send: bool, can_interrupt: bool, can_terminate: bool,
) -> str | None:
    if surface_caps.get("control_profile") == "draining_broker_interrupt_only":
        return "This live terminal is finishing under the previous runtime; only interrupt is available."
    if can_send or can_interrupt or can_terminate:
        return None
    return "Codex terminal control needs the current Pairling broker."


def codex_control_overlay(
    deps: CodexRowsDeps,
    row: _Row,
    observed_mtime: float | None = None,
    *,
    verify_process: bool = True,
    observed_output_path: str = "",
    inventory_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
) -> _Row:
    del observed_mtime
    native_id = str(row.get("native_id") or "")
    reg: Mapping[str, object] | None
    if verify_process:
        preverified = deps.current_preverified_registry_row(native_id)
        if preverified is deps.preverified_unset:
            reg = deps.agent_registry_promote_codex(
                native_id, str(row.get("project") or ""), _float_or(row.get("started_at")),
                observed_output_path,
            )
        else:
            reg = cast(Mapping[str, object] | None, preverified)
    else:
        reg = deps.agent_registry_get("codex", native_id)
    if not reg:
        return row
    metadata = deps.registry_metadata_from_row(reg)
    if metadata.get("terminal_title") and not row.get("terminal_title"):
        row["terminal_title"] = metadata.get("terminal_title")
    _ = deps.apply_launch_context_to_session_row(row, metadata)
    if reg.get("closed_at"):
        return _closed_codex_row(row, int(_float_or(reg.get("closed_at"), deps.time_now())))
    pid = _int_or(reg.get("pid"))
    tty = str(reg.get("terminal_tty") or "")
    if verify_process and pid and not deps.process_alive(pid):
        _ = deps.agent_registry_mark_closed("codex", native_id)
        return _closed_codex_row(row, int(deps.time_now()))

    state_payload = deps.codex_turn_state_payload(native_id, apply_boundary=False)
    surface_caps = deps.terminal_surface_capabilities(
        deps.qualified_session_id("codex", native_id),
        inventory_live_terminal_rows=inventory_live_terminal_rows,
    )
    broker_id = str(
        deps.durable_broker_id_from_row(reg, provider="codex", native_id=native_id)
        or surface_caps.get("broker_id") or "",
    ).strip()
    row["broker_id"] = broker_id or None
    send_scope_id = (
        deps.durable_send_scope_id_from_row(reg, provider="codex", native_id=native_id)
        or deps.normalized_send_scope_id("codex", broker_id)
    )
    row["send_scope_id"] = send_scope_id or None
    can_send = bool(surface_caps.get("can_send_text"))
    can_interrupt = bool(surface_caps.get("can_interrupt"))
    can_terminate = bool(surface_caps.get("can_terminate"))
    if tty:
        row["terminal_tty"] = tty
    if pid:
        row["pid"] = pid
    raw_caps = row.get("capabilities")
    caps: set[str] = {str(c) for c in cast(Sequence[object], raw_caps)} if isinstance(raw_caps, Sequence) else set()
    if state_payload or can_send or can_interrupt or can_terminate:
        caps.add("live_state")
    if can_send:
        caps.update({"send_text", "upload", "commands"})
    if can_interrupt:
        caps.add("interrupt")
    if can_terminate:
        caps.add("terminate")
    if deps.codex_terminal_capture_for_registry(reg):
        caps.add("terminal_output")
    raw_sc = surface_caps.get("capabilities")
    if isinstance(raw_sc, Sequence):
        caps.update(str(c) for c in cast(Sequence[object], raw_sc))
    row["capabilities"] = [cap for cap in deps.codex_control_capabilities if cap in caps]
    if surface_caps.get("source") == "broker_vt":
        row["terminal_attention"] = deps.terminal_attention_from_snapshot(
            deps.broker_snapshot_or_none(surface_caps.get("broker_id")),
        )
    row["controllability"] = {
        "can_send_text": can_send, "can_interrupt": can_interrupt, "can_terminate": can_terminate,
        "reason": _codex_control_reason(surface_caps, can_send, can_interrupt, can_terminate),
    }
    if state_payload:
        row["state"] = state_payload.get("state")
        row["tool"] = state_payload.get("tool")
        row["turn_started_at"] = state_payload.get("started_at")
        row["effort"] = state_payload.get("effort")
    raw_lc = row.get("launch_context")
    if isinstance(raw_lc, Mapping) and row.get("model") is None:
        row["model"] = cast(Mapping[str, object], raw_lc).get("model")
    row["last_heartbeat"] = max(_int_or(row.get("last_heartbeat")), _int_or(reg.get("last_heartbeat")))
    return row


def codex_pending_registry_rows(
    deps: CodexRowsDeps,
    seen: set[str],
    live_only: bool,
    active_within_min: int,
    live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
) -> list[_Row]:
    cutoff = deps.time_now() - max(1, active_within_min) * 60
    rows: list[_Row] = []
    for reg in deps.agent_registry_live("codex"):
        native_id = str(reg.get("native_id") or "")
        if not native_id or native_id in seen:
            continue
        heartbeat = _float_or(reg.get("last_heartbeat") or reg.get("started_at"))
        pid = _int_or(reg.get("pid"))
        tty = str(reg.get("terminal_tty") or "")
        if pid and not deps.process_alive(pid):
            _ = deps.agent_registry_mark_closed("codex", native_id)
            continue
        process_alive = bool(pid and deps.process_alive(pid))
        stale_seconds = max(0, int(deps.time_now() - heartbeat)) if heartbeat else 0
        surface_caps = deps.terminal_surface_capabilities(
            deps.qualified_session_id("codex", native_id),
            inventory_live_terminal_rows=live_terminal_rows,
        )
        can_send = bool(surface_caps.get("can_send_text"))
        can_interrupt = bool(surface_caps.get("can_interrupt"))
        can_terminate = bool(surface_caps.get("can_terminate"))
        process_verified = bool(
            process_alive and deps.codex_inventory_registry_process_matches(reg, live_terminal_rows)
        )
        broker_verified = bool(
            surface_caps.get("source") == "broker_vt" and (can_send or can_interrupt or can_terminate)
        )
        if live_only and not (process_verified or broker_verified):
            continue
        caps = (
            ["live_state"]
            + (["send_text", "upload", "commands"] if can_send else [])
            + (["interrupt"] if can_interrupt else [])
            + (["terminate"] if can_terminate else [])
        )
        if deps.codex_terminal_capture_for_registry(reg):
            caps.append("terminal_output")
        raw_sc = surface_caps.get("capabilities")
        if isinstance(raw_sc, Sequence):
            for cap in cast(Sequence[object], raw_sc):
                cap_s = str(cap)
                if cap_s not in caps:
                    caps.append(cap_s)
        metadata = deps.registry_metadata_from_row(reg)
        launch_context = deps.session_launch_context_from_metadata(metadata)
        row: dict[str, object] = {
            "id": deps.qualified_session_id("codex", native_id), "provider": "codex",
            "native_id": native_id,
            "send_scope_id": (
                deps.durable_send_scope_id_from_row(reg, provider="codex", native_id=native_id)
                or deps.normalized_send_scope_id("codex", surface_caps.get("broker_id")) or None
            ),
            "broker_id": (
                deps.normalized_send_scope_id("codex", metadata.get("broker_id"))
                or deps.normalized_send_scope_id("codex", surface_caps.get("broker_id")) or None
            ),
            "project": reg.get("project") or str(deps.home), "working_on": "New Codex session",
            "started_at": int(_float_or(reg.get("started_at"), deps.time_now())),
            "last_heartbeat": int(heartbeat or deps.time_now()),
            "stale_seconds": stale_seconds,
            "source_freshness": (
                "registry_stale_process_verified" if heartbeat < cutoff and process_verified
                else ("registry_live" if process_verified or broker_verified else "registry_unverified")
            ),
            "terminal_tty": tty, "pid": pid, "terminal_title": metadata.get("terminal_title"),
            "first_prompt": None, "state": "running", "tool": None, "turn_started_at": None,
            "effort": None, "model": (launch_context or {}).get("model"), "context_pct": None,
            "capabilities": caps,
            "controllability": {
                "can_send_text": can_send, "can_interrupt": can_interrupt, "can_terminate": can_terminate,
                "reason": _codex_control_reason(surface_caps, can_send, can_interrupt, can_terminate),
            },
        }
        if launch_context is not None:
            row["launch_context"] = launch_context
        if surface_caps.get("source") == "broker_vt":
            row["terminal_attention"] = deps.terminal_attention_from_snapshot(
                deps.broker_snapshot_or_none(surface_caps.get("broker_id")),
            )
        rows.append(row)
    return rows


def codex_recent_closed_registry_rows(
    deps: CodexRowsDeps,
    seen: set[str],
    active_within_min: int,
    transcript_paths_by_id: Mapping[str, Path] | None = None,
) -> list[_Row]:
    rows: list[_Row] = []
    recent = [
        reg for reg in deps.agent_registry_recent("codex", since_min=active_within_min, limit=1000)
        if reg.get("closed_at")
    ]
    recent.sort(key=lambda r: (
        str(r.get("native_id") or "").startswith(("pending-", "terminal-")),
        -_float_or(r.get("closed_at")),
    ))
    for reg in recent:
        native_id = str(reg.get("native_id") or "")
        if not native_id or native_id in seen:
            continue
        try:
            parsed = cast(object, json.loads(str(reg.get("metadata_json") or "{}")))
            metadata: Mapping[str, object] = (
                cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
            )
        except Exception:  # allow-swallow: malformed metadata_json falls back to empty metadata
            metadata = {}
        started_at = int(_float_or(reg.get("started_at") or reg.get("last_heartbeat"), deps.time_now()))
        last_heartbeat = int(_float_or(reg.get("last_heartbeat"), float(started_at)))
        closed_at = int(_float_or(reg.get("closed_at"), float(last_heartbeat)))
        resolved_nid = deps.agent_registry_resolve_native_alias("codex", native_id)
        if not resolved_nid or resolved_nid in seen:
            continue
        if transcript_paths_by_id is None:
            transcript_path = deps.resolve_codex_transcript(resolved_nid)
        else:
            transcript_path = None
            recorded = metadata.get("output_path")
            if isinstance(recorded, str) and recorded:
                transcript_path = deps.approved_codex_transcript_path(Path(recorded), resolved_nid)
            if transcript_path is None:
                cand = transcript_paths_by_id.get(resolved_nid)
                if cand is not None:
                    transcript_path = deps.approved_codex_transcript_path(cand, resolved_nid)
        turn_stats = deps.session_transcript_stats(transcript_path, "codex", resolved_nid)
        first_prompt = metadata.get("first_prompt")
        if not first_prompt and transcript_path:
            first_prompt = deps.codex_first_prompt(transcript_path, resolved_nid, deps.codex_history_map())
        capabilities = (
            [*deps.codex_read_only_capabilities, "live_state"] if transcript_path else ["live_state"]
        )
        row: dict[str, object] = {
            "id": deps.qualified_session_id("codex", resolved_nid), "provider": "codex",
            "native_id": resolved_nid, "project": reg.get("project") or str(deps.home),
            "working_on": metadata.get("working_on") or "Closed Codex session",
            "started_at": started_at, "last_heartbeat": last_heartbeat, "closed_at": closed_at,
            "stale_seconds": max(0, int(deps.time_now() - last_heartbeat)) if last_heartbeat else 0,
            "source_freshness": "registry_closed",
            "terminal_title": metadata.get("terminal_title"), "first_prompt": first_prompt,
            "state": "terminated", "tool": None, "turn_started_at": None,
            "effort": metadata.get("effort"), "model": metadata.get("model"),
            "context_pct": None, "turn_count": turn_stats.get("turn_count"),
            "last_meaningful_turn_at": turn_stats.get("last_meaningful_turn_at"),
            "capabilities": capabilities,
            "controllability": {
                "can_send_text": False, "can_interrupt": False, "can_terminate": False,
                "reason": "Session is closed; transcript remains readable.",
            },
        }
        _ = deps.apply_launch_context_to_session_row(row, metadata)
        rows.append(row)
        seen.add(resolved_nid)
    return rows
