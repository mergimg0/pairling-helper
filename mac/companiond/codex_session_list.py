"""Codex session discovery and ranking from an agent registry read snapshot."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

type _Row = MutableMapping[str, object]

_MUTATION_CAPS = frozenset({"send_text", "interrupt", "terminate", "terminal_control"})


class _Comparable(Protocol):
    def __lt__(self, other: object, /) -> bool: ...


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


@dataclass(frozen=True, slots=True)
class CodexListDeps:
    codex_read_only_capabilities: Sequence[str]
    codex_index_map: Callable[[], Mapping[str, Mapping[str, object]]]
    codex_history_map: Callable[[], Mapping[str, object]]
    codex_live_terminal_rows: Callable[[], list[_Row]]
    agent_registry_live: Callable[..., list[Mapping[str, object]]]
    agent_registry_recent: Callable[..., list[Mapping[str, object]]]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    agent_registry_promote_codex: Callable[..., Mapping[str, object] | None]
    agent_registry_mark_closed: Callable[[str, str], object]
    agent_registry_read_snapshot_disabled: Callable[[], AbstractContextManager[object]]
    agent_registry_read_snapshot: Callable[..., AbstractContextManager[object]]
    agent_registry_read_snapshot_replace_after_write: Callable[[str, Mapping[str, object]], object]
    codex_preverified_registry_row: Callable[[Mapping[str, object] | None], AbstractContextManager[object]]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    approved_codex_transcript_path: Callable[[Path, str], Path | None]
    codex_rollout_paths: Callable[[], list[Path]]
    codex_rollout_index: Callable[[Sequence[Path]], tuple[list[tuple[Path, Mapping[str, object]]], dict[str, Path]]]
    iso_to_epoch: Callable[[object], float | None]
    codex_spawn_pending_registry_rows: Callable[..., list[Mapping[str, object]]]
    codex_first_prompt: Callable[[Path, str, Mapping[str, object]], str | None]
    session_transcript_stats: Callable[[Path, str, str], Mapping[str, object]]
    qualified_session_id: Callable[[str, str], str]
    codex_turn_state_payload: Callable[..., Mapping[str, object] | None]
    process_alive: Callable[[int], bool]
    codex_control_overlay: Callable[..., _Row]
    codex_inventory_registry_process_matches: Callable[
        [Mapping[str, object], Sequence[Mapping[str, object]] | None], bool
    ]
    codex_register_terminal_only_rows: Callable[[set[str], Sequence[Mapping[str, object]]], object]
    codex_pending_registry_rows: Callable[..., list[_Row]]
    codex_recent_closed_registry_rows: Callable[..., list[_Row]]
    filter_tombstoned_session_rows: Callable[[list[_Row]], list[_Row]]
    collapse_live_session_rows_by_terminal: Callable[[list[_Row]], list[_Row]]
    session_meaningful_sort_key: Callable[[Mapping[str, object]], _Comparable]
    time_now: Callable[[], float]


def list_codex_sessions_from_read_snapshot(
    deps: CodexListDeps,
    live_only: bool,
    active_within_min: int,
    live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
) -> list[_Row]:
    index = deps.codex_index_map()
    history = deps.codex_history_map()
    cutoff = deps.time_now() - max(1, active_within_min) * 60
    rows: list[_Row] = []
    seen: set[str] = set()
    live_terms: Sequence[Mapping[str, object]] = (
        deps.codex_live_terminal_rows() if live_terminal_rows is None else live_terminal_rows
    )
    live_registry_rows = deps.agent_registry_live("codex", limit=1000)

    exact_counts: dict[str, int] = {}
    for term in live_terms:
        nid = str(term.get("native_id") or "")
        if nid and str(term.get("identity_probe_state") or "exact") == "exact":
            exact_counts[nid] = exact_counts.get(nid, 0) + 1
    exact_live_ids = set(exact_counts)
    ambiguous_ids = {nid for nid, count in exact_counts.items() if count > 1}
    degraded_ids = {
        str(t.get("native_id") or "")
        for t in live_terms
        if t.get("native_id") and str(t.get("identity_probe_state") or "exact") != "exact"
    }
    live_registry_ids = {str(r.get("native_id") or "") for r in live_registry_rows if r.get("native_id")}

    live_paths: list[str] = []
    live_path_set: set[str] = set()
    priority_paths: list[str] = []
    priority_path_set: set[str] = set()
    recent_closed_ids: set[str] = set()

    def add_priority(path: Path) -> None:
        text = str(path)
        if text not in priority_path_set:
            priority_path_set.add(text)
            priority_paths.append(text)

    def add_live(path: Path) -> None:
        text = str(path)
        if text not in live_path_set:
            live_path_set.add(text)
            live_paths.append(text)
        add_priority(path)

    for term in live_terms:
        nid = str(term.get("native_id") or "")
        out_p = str(term.get("output_path") or "")
        if nid and out_p:
            approved = deps.approved_codex_transcript_path(Path(out_p), nid)
            if approved is not None:
                add_live(approved)
    for reg in live_registry_rows:
        nid = str(reg.get("native_id") or "")
        if not nid or nid.startswith("pending-"):
            continue
        out_p = deps.registry_metadata_from_row(reg).get("output_path")
        if isinstance(out_p, str) and out_p:
            approved = deps.approved_codex_transcript_path(Path(out_p), nid)
            if approved is not None:
                add_live(approved)
    if not live_only:
        closed_by_canonical: dict[str, list[Mapping[str, object]]] = {}
        for reg in deps.agent_registry_recent("codex", since_min=active_within_min, limit=1000):
            if not reg.get("closed_at"):
                continue
            resolved = deps.agent_registry_resolve_native_alias("codex", str(reg.get("native_id") or ""))
            if not resolved:
                continue
            recent_closed_ids.add(resolved)
            closed_by_canonical.setdefault(resolved, []).append(reg)
        for resolved, grouped in closed_by_canonical.items():
            canonical = [r for r in grouped if str(r.get("native_id") or "") == resolved]
            aliases = [r for r in grouped if str(r.get("native_id") or "") != resolved]
            for reg in [*canonical, *aliases]:
                out_p = deps.registry_metadata_from_row(reg).get("output_path")
                if isinstance(out_p, str) and out_p:
                    approved = deps.approved_codex_transcript_path(Path(out_p), resolved)
                    if approved is not None:
                        add_priority(approved)
                        break

    rollout_paths = [Path(p) for p in priority_paths]
    retained_suffixes = tuple(
        f"{nid}.jsonl" for nid in sorted(live_registry_ids | recent_closed_ids) if nid
    )
    for path in deps.codex_rollout_paths():
        if str(path) in priority_path_set:
            continue
        try:
            if path.stat().st_mtime < cutoff and not (
                retained_suffixes and path.name.endswith(retained_suffixes)
            ):
                continue
        except OSError:
            continue
        rollout_paths.append(path)

    indexed_rollouts, transcript_paths_by_id = deps.codex_rollout_index(rollout_paths)
    rollout_entries: list[tuple[Path, os.stat_result, Mapping[str, object]]] = []
    for path, meta in indexed_rollouts:
        try:
            st = path.stat()
        except OSError:
            continue
        nid = str(meta.get("id") or "")
        if st.st_mtime < cutoff and str(path) not in live_path_set and nid not in live_registry_ids:
            continue
        rollout_entries.append((path, st, meta))

    pending_by_rollout: dict[str, list[Mapping[str, object]]] = {}
    rollouts_by_pending: dict[str, set[str]] = {}
    unidentified_live_ids: set[str] = set()
    for _, st, meta in rollout_entries:
        sid = str(meta.get("id") or "")
        if not sid or sid in pending_by_rollout:
            continue
        started = int(deps.iso_to_epoch(meta.get("timestamp")) or st.st_mtime)
        if any(
            not t.get("native_id")
            and str(t.get("identity_probe_state") or "exact") == "exact"
            and t.get("project") == meta["cwd"]
            and abs(_float_or(t.get("started_at")) - started) <= 600
            for t in live_terms
        ):
            unidentified_live_ids.add(sid)
        matches = deps.codex_spawn_pending_registry_rows(
            meta["cwd"], started, registry_rows=live_registry_rows,
        )
        pending_by_rollout[sid] = matches
        for pend in matches:
            pid_str = str(pend.get("native_id") or "")
            if pid_str:
                rollouts_by_pending.setdefault(pid_str, set()).add(sid)

    if live_only:
        rollout_entries = [
            (path, st, meta)
            for path, st, meta in rollout_entries
            if (
                str(meta.get("id") or "") in exact_live_ids
                or str(meta.get("id") or "") in degraded_ids
                or str(meta.get("id") or "") in live_registry_ids
                or str(path) in live_path_set
                or str(meta.get("id") or "") in unidentified_live_ids
                or bool(pending_by_rollout.get(str(meta.get("id") or "")))
            )
        ]

    for path, st, meta in rollout_entries:
        sid = str(meta["id"])
        if sid in seen:
            continue
        seen.add(sid)
        idx = index.get(sid) or {}
        first_prompt = deps.codex_first_prompt(path, sid, history)
        started = int(deps.iso_to_epoch(meta.get("timestamp")) or st.st_mtime)
        thread_name = idx.get("thread_name")
        working_on = thread_name if isinstance(thread_name, str) else None
        turn_stats = deps.session_transcript_stats(path, "codex", sid)
        row: _Row = {
            "id": deps.qualified_session_id("codex", sid), "provider": "codex", "native_id": sid,
            "project": meta["cwd"], "working_on": working_on or first_prompt,
            "started_at": started, "last_heartbeat": int(st.st_mtime),
            "first_prompt": first_prompt, "state": None, "tool": None, "turn_started_at": None,
            "effort": None, "model": meta.get("model"), "context_pct": None,
            "turn_count": turn_stats.get("turn_count"),
            "last_meaningful_turn_at": turn_stats.get("last_meaningful_turn_at"),
            "capabilities": list(deps.codex_read_only_capabilities),
            "controllability": {
                "can_send_text": False, "can_interrupt": False, "can_terminate": False,
                "reason": "Codex sessions are read-only until control metadata is captured.",
            },
        }
        state_payload = deps.codex_turn_state_payload(sid, apply_boundary=False)
        if state_payload:
            row["capabilities"] = [*deps.codex_read_only_capabilities, "live_state"]
            row["state"] = state_payload.get("state")
            row["tool"] = state_payload.get("tool")
            row["turn_started_at"] = state_payload.get("started_at")
            row["effort"] = state_payload.get("effort")
        pending_matches = pending_by_rollout.get(sid) or []
        pending_id = str(pending_matches[0].get("native_id") or "") if len(pending_matches) == 1 else ""
        pending_rollouts = rollouts_by_pending.get(pending_id)
        matches_single_pending = bool(pending_id and pending_rollouts is not None and len(pending_rollouts) == 1)
        verify_process = (sid not in degraded_ids and sid not in ambiguous_ids) and (
            sid in exact_live_ids or sid in live_registry_ids or str(path) in live_path_set
            or sid in unidentified_live_ids or matches_single_pending
        )
        if verify_process:
            refreshed: Mapping[str, object] | None = None
            with deps.agent_registry_read_snapshot_disabled():
                refreshed = deps.agent_registry_promote_codex(
                    str(row.get("native_id") or ""), str(row.get("project") or ""),
                    _float_or(row.get("started_at")), str(path),
                )
                refreshed_pid = _int_or(refreshed.get("pid")) if refreshed is not None else 0
                if refreshed_pid and not deps.process_alive(refreshed_pid):
                    _ = deps.agent_registry_mark_closed("codex", sid)
                    refreshed = deps.agent_registry_get("codex", sid)
            if refreshed:
                _ = deps.agent_registry_read_snapshot_replace_after_write("codex", refreshed)
            with deps.codex_preverified_registry_row(refreshed):
                row = deps.codex_control_overlay(
                    row, st.st_mtime, verify_process=True, observed_output_path=str(path),
                    inventory_live_terminal_rows=live_terms,
                )
        else:
            row = deps.codex_control_overlay(
                row, st.st_mtime, verify_process=False, observed_output_path=str(path),
                inventory_live_terminal_rows=live_terms,
            )
        if sid in ambiguous_ids:
            reason = (
                "More than one live terminal claims this Codex session; "
                "control is disabled until the identity conflict clears."
            )
            row["source_freshness"] = "identity_ambiguous"
            row["identity_conflict_count"] = exact_counts[sid]
            row["controllability"] = {
                "can_send_text": False, "can_interrupt": False, "can_terminate": False, "reason": reason,
            }
            raw_caps = row.get("capabilities")
            caps = list(cast(Sequence[object], raw_caps)) if isinstance(raw_caps, Sequence) else []
            row["capabilities"] = [c for c in caps if c not in _MUTATION_CAPS]
        if live_only:
            raw_ctrl = row.get("controllability")
            ctrl: Mapping[str, object] = (
                cast(Mapping[str, object], raw_ctrl) if isinstance(raw_ctrl, Mapping) else {}
            )
            has_action = any(bool(ctrl.get(k)) for k in ("can_send_text", "can_interrupt", "can_terminate"))
            ctrl_reg = deps.agent_registry_get("codex", sid)
            has_proc = bool(
                ctrl_reg is not None and deps.codex_inventory_registry_process_matches(ctrl_reg, live_terms)
            )
            if row.get("closed_at") is not None or not (
                has_action or has_proc or sid in degraded_ids or sid in ambiguous_ids
            ):
                continue
            if sid in degraded_ids and not (has_action or has_proc):
                row["source_freshness"] = "identity_probe_degraded"
                row["controllability"] = {
                    "can_send_text": False, "can_interrupt": False, "can_terminate": False,
                    "reason": "Live identity is being rechecked; this session is temporarily read-only.",
                }
        rows.append(row)

    with deps.agent_registry_read_snapshot_disabled():
        _ = deps.codex_register_terminal_only_rows(seen, live_terms)
        with deps.agent_registry_read_snapshot("codex", active_within_min=active_within_min):
            rows.extend(deps.codex_pending_registry_rows(seen, live_only, active_within_min, live_terms))
            if not live_only:
                rows.extend(
                    deps.codex_recent_closed_registry_rows(seen, active_within_min, transcript_paths_by_id),
                )
    rows = deps.filter_tombstoned_session_rows(rows)
    rows = deps.collapse_live_session_rows_by_terminal(rows)
    rows.sort(key=deps.session_meaningful_sort_key)
    return rows[:500]
