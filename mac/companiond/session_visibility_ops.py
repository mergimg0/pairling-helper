"""Visible session collection, strict-live filtering, and lifecycle row decoration."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

from daemon_infra import fast_clone_json

type _Row = MutableMapping[str, object]


class _Comparable(Protocol):
    def __lt__(self, other: object, /) -> bool: ...

_ACTIVE_MANAGED_LIFECYCLES = frozenset({"launching", "running", "waiting", "blocked", "closing"})
_REAL_TTY_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")
_TERMINAL_CAPS = frozenset({"terminal_output", "terminal_surface", "terminal_control"})
_MUTATION_CAPS = frozenset({"send_text", "interrupt", "terminate", "terminal_control"})
_READ_CAP_HINTS = frozenset({"transcript", "resume", "terminal_output", "terminal_surface"})
_STRICT_READ_ONLY_CAPS = frozenset({"transcript", "export", "live_state"})


def _text(value: object) -> str:
    return str(value or "").strip()


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


class _LoopDetectorLike(Protocol):
    def evaluate_stalls(self, *, session_facts: Mapping[str, Mapping[str, object]]) -> object: ...
    def session_status(self, session_key: str) -> Mapping[str, object]: ...


@dataclass(frozen=True, slots=True)
class VisibilityDeps:
    home: Path
    stall_eval_lock: threading.Lock
    get_last_stall_eval_monotonic: Callable[[], float]
    set_last_stall_eval_monotonic: Callable[[float], None]
    visible_agent_provider_ids: Callable[[], Sequence[str]]
    collect_session_rows_uncached: Callable[..., list[_Row]]
    collect_session_rows: Callable[..., list[_Row]]
    decorate_claude_session_row: Callable[[_Row, str, int, str], object]
    turn_state_summary: Callable[[str], Mapping[str, object]]
    refresh_claude_observed_activity: Callable[[_Row, object, str], object]
    list_codex_sessions_uncached: Callable[..., list[_Row]]
    list_codex_sessions: Callable[..., list[_Row]]
    managed_session_rows: Callable[..., list[_Row]]
    merge_managed_session_rows: Callable[..., list[_Row]]
    omp_sessions_from_inventory: Callable[[Mapping[str, object]], list[_Row]]
    filter_tombstoned_session_rows: Callable[[list[_Row]], list[_Row]]
    collapse_live_session_rows_by_terminal: Callable[[list[_Row]], list[_Row]]
    codex_live_terminal_rows: Callable[[], list[_Row]]
    session_meaningful_sort_key: Callable[[Mapping[str, object]], _Comparable]
    ensure_session_loop_detector: Callable[[], _LoopDetectorLike | None]
    recent_session_signal: Callable[..., Mapping[str, object]]
    codex_registry_row_for_strict_live_display: Callable[[Mapping[str, object]], Mapping[str, object] | None]
    codex_inventory_registry_process_matches: Callable[
        [Mapping[str, object], Sequence[Mapping[str, object]] | None], bool
    ]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    claude_inventory_registry_process_matches: Callable[
        [Mapping[str, object] | None, Sequence[Mapping[str, object]] | None], bool
    ]
    resolve_codex_transcript: Callable[[str], Path | None]
    encode_project_dir: Callable[[str], str]
    session_transcript_stats: Callable[[Path | None, str, str], Mapping[str, object]]
    session_workspace_identity: Callable[[object], Mapping[str, object]]
    session_terminal_title: Callable[[Mapping[str, object]], str | None]
    session_inventory_terminal_matches_row: Callable[[str, Mapping[str, object], Mapping[str, object]], bool]
    session_has_verified_provider_process: Callable[[Mapping[str, object], str], bool]
    record_sessions_scan: Callable[[Sequence[Mapping[str, object]]], object]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]


def runtime_truth_summary_for_row(row: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    raw_caps = row.get("capabilities")
    capabilities: set[str] = {str(c) for c in cast(Sequence[object], raw_caps)} if isinstance(raw_caps, Sequence) else set()
    terminal_backed = bool(_TERMINAL_CAPS & capabilities)
    transcript_missing = terminal_backed and "transcript" not in capabilities
    transcript_message = "Live terminal only - not in transcript" if transcript_missing else ""
    raw_att = row.get("terminal_attention")
    attention = cast(Mapping[str, object], raw_att) if isinstance(raw_att, Mapping) else None
    if attention is not None and attention.get("needs_input"):
        return {
            "primary_label": "Terminal awaiting selection", "secondary_label": transcript_message,
            "tone": "attention", "requires_attention": True, "blocks_control": False,
            "selected_surface": "v2" if "terminal_surface" in capabilities else "unknown",
            "degradation_codes": ["transcript_missing"] if transcript_missing else [],
            "contradiction_codes": [],
        }
    secondary_label = transcript_message or ("Registry stale" if row.get("readable_state") == "stale" else "")
    return {
        "primary_label": row.get("working_on") or row.get("first_prompt") or "Session",
        "secondary_label": secondary_label,
        "tone": "muted" if row.get("readable_state") in {"closed", "offline"} else "normal",
        "requires_attention": False, "blocks_control": False,
        "selected_surface": "v2" if "terminal_surface" in capabilities else "none",
        "degradation_codes": ["transcript_missing"] if transcript_missing else [],
        "contradiction_codes": [],
    }


def session_row_is_strictly_live(
    deps: VisibilityDeps,
    row: Mapping[str, object],
    codex_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
    claude_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
) -> bool:
    if row.get("closed_at") is not None:
        return False
    provider = str(row.get("provider") or "")
    freshness = str(row.get("source_freshness") or "")
    if (
        provider == "codex"
        and freshness == "identity_ambiguous"
        and _int_or(row.get("identity_conflict_count")) > 1
    ):
        return True
    pid = _int_or(row.get("pid") or row.get("claude_pid"))
    tty = str(row.get("terminal_tty") or "")
    has_real_tty = bool(_REAL_TTY_RE.match(tty))
    if provider == "omp":
        return bool(freshness == "inventory_live" and pid > 0 and has_real_tty)
    if provider == "codex" and freshness == "identity_probe_degraded" and pid > 0 and has_real_tty:
        return True
    if pid > 0 or has_real_tty:
        if provider == "codex":
            verification_row = deps.codex_registry_row_for_strict_live_display(row)
            if verification_row is None:
                return False
            return deps.codex_inventory_registry_process_matches(
                verification_row, codex_live_terminal_rows,
            )
        native_id = _text(row.get("native_id"))
        verification_row = deps.agent_registry_get("claude", native_id)
        return deps.claude_inventory_registry_process_matches(
            verification_row, claude_live_terminal_rows,
        )
    if provider == "claude" and claude_live_terminal_rows is None and row.get("claude_uuid"):
        age = max(0, int(deps.time_now()) - _int_or(row.get("last_heartbeat")))
        return age <= 120
    return False


def strict_live_projection(
    deps: VisibilityDeps,
    row: Mapping[str, object],
    codex_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
    claude_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
    *,
    is_live_fn: Callable[..., bool] | None = None,
) -> dict[str, object] | None:  # allow-wire-dict
    if is_live_fn is not None:
        is_live = (
            is_live_fn(row, codex_live_terminal_rows)
            if claude_live_terminal_rows is None
            else is_live_fn(row, codex_live_terminal_rows, claude_live_terminal_rows)
        )
    else:
        is_live = session_row_is_strictly_live(
            deps, row, codex_live_terminal_rows, claude_live_terminal_rows,
        )
    if not is_live:
        return None
    projected: dict[str, object] = dict(row)
    projected["readable_state"] = "live"
    pid = _int_or(row.get("pid") or row.get("claude_pid"))
    tty = str(row.get("terminal_tty") or "")
    raw_caps = row.get("capabilities")
    caps = list(cast(Sequence[object], raw_caps)) if isinstance(raw_caps, Sequence) else []
    if (
        row.get("provider") == "codex"
        and row.get("source_freshness") in {"identity_probe_degraded", "identity_ambiguous"}
    ):
        reason = (
            "More than one live terminal claims this Codex session; "
            "control is disabled until the identity conflict clears."
            if row.get("source_freshness") == "identity_ambiguous"
            else "Live identity is being rechecked; this session is temporarily read-only."
        )
        projected["control_state"] = "read_only"
        projected["control_reason"] = reason
        projected["controllability"] = {
            "can_send_text": False, "can_interrupt": False, "can_terminate": False, "reason": reason,
        }
        projected["capabilities"] = [c for c in caps if c not in _MUTATION_CAPS]
        return projected
    if pid > 0 or _REAL_TTY_RE.match(tty):
        return projected

    reason = "Live hook seen; process control is not verified yet."
    projected["control_state"] = "read_only"
    projected["control_reason"] = reason
    projected["controllability"] = {
        "can_send_text": False, "can_interrupt": False, "can_terminate": False, "reason": reason,
    }
    projected["capabilities"] = [c for c in caps if c in _STRICT_READ_ONLY_CAPS]
    return projected


def limit_visible_session_rows(
    deps: VisibilityDeps,
    rows: list[_Row],
    limit: int,
    codex_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
    claude_live_terminal_rows: Sequence[Mapping[str, object]] | None = None,
    *,
    is_live_fn: Callable[..., bool] | None = None,
) -> list[_Row]:
    cap = max(1, min(int(limit or 200), 500))
    if len(rows) <= cap:
        return rows

    def is_strictly_live(row: Mapping[str, object]) -> bool:
        if row.get("managed"):
            return row.get("closed_at") is None and row.get("lifecycle") in _ACTIVE_MANAGED_LIFECYCLES
        if is_live_fn is not None:
            if claude_live_terminal_rows is None:
                return is_live_fn(row, codex_live_terminal_rows)
            return is_live_fn(row, codex_live_terminal_rows, claude_live_terminal_rows)
        return session_row_is_strictly_live(
            deps, row, codex_live_terminal_rows, claude_live_terminal_rows,
        )

    live_rows = [row for row in rows if is_strictly_live(row)]
    if len(live_rows) >= cap:
        return live_rows[:cap]
    live_objects = {id(row) for row in live_rows}
    selected = live_rows + [row for row in rows if id(row) not in live_objects][: cap - len(live_rows)]
    selected.sort(key=deps.session_meaningful_sort_key)
    return selected


def decorate_visible_session_row(
    deps: VisibilityDeps,
    row: _Row,
    *,
    provider_inventory: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
) -> _Row:
    now = int(deps.time_now())
    last = _int_or(row.get("last_heartbeat"))
    closed_at = row.get("closed_at")
    age = max(0, now - last) if last else 0

    raw_ctrl = row.get("controllability")
    controllability: dict[str, object] = (
        dict(cast(Mapping[str, object], raw_ctrl)) if isinstance(raw_ctrl, Mapping) else {}
    )
    raw_caps = row.get("capabilities")
    caps_list = list(cast(Sequence[object], raw_caps)) if isinstance(raw_caps, Sequence) else []
    capabilities = {str(c) for c in caps_list}
    can_control = bool(
        not closed_at
        and (
            controllability.get("can_send_text")
            or controllability.get("can_interrupt")
            or controllability.get("can_terminate")
            or (controllability.get("can_control") and "terminal_control" in capabilities)
        )
    )
    has_verified_process = can_control
    if not closed_at and not has_verified_process:
        try:
            provider = str(row.get("provider") or "claude")
            if provider == "codex":
                reg_row = deps.codex_registry_row_for_strict_live_display(row)
                codex_inv = provider_inventory.get("codex", ()) if provider_inventory is not None else None
                has_verified_process = bool(
                    reg_row is not None
                    and deps.codex_inventory_registry_process_matches(reg_row, codex_inv)
                )
            else:
                live_inv = provider_inventory.get(provider, ()) if provider_inventory is not None else None
                if live_inv is not None:
                    has_verified_process = any(
                        deps.session_inventory_terminal_matches_row(provider, term, row)
                        for term in live_inv
                    )
                else:
                    has_verified_process = deps.session_has_verified_provider_process(row, provider)
        except Exception:  # allow-swallow: probe error treats process as unverified
            has_verified_process = False

    if closed_at:
        readable_state = "closed"
    elif has_verified_process or (provider_inventory is None and age <= 60 * 60):
        readable_state = "live"
    elif age <= 60 * 24 * 60:
        readable_state = "stale"
    else:
        readable_state = "offline"

    if can_control:
        control_state = "controllable"
        control_reason: object = None
    else:
        control_state = (
            "read_only"
            if readable_state == "closed" or bool(capabilities & _READ_CAP_HINTS)
            else "unavailable"
        )
        if readable_state == "closed":
            control_reason = "Session is closed; transcript remains readable."
        elif readable_state in {"stale", "offline"}:
            control_reason = "Session is not live on the Mac; transcript remains readable."
        else:
            control_reason = (
                controllability.get("reason")
                or "Live control metadata is unavailable; transcript remains readable."
            )
        controllability = {
            "can_send_text": False, "can_interrupt": False, "can_terminate": False,
            "reason": control_reason,
        }
        allowed_read_only = set(_STRICT_READ_ONLY_CAPS)
        if readable_state == "live":
            allowed_read_only.update({"resume", "terminal_output", "terminal_surface"})
        row["capabilities"] = [c for c in caps_list if c in allowed_read_only]

    row["readable_state"] = readable_state
    row["control_state"] = control_state
    row["control_reason"] = control_reason
    row["controllability"] = controllability
    row["stale_seconds"] = age
    return row


def decorate_session_lifecycle_row(
    deps: VisibilityDeps,
    row: _Row,
    *,
    provider_inventory: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    decorate_visible_fn: Callable[..., _Row] | None = None,
) -> _Row:
    _ = row.setdefault("closed_at", None)
    provider = str(row.get("provider") or "claude")
    native_id = str(row.get("native_id") or row.get("id") or "")
    if not ("turn_count" in row and "last_meaningful_turn_at" in row):
        transcript_path: Path | None = None
        if provider == "codex" and native_id:
            transcript_path = deps.resolve_codex_transcript(native_id)
        elif provider == "claude" and row.get("project") and row.get("claude_uuid"):
            transcript_path = (
                deps.home / ".claude" / "projects"
                / deps.encode_project_dir(str(row["project"]))
                / f"{row['claude_uuid']}.jsonl"
            )
        stats = deps.session_transcript_stats(transcript_path, provider, native_id)
        _ = row.setdefault("turn_count", stats.get("turn_count"))
        _ = row.setdefault("last_meaningful_turn_at", stats.get("last_meaningful_turn_at"))
    identity = deps.session_workspace_identity(row.get("project"))
    row["branch"] = identity.get("branch")
    row["worktree"] = identity.get("worktree")
    row["terminal_title"] = deps.session_terminal_title(row)
    decorated = (
        decorate_visible_fn(row, provider_inventory=provider_inventory)
        if decorate_visible_fn is not None
        else decorate_visible_session_row(deps, row, provider_inventory=provider_inventory)
    )
    _ = decorated.setdefault("closed_at", None)
    _ = decorated.setdefault("turn_count", None)
    if decorated.get("readable_state") == "closed":
        decorated["state"] = decorated.get("state") or "terminated"
    return decorated


def collect_visible_session_rows(
    deps: VisibilityDeps,
    provider_filter: str,
    active_within_min: int,
    limit: int = 200,
    *,
    live_only: bool = False,
    authoritative_inventory: bool = False,
    provider_inventory: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    collection_metadata: MutableMapping[str, object] | None = None,
    limit_fn: Callable[..., list[_Row]] | None = None,
    decorate_lifecycle_fn: Callable[..., _Row] | None = None,
    strict_live_fn: Callable[..., _Row | None] | None = None,
    truth_summary_fn: Callable[[Mapping[str, object]], Mapping[str, object]] | None = None,
) -> list[_Row]:
    rows: list[_Row] = []
    visible = deps.visible_agent_provider_ids()
    claude_inv = provider_inventory.get("claude", ()) if provider_inventory is not None else None
    codex_inv = provider_inventory.get("codex", ()) if provider_inventory is not None else None

    if provider_filter in ("all", "claude") and "claude" in visible:
        claude_rows = (
            deps.collect_session_rows_uncached(
                since_min=active_within_min, live_only=live_only, limit=max(limit + 1, 50),
                include_first_prompt=True, live_terminal_rows=claude_inv, require_complete=True,
            )
            if authoritative_inventory
            else deps.collect_session_rows(
                since_min=active_within_min, live_only=live_only, limit=max(limit, 50),
                include_first_prompt=True,
            )
        )
        for raw in claude_rows:
            native_id = str(raw.get("id") or "")
            claude_pid = _int_or(raw.get("claude_pid"))
            terminal_tty = str(raw.get("terminal_tty") or "")
            claude_uuid = str(raw.get("claude_uuid") or "")
            row = dict(raw)
            _ = deps.decorate_claude_session_row(row, native_id, claude_pid, terminal_tty)
            row.update(deps.turn_state_summary(claude_uuid))
            _ = deps.refresh_claude_observed_activity(row, row.get("project"), claude_uuid)
            rows.append(row)

    if provider_filter in ("all", "codex") and "codex" in visible:
        codex_rows = (
            deps.list_codex_sessions_uncached(
                live_only=live_only, active_within_min=active_within_min,
                live_terminal_rows=codex_inv,
            )
            if authoritative_inventory
            else deps.list_codex_sessions(live_only=live_only, active_within_min=active_within_min)
        )
        rows.extend(codex_rows)

    managed_rows = deps.managed_session_rows(
        provider_filter=provider_filter, live_only=live_only,
        active_within_min=active_within_min, limit=max(limit, 50),
        poll_live=not authoritative_inventory,
    )
    if authoritative_inventory and provider_inventory is not None:
        captured = [
            cast(_Row, fast_clone_json(dict(r)))
            for inv_rows in provider_inventory.values()
            for r in inv_rows
            if bool(r.get("managed"))
        ]
        captured_providers = {str(r.get("provider") or "") for r in captured}
        managed_rows = [
            r for r in managed_rows
            if not (
                str(r.get("provider") or "") in captured_providers
                and r.get("closed_at") is None
                and str(r.get("lifecycle") or "") in _ACTIVE_MANAGED_LIFECYCLES
            )
        ]
        managed_rows.extend(captured)
    managed_rows = [r for r in managed_rows if str(r.get("provider") or "") in visible]
    rows = deps.merge_managed_session_rows(rows, managed_rows)

    if provider_filter in ("all", "omp") and "omp" in visible and provider_inventory is not None:
        rows.extend(deps.omp_sessions_from_inventory({
            "checked_at": deps.time_now(), "terminals": provider_inventory.get("omp", ()),
        }))

    rows = deps.filter_tombstoned_session_rows(rows)
    rows = deps.collapse_live_session_rows_by_terminal(rows)
    codex_live_rows: Sequence[Mapping[str, object]] = (
        codex_inv
        if codex_inv is not None
        else (
            deps.codex_live_terminal_rows()
            if any(r.get("provider") == "codex" and r.get("closed_at") is None for r in rows)
            else []
        )
    )
    def apply_limit(
        target_rows: list[_Row],
        *,
        limit_val: int,
        codex_rows: Sequence[Mapping[str, object]] | None,
        claude_rows: Sequence[Mapping[str, object]] | None = None,
    ) -> list[_Row]:
        if limit_fn is not None:
            if claude_rows is None:
                return limit_fn(target_rows, limit=limit_val, codex_live_terminal_rows=codex_rows)
            return limit_fn(
                target_rows, limit=limit_val,
                codex_live_terminal_rows=codex_rows, claude_live_terminal_rows=claude_rows,
            )
        return limit_visible_session_rows(
            deps, target_rows, limit_val,
            codex_live_terminal_rows=codex_rows, claude_live_terminal_rows=claude_rows,
        )

    if not live_only:
        rows.sort(key=deps.session_meaningful_sort_key)
        rows = apply_limit(rows, limit_val=limit, codex_rows=codex_live_rows)

    detector = deps.ensure_session_loop_detector()
    if detector is not None:
        mono_now = deps.monotonic()
        should_eval = False
        with deps.stall_eval_lock:
            if mono_now - deps.get_last_stall_eval_monotonic() >= 5.0:
                deps.set_last_stall_eval_monotonic(mono_now)
                should_eval = True
        if should_eval:
            with suppress(Exception):
                facts_by_key: dict[str, dict[str, object]] = {}
                for r in rows:
                    r_id = str(r.get("id") or "")
                    if r_id:
                        att = r.get("terminal_attention")
                        facts_by_key[r_id] = {
                            "state": r.get("state"),
                            "is_closed": r.get("closed_at") is not None,
                            "needs_input": (
                                bool(cast(Mapping[str, object], att).get("needs_input"))
                                if isinstance(att, Mapping)
                                else False
                            ),
                        }
                _ = detector.evaluate_stalls(session_facts=facts_by_key)

    enriched: list[_Row] = []
    for row in rows:
        if row.get("provider") == "claude" and not row.get("managed"):
            native_id = str(row.get("native_id") or row.get("id") or "")
            claude_uuid = str(row.get("claude_uuid") or "")
            signal = deps.recent_session_signal(
                native_id, project=row.get("project"), claude_uuid=claude_uuid,
            )
            row["recent_anomaly"] = signal.get("anomaly")
            row["latest_command"] = signal.get("latest_command")
            row["latest_edit"] = signal.get("latest_edit")
        if detector is not None and row.get("recent_anomaly") is None:
            row_session_key = str(row.get("id") or "")
            if row_session_key:
                with suppress(Exception):
                    st_info = detector.session_status(row_session_key)
                    raw_adv = st_info.get("active_advisories")
                    if isinstance(raw_adv, Sequence) and raw_adv:
                        latest = cast(Mapping[str, object], raw_adv[-1])
                        row["recent_anomaly"] = {
                            "kind": f"loop:{latest.get('signal') or 'unknown'}",
                            "title": latest.get("title"),
                            "detail": latest.get("summary"),
                        }
        if row.get("managed"):
            enriched.append(row)
        elif decorate_lifecycle_fn is not None:
            enriched.append(
                decorate_lifecycle_fn(row)
                if provider_inventory is None
                else decorate_lifecycle_fn(row, provider_inventory=provider_inventory)
            )
        else:
            enriched.append(
                decorate_session_lifecycle_row(deps, row, provider_inventory=provider_inventory)
            )
    rows = enriched

    if live_only:
        projected_rows: list[_Row] = []
        for row in rows:
            if row.get("managed"):
                if row.get("closed_at") is None and row.get("lifecycle") in _ACTIVE_MANAGED_LIFECYCLES:
                    projected_rows.append(row)
                continue
            if strict_live_fn is not None:
                projected = (
                    strict_live_fn(row, codex_live_rows)
                    if provider_inventory is None
                    else strict_live_fn(row, codex_live_rows, claude_inv)
                )
            else:
                projected = strict_live_projection(
                    deps, row, codex_live_rows,
                    None if provider_inventory is None else claude_inv,
                )
            if projected is not None:
                projected_rows.append(projected)
        rows = projected_rows

    rows.sort(key=deps.session_meaningful_sort_key)
    pre_limit_count = len(rows)
    rows = apply_limit(rows, limit_val=limit, codex_rows=codex_live_rows, claude_rows=claude_inv)
    if collection_metadata is not None:
        collection_metadata["pre_limit_count"] = pre_limit_count
        collection_metadata["truncated"] = len(rows) < pre_limit_count
    summary_fn = truth_summary_fn or runtime_truth_summary_for_row
    for row in rows:
        row["runtime_truth_summary"] = summary_fn(row)
    _ = deps.record_sessions_scan(rows)
    return rows
