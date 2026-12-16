"""OMP provider inventory reconciliation and unified provider session inventory capture."""

from __future__ import annotations

import os
import re
import subprocess
import threading
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol, cast

from daemon_infra import fast_clone_json

type _Row = MutableMapping[str, object]

_TTY_FULL_RE = re.compile(r"/dev/ttys[0-9]{3,}")
_ACTIVE_MANAGED_LIFECYCLES = frozenset({"launching", "running", "waiting", "blocked", "closing"})


def _text(value: object) -> str:
    return str(value or "").strip()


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


class _ManagedManagerLike(Protocol):
    def list_rows(self, **kwargs: object) -> list[object]: ...


@dataclass(frozen=True, slots=True)
class ProviderReconcileDeps:
    placeholder_min_process_age_seconds: float
    omp_cache_ttl_seconds: float
    omp_cache_lock: threading.Lock
    omp_cache: MutableMapping[str, object]
    ambient_membership_providers: frozenset[str]
    codex_scan_lock: threading.Lock
    codex_scan_cache: Mapping[str, object]
    claude_scan_lock: threading.Lock
    claude_scan_cache: Mapping[str, object]
    scan_provider_process_rows_is_default: bool
    omp_inventory_from_rows_is_default: bool
    is_callable_unpatched: Callable[[object], bool]
    omp_inventory_cache_signature: Callable[[], tuple[object, ...]]
    session_membership_provider_ids: Callable[[], set[str]]
    scan_provider_process_rows: Callable[..., tuple[bool, list[_Row], Mapping[int, Mapping[str, object]]]]
    omp_provider_inventory_from_process_rows: Callable[..., dict[str, object]]
    agent_registry_live: Callable[..., list[_Row]]
    omp_pairling_pending_terminal: Callable[[Mapping[str, object] | None, Sequence[Mapping[str, object]]], dict[str, object] | None]
    provider_terminal_identity_metadata: Callable[[Mapping[str, object]], Mapping[str, object]]
    agent_registry_get: Callable[[str, str], _Row | None]
    omp_inventory_registry_process_matches: Callable[[Mapping[str, object], Sequence[Mapping[str, object]]], bool]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object] | None], object]
    broker_pid: Callable[[object], int]
    broker_slave_tty: Callable[[object], str]
    broker_runtime_relation: Callable[[], str]
    broker_supports_current_atomic_control: Callable[[str], bool]
    broker_session_id: Callable[[object], str]
    durable_send_scope_id_from_row: Callable[..., str]
    agent_registry_update_control: Callable[..., object]
    agent_registry_upsert: Callable[..., bool]
    agent_registry_mark_closed: Callable[[str, str], object]
    ensure_managed_manager: Callable[[], _ManagedManagerLike | None]
    codex_live_terminal_rows_locked: Callable[..., list[_Row]]
    claude_live_terminal_rows_locked: Callable[..., list[_Row]]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]


def omp_registry_runtime_metadata(
    deps: ProviderReconcileDeps, terminal: Mapping[str, object], existing: Mapping[str, object] | None,
) -> dict[str, str]:
    stored = deps.registry_metadata_from_row(existing)
    runtime: dict[str, str] = {}
    for key in ("model", "effort"):
        for val in (terminal.get(key), stored.get(key)):
            if isinstance(val, str) and val.strip():
                runtime[key] = val.strip()
                break
    return runtime


def omp_reconcile_provider_inventory(
    deps: ProviderReconcileDeps,
    inventory: Mapping[str, object],
    *,
    registry_rows: Sequence[_Row] | None = None,
) -> None:
    if inventory.get("probe_state") != "exact" or not bool(inventory.get("membership_complete")):
        return
    reg_rows: list[_Row] = (
        list(registry_rows) if registry_rows is not None else deps.agent_registry_live("omp", limit=1000)
    )
    raw_terms = inventory.get("terminals")
    terminals: list[_Row] = (
        [t for t in cast(Sequence[object], raw_terms) if isinstance(t, MutableMapping)]
        if isinstance(raw_terms, Sequence)
        else []
    )
    live_ids: set[str] = set()
    for term in terminals:
        if str(term.get("identity_probe_state") or "") != "pairling_pending_process":
            continue
        native_id = str(term.get("native_id") or "")
        pending_row = next((r for r in reg_rows if str(r.get("native_id") or "") == native_id), None)
        if deps.omp_pairling_pending_terminal(pending_row, [term]) is not None:
            live_ids.add(native_id)

    for term in terminals:
        if str(term.get("identity_probe_state") or "") != "exact":
            continue
        native_id = str(term.get("native_id") or "")
        project = str(term.get("project") or "")
        pid = _int_or(term.get("pid"))
        terminal_tty = str(term.get("terminal_tty") or "")
        process_started_at = _float_or(term.get("process_started_at"))
        if not native_id or not project or pid <= 0 or not terminal_tty or process_started_at <= 0:
            continue
        metadata: dict[str, object] = {
            "provider_tty": str(term.get("tty") or terminal_tty),
            "process_started_at": process_started_at,
            "output_path": str(term.get("output_path") or ""),
            "session_path": str(term.get("session_path") or ""),
            "command": str(term.get("command") or ""),
            "identity_probe_state": "exact",
            "can_control": bool(term.get("can_control")),
            "record_mtime": _float_or(term.get("record_mtime")),
            "source": str(term.get("source") or "omp_terminal_record"),
            "terminal_only": bool(term.get("terminal_only")),
            "discovered_by": "terminal_scan" if term.get("terminal_only") is True else "terminal_record",
        }
        term_id_meta = deps.provider_terminal_identity_metadata(term)
        for k, v in term_id_meta.items():
            if v is not None:
                metadata[k] = v

        existing = deps.agent_registry_get("omp", native_id)
        pending_owner: _Row | None = None
        if existing is None or not deps.omp_inventory_registry_process_matches(existing, [term]):
            pending_matches = [r for r in reg_rows if deps.omp_pairling_pending_terminal(r, [term]) is not None]
            if len(pending_matches) > 1:
                continue
            if len(pending_matches) == 1:
                pending_owner = pending_matches[0]
                existing = pending_owner
        metadata.update(omp_registry_runtime_metadata(deps, term, existing))
        registry_terminal_tty = terminal_tty
        existing_matches_canonical = (
            existing is not None and deps.omp_inventory_registry_process_matches(existing, [term])
        )
        if pending_owner is not None or existing_matches_canonical:
            durable_meta = deps.registry_metadata_from_row(existing)
            metadata = {**durable_meta, **metadata}
            existing_tty = str((existing or {}).get("terminal_tty") or "")
            obs_owner_pid = _int_or(term.get("terminal_owner_pid"))
            obs_owner_started = _float_or(term.get("terminal_owner_process_started_at"))
            obs_provider_tty = str(term.get("tty") or terminal_tty)
            obs_script = bool(terminal_tty != obs_provider_tty and obs_owner_pid > 0 and obs_owner_started > 0)
            if not obs_script and _TTY_FULL_RE.fullmatch(existing_tty):
                registry_terminal_tty = existing_tty
                term["terminal_tty"] = existing_tty

        existing_native_id = str((existing or {}).get("native_id") or native_id)
        broker_session = deps.registry_owned_broker_session("omp", existing_native_id, existing)
        if (
            broker_session is not None
            and os.path.realpath(str((existing or {}).get("project") or "")) == os.path.realpath(project)
            and deps.broker_pid(broker_session) == pid
            and deps.broker_slave_tty(broker_session) == terminal_tty
        ):
            broker_rel = deps.broker_runtime_relation()
            cur_atomic = broker_rel == "current" and deps.broker_supports_current_atomic_control(broker_rel)
            durable_meta = deps.registry_metadata_from_row(existing)
            metadata = {**durable_meta, **metadata, "terminal_source": "broker_vt"}
            term.update({
                "broker_id": deps.broker_session_id(broker_session),
                "terminal_source": "broker_vt",
                "can_control": cur_atomic,
                "control_profile": "current_atomic_v2" if cur_atomic else "read_only",
            })

        durable_scope = deps.durable_send_scope_id_from_row(existing, provider="omp", native_id=native_id)
        if durable_scope:
            term["send_scope_id"] = durable_scope
        working_on = str(term.get("title") or "")
        existing_matches_obs = bool(
            existing_matches_canonical
            and pending_owner is None
            and existing_native_id == native_id
            and existing is not None
            and existing.get("closed_at") is None
            and _int_or(existing.get("pid")) == pid
            and str(existing.get("terminal_tty") or "") == registry_terminal_tty
            and str(existing.get("state") or "") == "running"
            and str(existing.get("working_on") or "") == working_on
            and deps.registry_metadata_from_row(existing) == metadata
        )
        if existing_matches_obs:
            _ = deps.agent_registry_update_control(
                "omp", native_id, pid=pid, terminal_tty=registry_terminal_tty,
                state="running", working_on=working_on, publish_event=False,
            )
            live_ids.add(native_id)
            continue
        if (
            metadata.get("terminal_only") is True
            and existing is None
            and deps.time_now() - process_started_at < deps.placeholder_min_process_age_seconds
        ):
            live_ids.add(native_id)
            continue
        if deps.agent_registry_upsert(
            "omp", native_id, project, pid=pid, terminal_tty=registry_terminal_tty,
            state="running", metadata=metadata, working_on=working_on,
        ):
            live_ids.add(native_id)
            if pending_owner is not None:
                p_nid = str(pending_owner.get("native_id") or "")
                if p_nid and p_nid != native_id:
                    _ = deps.agent_registry_mark_closed("omp", p_nid)
                    live_ids.add(p_nid)

    for row in reg_rows:
        nid = str(row.get("native_id") or "")
        if not nid or nid in live_ids:
            continue
        if deps.registry_owned_broker_session("omp", nid, row) is not None:
            continue
        _ = deps.agent_registry_mark_closed("omp", nid)


def capture_sessions_provider_inventory(
    deps: ProviderReconcileDeps,
    provider: str,
    *,
    force_refresh: bool = False,
    reconcile_omp_fn: Callable[..., None] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    can_cache_omp = (
        provider == "omp"
        and not force_refresh
        and deps.scan_provider_process_rows_is_default
        and deps.omp_inventory_from_rows_is_default
        and deps.is_callable_unpatched(subprocess.run)
    )
    omp_sig = deps.omp_inventory_cache_signature() if can_cache_omp else None
    if can_cache_omp and omp_sig is not None:
        now_mono = deps.monotonic()
        cached_hit: dict[str, object] | None = None
        with deps.omp_cache_lock:
            cached_ts = _float_or(deps.omp_cache.get("ts"))
            cached_sig = deps.omp_cache.get("sig")
            cached_payload = deps.omp_cache.get("payload")
            if (
                cached_sig == omp_sig
                and isinstance(cached_payload, dict)
                and now_mono - cached_ts < deps.omp_cache_ttl_seconds
            ):
                cached_hit = cast(dict[str, object], cached_payload)
        if cached_hit is not None:
            return cast(dict[str, object], fast_clone_json(cached_hit))

    omp_inventory: dict[str, object] | None = None
    if provider == "omp":
        if provider not in deps.session_membership_provider_ids():
            return {
                "provider": provider, "rows": [], "probe_state": "unsupported",
                "membership_complete": False, "checked_at": deps.time_now(),
            }
        scan_ok, process_rows, process_snapshot = deps.scan_provider_process_rows(
            "omp", include_snapshot=True,
        )
        if not scan_ok:
            return {
                "provider": "omp", "rows": [], "terminals": [], "checked_at": deps.time_now(),
                "probe_state": "failed", "probe_reason": "process_scan_failed",
                "membership_complete": False,
            }
        inventory = deps.omp_provider_inventory_from_process_rows(
            process_rows, process_snapshot=process_snapshot,
        )
        reg_rows = deps.agent_registry_live("omp", limit=1000)
        raw_canonical = inventory.get("terminals")
        canonical_terms: list[dict[str, object]] = (
            list(cast(list[dict[str, object]], raw_canonical)) if isinstance(raw_canonical, list) else []
        )
        pending_terms: list[dict[str, object]] = []
        for row in reg_rows:
            pending = deps.omp_pairling_pending_terminal(row, process_rows)
            if pending is None:
                continue
            if any(
                _int_or(t.get("pid")) == _int_or(pending.get("pid"))
                and str(t.get("tty") or "") == str(pending.get("tty") or "")
                and abs(_float_or(t.get("process_started_at")) - _float_or(pending.get("process_started_at"))) <= 2
                for t in canonical_terms
            ):
                continue
            pending_terms.append(pending)
        combined_terms = canonical_terms + pending_terms
        inventory["terminals"] = combined_terms
        inventory["rows"] = list(combined_terms)
        if reconcile_omp_fn is not None:
            reconcile_omp_fn(inventory, registry_rows=reg_rows)
        else:
            omp_reconcile_provider_inventory(deps, inventory, registry_rows=reg_rows)
        if inventory.get("probe_state") != "exact" or not bool(inventory.get("membership_complete")):
            return inventory
        omp_inventory = inventory

    if provider not in deps.session_membership_provider_ids():
        return {
            "provider": provider, "rows": [], "probe_state": "unsupported",
            "membership_complete": False, "checked_at": deps.time_now(),
        }

    manager = deps.ensure_managed_manager()
    if manager is None:
        return {
            "provider": provider, "rows": [], "probe_state": "failed",
            "probe_reason": "managed_session_inventory_unavailable",
            "membership_complete": False, "checked_at": deps.time_now(),
        }
    try:
        if hasattr(manager, "_list_rows_cache"):
            managed_rows = manager.list_rows(
                provider=provider, live_only=True, active_within_min=None,
                limit=201, poll_live=True, max_cache_age_seconds=1.0,
            )
        else:
            managed_rows = manager.list_rows(
                provider=provider, live_only=True, active_within_min=None, limit=201, poll_live=True,
            )
    except Exception as err:
        return {
            "provider": provider, "rows": [], "probe_state": "failed",
            "probe_reason": f"managed_session_inventory_failed:{type(err).__name__}",
            "membership_complete": False, "checked_at": deps.time_now(),
        }
    if len(managed_rows) >= 201:
        return {
            "provider": provider, "rows": cast(list[object], fast_clone_json(managed_rows)), "probe_state": "incomplete",
            "probe_reason": "managed_session_inventory_truncated",
            "membership_complete": False, "checked_at": deps.time_now(),
        }
    if any(
        not isinstance(r, Mapping)
        or not bool(cast(Mapping[str, object], r).get("managed"))
        or _text(cast(Mapping[str, object], r).get("provider")).lower() != provider
        or cast(Mapping[str, object], r).get("closed_at") is not None
        or str(cast(Mapping[str, object], r).get("lifecycle") or "") not in _ACTIVE_MANAGED_LIFECYCLES
        for r in managed_rows
    ):
        return {
            "provider": provider, "rows": [], "probe_state": "failed",
            "probe_reason": "managed_session_inventory_invalid",
            "membership_complete": False, "checked_at": deps.time_now(),
        }

    if omp_inventory is not None:
        omp_rows = cast(list[object], omp_inventory.get("rows") or [])
        result: dict[str, object] = {
            **omp_inventory,
            "rows": cast(list[object], fast_clone_json(omp_rows)) + cast(list[object], fast_clone_json(managed_rows)),
            "checked_at": deps.time_now(),
        }
        if can_cache_omp:
            cached_copy = fast_clone_json(result)
            with deps.omp_cache_lock:
                deps.omp_cache["ts"] = deps.monotonic()
                deps.omp_cache["sig"] = deps.omp_inventory_cache_signature()
                deps.omp_cache["payload"] = cached_copy
        return result

    if provider not in deps.ambient_membership_providers:
        return {
            "provider": provider, "rows": cast(list[object], fast_clone_json(managed_rows)), "probe_state": "exact",
            "membership_complete": True, "checked_at": deps.time_now(),
        }

    if provider == "codex":
        lock, cache, loader = deps.codex_scan_lock, deps.codex_scan_cache, deps.codex_live_terminal_rows_locked
    else:
        lock, cache, loader = deps.claude_scan_lock, deps.claude_scan_cache, deps.claude_live_terminal_rows_locked
    with lock:
        ambient_rows = loader(force_refresh=True)
        probe_state = str(cache.get("probe_state") or "unknown")
        membership_complete = bool(cache.get("membership_complete"))
    return {
        "provider": provider,
        "rows": cast(list[object], fast_clone_json(ambient_rows)) + cast(list[object], fast_clone_json(managed_rows)),
        "probe_state": probe_state,
        "membership_complete": membership_complete,
        "checked_at": deps.time_now(),
    }
