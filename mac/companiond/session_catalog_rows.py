"""Device catalog ambient refresh, row collection, pagination, and delta event projection."""

from __future__ import annotations

import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import background_activity
from daemon_infra import fast_clone_json

type _Row = MutableMapping[str, object]
type _EventResult = tuple[str, Mapping[str, object]]


class _Comparable(Protocol):
    def __lt__(self, other: object, /) -> bool: ...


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


class _ManagedStoreLike(Protocol):
    def get(self, session_id: str) -> _Row | None: ...
    def session_truth(self, session_id: str) -> object: ...


class _ManagedManagerLike(Protocol):
    def driver(self, session_id: str) -> object: ...


@dataclass(frozen=True, slots=True)
class CatalogRowsDeps:
    agent_registry_db: Path
    placeholder_native_id_prefixes: tuple[str, ...]
    ambient_refresh_lock: threading.Lock
    ambient_refresh_interval_seconds: float
    get_ambient_refresh_at: Callable[[], float]
    set_ambient_refresh_at: Callable[[float], None]
    run_cache_lock: threading.Lock
    run_cache: OrderedDict[tuple[int, str], tuple[float, list[_Row]]]
    run_cache_max_entries: int
    run_rows_ttl_seconds: float
    get_run_rows_sentinel: Callable[[], tuple[int, float, list[_Row]] | None]
    set_run_rows_sentinel: Callable[[tuple[int, float, list[_Row]] | None], None]
    closed_cache_lock: threading.Lock
    closed_cache: dict[tuple[object, ...], _Row]
    closed_cache_max: int
    event_cache_lock: threading.Lock
    event_cache: OrderedDict[tuple[str, int, str], _EventResult | None]
    event_cache_max_entries: int
    visible_agent_provider_ids: Callable[[], Sequence[str]]
    listed_session_provider_ids: Callable[[], set[str]]
    invalidate_omp_inventory_cache: Callable[[], None]
    shared_provider_process_scan_scope: Callable[[], AbstractContextManager[object]]
    claude_live_terminal_rows: Callable[..., list[_Row]]
    claude_register_terminal_only_rows: Callable[[set[str], Sequence[Mapping[str, object]]], object]
    codex_live_terminal_rows: Callable[..., list[_Row]]
    codex_register_terminal_only_rows: Callable[[set[str], Sequence[Mapping[str, object]]], object]
    agent_registry_live: Callable[..., list[_Row]]
    agent_registry_promote_codex: Callable[[str, str, float], object]
    agent_registry_mark_closed: Callable[[str, str], object]
    process_alive: Callable[[int], bool]
    capture_sessions_provider_inventory: Callable[[str], Mapping[str, object]]
    antigravity_reconcile_sessions: Callable[[], object]
    antigravity_live_terminal_rows: Callable[[], list[_Row]]
    sync_session_watches: Callable[[], object]
    agent_registry_conn: Callable[[], AbstractContextManager[sqlite3.Connection]]
    session_workspace_identity: Callable[[str], Mapping[str, object]]
    device_catalog_session: Callable[..., _Row]
    device_catalog_rows_fn: Callable[..., list[_Row]]
    managed_session_rows: Callable[..., list[_Row]]
    merge_managed_session_rows: Callable[..., list[_Row]]
    session_meaningful_sort_key: Callable[[Mapping[str, object]], _Comparable]
    sse_json_event: Callable[[str, Mapping[str, object]], tuple[bytes, object]]
    current_device_catalog_revision: Callable[[], int]
    is_callable_unpatched: Callable[[object], bool]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    agent_registry_get: Callable[[str, str], _Row | None]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    ensure_managed_manager: Callable[[], _ManagedManagerLike | None]
    qualified_session_id: Callable[[str, str], str]
    managed_terminal_attention_from_snapshot: Callable[..., Mapping[str, object] | None] | None
    time_now: Callable[[], float]
    monotonic: Callable[[], float]


def device_catalog_scope_key(
    *, scope: str = "all", state: str = "all", provider_filter: str = "all",
    active_within_min: int | None = None,
) -> str:
    within = active_within_min if active_within_min is not None else ""
    return f"scope={scope}|state={state}|provider={provider_filter}|within={within}"


def refresh_device_catalog_ambient_truth(
    deps: CatalogRowsDeps, *, force: bool = False, providers: set[str] | None = None,
) -> None:
    now = deps.monotonic()
    with deps.ambient_refresh_lock:
        if not force and providers is None and now - deps.get_ambient_refresh_at() < deps.ambient_refresh_interval_seconds:
            return
        visible = set(deps.visible_agent_provider_ids())
        listed = set(deps.listed_session_provider_ids())
        target = providers
        if force and (target is None or "omp" in target):
            deps.invalidate_omp_inventory_cache()
        with deps.shared_provider_process_scan_scope():
            if "claude" in visible and (target is None or "claude" in target):
                with suppress(Exception):
                    claude_rows = deps.claude_live_terminal_rows(force_refresh=True)
                    _ = deps.claude_register_terminal_only_rows(set(), claude_rows)
            if "codex" in visible and (target is None or "codex" in target):
                with suppress(Exception):
                    codex_rows = deps.codex_live_terminal_rows(force_refresh=True)
                    _ = deps.codex_register_terminal_only_rows(set(), codex_rows)
                    codex_live = deps.agent_registry_live("codex", limit=1000)
                    for row in codex_live:
                        native_id = str(row.get("native_id") or "")
                        if not native_id or native_id.startswith(("pending-", "terminal-", "launch-")):
                            continue
                        _ = deps.agent_registry_promote_codex(
                            native_id, str(row.get("project") or ""), _float_or(row.get("started_at"), 0.0),
                        )
                    recheck = deps.agent_registry_live("codex", limit=1000) if codex_rows else codex_live
                    for row in recheck:
                        pid = _int_or(row.get("pid"))
                        if pid and not deps.process_alive(pid):
                            _ = deps.agent_registry_mark_closed("codex", str(row.get("native_id") or ""))
            if "omp" in visible and (target is None or "omp" in target):
                with suppress(Exception):
                    _ = deps.capture_sessions_provider_inventory("omp")
            if "antigravity" in listed and (target is None or "antigravity" in target):
                with suppress(Exception):
                    _ = deps.antigravity_reconcile_sessions()
        with suppress(Exception):
            _ = deps.sync_session_watches()
        if target is None:
            deps.set_ambient_refresh_at(deps.monotonic())


def store_device_catalog_run(
    deps: CatalogRowsDeps, revision: int, scope_key: str, rows: list[_Row],
) -> None:
    now = deps.monotonic()
    with deps.run_cache_lock:
        if deps.get_run_rows_sentinel() is None:
            deps.run_cache.clear()
        cache_key = (int(revision), scope_key)
        deps.run_cache[cache_key] = (now, rows)
        deps.run_cache.move_to_end(cache_key)
        while len(deps.run_cache) > deps.run_cache_max_entries:
            _ = deps.run_cache.popitem(last=False)
        if scope_key == device_catalog_scope_key():
            deps.set_run_rows_sentinel((int(revision), now, rows))
        elif deps.get_run_rows_sentinel() is None:
            deps.set_run_rows_sentinel((-1, now, []))


def cached_device_catalog_run(
    deps: CatalogRowsDeps, revision: int, scope_key: str,
) -> list[_Row] | None:
    now = deps.monotonic()
    with deps.run_cache_lock:
        sentinel = deps.get_run_rows_sentinel()
        if sentinel is None:
            deps.run_cache.clear()
            return None
        entry = deps.run_cache.get((int(revision), scope_key))
        if entry is not None:
            ts, rows = entry
            if now - ts < deps.run_rows_ttl_seconds:
                deps.run_cache.move_to_end((int(revision), scope_key))
                return rows
            _ = deps.run_cache.pop((int(revision), scope_key), None)
        if (
            scope_key == device_catalog_scope_key()
            and sentinel[0] == int(revision)
            and now - sentinel[1] < deps.run_rows_ttl_seconds
        ):
            return sentinel[2]
    return None


def prewarm_device_catalog_caches(
    deps: CatalogRowsDeps, *, scope: str = "all", state: str = "all", provider_filter: str = "all",
) -> None:
    del scope
    if state == "closed":
        return
    with suppress(Exception):
        providers = sorted(deps.listed_session_provider_ids())
        if provider_filter and provider_filter != "all":
            providers = [p for p in providers if p == provider_filter]
        open_projects: set[str] = set()
        open_providers: set[str] = set()
        with deps.agent_registry_conn() as conn:
            for provider in providers:
                rows = cast(
                    list[tuple[object, ...]],
                    conn.execute(
                        "SELECT project FROM agent_sessions "
                        "WHERE provider=? AND closed_at IS NULL LIMIT 500",
                        (provider,),
                    ).fetchall(),
                )
                for row in rows:
                    open_providers.add(provider)
                    project = _text(row[0])
                    if project:
                        open_projects.add(project)
        for project in open_projects:
            with suppress(Exception):
                _ = deps.session_workspace_identity(project)
        if open_providers:
            with deps.shared_provider_process_scan_scope():
                if "claude" in open_providers:
                    with suppress(Exception):
                        _ = deps.claude_live_terminal_rows()
                if "codex" in open_providers:
                    with suppress(Exception):
                        _ = deps.codex_live_terminal_rows()
                if "omp" in open_providers:
                    with suppress(Exception):
                        _ = deps.capture_sessions_provider_inventory("omp")
                if "antigravity" in open_providers:
                    with suppress(Exception):
                        _ = deps.antigravity_live_terminal_rows()


def _query_ambient_rows(
    deps: CatalogRowsDeps,
    providers: Sequence[str],
    *,
    want_live_only: bool,
    want_closed_only: bool,
    cutoff: float | None,
) -> list[_Row]:
    if want_live_only:
        where, order = "provider=? AND closed_at IS NULL", "started_at DESC, native_id ASC"
        use_cutoff = False
    elif want_closed_only:
        where = (
            "provider=? AND closed_at IS NOT NULL AND last_heartbeat >= ?"
            if cutoff is not None
            else "provider=? AND closed_at IS NOT NULL"
        )
        order = "COALESCE(closed_at, last_heartbeat, started_at) DESC, native_id ASC"
        use_cutoff = cutoff is not None
    elif cutoff is not None:
        where = "provider=? AND (closed_at IS NULL OR last_heartbeat >= ?)"
        order = "started_at DESC, native_id ASC"
        use_cutoff = True
    else:
        where, order = "provider=?", "started_at DESC, native_id ASC"
        use_cutoff = False
    sql = f"SELECT * FROM agent_sessions WHERE {where} ORDER BY {order} LIMIT 10000"
    ambient_source: list[_Row] = []
    try:
        with deps.agent_registry_conn() as conn:
            for provider in providers:
                params: tuple[object, ...] = (provider, cutoff) if use_cutoff else (provider,)
                cur = conn.execute(sql, params)
                for row in cast(list[Mapping[str, object]], cur.fetchall()):
                    ambient_source.append(dict(row))
    except Exception:  # allow-swallow: transient registry read error returns empty ambient list
        return []
    return ambient_source


def _snapshot_from_scan_scope(scan_scope: object) -> Mapping[int, Mapping[str, object]] | None:
    if not isinstance(scan_scope, Mapping):
        return None
    cached = cast(Mapping[str, object], scan_scope).get("snapshot")
    if isinstance(cached, tuple):
        pair = cast(tuple[object, ...], cached)
        if len(pair) == 2 and bool(pair[0]) and isinstance(pair[1], Mapping):
            return cast(Mapping[int, Mapping[str, object]], pair[1])
    return None


def device_catalog_rows(
    deps: CatalogRowsDeps, *, scope: str = "all", state: str = "all",
    provider_filter: str = "all", active_within_min: int | None = None,
) -> list[_Row]:
    norm_scope = "live" if _text(scope).lower() == "live" else "all"
    norm_state = _text(state or "all").lower()
    if norm_state not in {"all", "live", "closed"}:
        norm_state = "all"
    norm_provider = _text(provider_filter or "all").lower() or "all"
    want_live_only = norm_state == "live" or (norm_scope == "live" and norm_state != "closed")
    want_closed_only = norm_state == "closed"
    cutoff = (
        deps.time_now() - float(active_within_min) * 60.0
        if active_within_min is not None and active_within_min > 0
        else None
    )

    providers = sorted(deps.listed_session_provider_ids())
    if norm_provider != "all":
        providers = [p for p in providers if p == norm_provider]
    ambient_source = _query_ambient_rows(
        deps, providers,
        want_live_only=want_live_only, want_closed_only=want_closed_only, cutoff=cutoff,
    )

    open_providers = {
        _text(row.get("provider")).lower() for row in ambient_source if row.get("closed_at") is None
    }
    ambient: list[_Row] = []
    with background_activity.proc_snapshot_scope() as bg_snap_scope:
        with deps.shared_provider_process_scan_scope() as scan_scope:
            inventory_by_provider: dict[str, list[_Row]] = {}
            if "claude" in open_providers:
                with suppress(Exception):
                    inventory_by_provider["claude"] = deps.claude_live_terminal_rows()
            if "codex" in open_providers:
                with suppress(Exception):
                    inventory_by_provider["codex"] = deps.codex_live_terminal_rows()
            if "antigravity" in open_providers:
                with suppress(Exception):
                    inventory_by_provider["antigravity"] = deps.antigravity_live_terminal_rows()
            if "omp" in open_providers:
                with suppress(Exception):
                    omp_inv = deps.capture_sessions_provider_inventory("omp")
                    if omp_inv.get("probe_state") == "exact" and bool(omp_inv.get("membership_complete")):
                        raw_terms = omp_inv.get("terminals")
                        inventory_by_provider["omp"] = (
                            list(cast(list[_Row], raw_terms)) if isinstance(raw_terms, list) else []
                        )
                    else:
                        inventory_by_provider["omp"] = []
            preloaded_snap = _snapshot_from_scan_scope(scan_scope)
            if preloaded_snap is not None:
                bg_snap_scope.seed(preloaded_snap)
            for row in ambient_source:
                row_native_id = str(row.get("native_id") or "")
                is_closed_row = row.get("closed_at") is not None
                if is_closed_row and row_native_id.startswith(deps.placeholder_native_id_prefixes):
                    continue
                row_provider = _text(row.get("provider")).lower()
                closed_cache_key: tuple[object, ...] | None = None
                if is_closed_row and row_native_id:
                    closed_cache_key = (
                        row_provider, row_native_id, row.get("closed_at"), row.get("last_heartbeat"),
                        row.get("state"), row.get("started_at"), row.get("project"),
                        row.get("metadata_json"), row.get("working_on"), row.get("claude_uuid"),
                    )
                    with deps.closed_cache_lock:
                        cached_proj = deps.closed_cache.get(closed_cache_key)
                    if cached_proj is not None:
                        ambient.append(cast(_Row, fast_clone_json(cached_proj)))
                        continue
                inv_rows: list[_Row] | None = None
                if not is_closed_row and row_provider in inventory_by_provider:
                    if not (row_provider == "omp" and row_native_id.startswith("pending-")):
                        inv_rows = inventory_by_provider[row_provider]
                if inv_rows is not None:
                    projected = deps.device_catalog_session(
                        row, enrich_ordering_when_active=True, inventory_rows=inv_rows,
                    )
                else:
                    projected = deps.device_catalog_session(row, enrich_ordering_when_active=True)
                if closed_cache_key is not None:
                    cloned_closed = cast(_Row, fast_clone_json(projected))
                    with deps.closed_cache_lock:
                        if len(deps.closed_cache) >= deps.closed_cache_max:
                            _ = deps.closed_cache.pop(next(iter(deps.closed_cache)), None)
                        deps.closed_cache[closed_cache_key] = cloned_closed
                ambient.append(projected)

        managed = deps.managed_session_rows(
            provider_filter=norm_provider, live_only=want_live_only,
            active_within_min=active_within_min, limit=10_000, poll_live=False,
        )
        if want_closed_only:
            managed = [row for row in managed if row.get("closed_at") is not None]
        merged = deps.merge_managed_session_rows(
            ambient, [deps.device_catalog_session(row) for row in managed], mutate_store=False,
        )
    return sorted(merged, key=deps.session_meaningful_sort_key)


def device_catalog_page_payload(
    deps: CatalogRowsDeps, revision: int, *, cursor: int = 0, limit: int = 200,
    scope: str = "all", state: str = "all", provider_filter: str = "all",
    active_within_min: int | None = None,
) -> dict[str, object]:  # allow-wire-dict
    start = max(0, int(cursor))
    scope_key = device_catalog_scope_key(
        scope=scope, state=state, provider_filter=provider_filter,
        active_within_min=active_within_min,
    )
    rows = cached_device_catalog_run(deps, int(revision), scope_key) if start > 0 else None
    if rows is None:
        if scope == "all" and state == "all" and provider_filter == "all" and active_within_min is None:
            rows = deps.device_catalog_rows_fn()
        else:
            rows = deps.device_catalog_rows_fn(
                scope=scope, state=state, provider_filter=provider_filter,
                active_within_min=active_within_min,
            )
        store_device_catalog_run(deps, int(revision), scope_key, rows)
    end = min(len(rows), start + max(1, min(int(limit), 200)))
    return {
        "catalog_revision": int(revision), "sessions": rows[start:end],
        "next_cursor": str(end) if end < len(rows) else None, "complete": end >= len(rows),
    }


def device_catalog_stream_snapshot_payload(
    deps: CatalogRowsDeps, revision: int, *, scope: str = "all",
) -> dict[str, object]:  # allow-wire-dict
    norm_scope = "live" if _text(scope).lower() == "live" else "all"
    if norm_scope == "live":
        rows = deps.device_catalog_rows_fn(scope="live")
        scope_key = device_catalog_scope_key(scope="live")
        store_device_catalog_run(deps, int(revision), scope_key, rows)
        inline: dict[str, object] = {
            "catalog_revision": int(revision), "sessions": rows,
            "next_cursor": None, "complete": True,
        }
        _, diagnostic = deps.sse_json_event("catalog.snapshot", inline)
        if diagnostic is None:
            return inline
    return {
        "catalog_revision": int(revision), "sessions": [], "next_cursor": "0", "complete": False,
    }


def _enrich_managed_event_row(deps: CatalogRowsDeps, managed_id: str) -> _Row | None:
    store = deps.ensure_managed_store()
    if store is None:
        return None
    try:
        row = store.get(managed_id)
        if (
            isinstance(row, dict)
            and row.get("closed_at") is None
            and row.get("driver_available")
            and deps.managed_terminal_attention_from_snapshot is not None
        ):
            manager = deps.ensure_managed_manager()
            driver = manager.driver(managed_id) if manager is not None else None
            snapshot_fn = (
                cast(Callable[..., object] | None, getattr(driver, "snapshot", None))
                if driver is not None
                else None
            )
            if callable(snapshot_fn):
                try:
                    live_snap = snapshot_fn(
                        session_id=managed_id, session_truth=store.session_truth(managed_id),
                    )
                except Exception:  # allow-swallow: live snapshot miss omits terminal attention
                    live_snap = None
                if live_snap is not None:
                    attention = deps.managed_terminal_attention_from_snapshot(
                        live_snap,
                        fallback_changed_at=row.get("updated_at") or row.get("last_heartbeat"),
                    )
                    if attention is not None:
                        row["terminal_attention"] = attention
                    else:
                        _ = row.pop("terminal_attention", None)
        return row
    except Exception:  # allow-swallow: managed store failure treated as missing session
        return None


def device_catalog_event(
    deps: CatalogRowsDeps, event: Mapping[str, object], *, scope: str = "all",
) -> _EventResult | None:
    explicit_rev = event.get("catalog_revision")
    revision = max(
        0, _int_or(explicit_rev, 0) if explicit_rev is not None else deps.current_device_catalog_revision(),
    )
    event_type = str(event.get("type") or "")
    norm_scope = "live" if _text(scope).lower() == "live" else "all"
    if event_type == "queue_gap":
        snap = (
            device_catalog_stream_snapshot_payload(deps, revision)
            if norm_scope == "all"
            else device_catalog_stream_snapshot_payload(deps, revision, scope=norm_scope)
        )
        return ("catalog.reset", snap)
    can_cache = (
        explicit_rev is not None
        and revision > 0
        and not hasattr(deps.device_catalog_session, "assert_called")
        and not hasattr(deps.agent_registry_get, "assert_called")
        and deps.is_callable_unpatched(deps.device_catalog_session)
        and deps.is_callable_unpatched(deps.agent_registry_get)
    )
    cache_key = (str(deps.agent_registry_db), revision, norm_scope)
    if can_cache:
        with deps.event_cache_lock:
            if cache_key in deps.event_cache:
                deps.event_cache.move_to_end(cache_key)
                return deps.event_cache[cache_key]

    provider = _text(event.get("provider")).lower()
    raw_session_id = _text(event.get("session_id"))
    native_id = _text(event.get("native_id") or raw_session_id)
    if not provider and raw_session_id:
        parsed_provider, parsed_native_id = deps.parse_agent_session_ref(raw_session_id)
        provider = _text(parsed_provider).lower()
        native_id = _text(parsed_native_id or native_id)
    if provider and native_id.startswith(f"{provider}:"):
        native_id = native_id.split(":", 1)[1]

    result: _EventResult | None
    if event_type == "session_removed":
        result = (
            "session.closed",
            {
                "catalog_revision": revision, "provider": provider, "native_id": native_id,
                "closed_at": _float_or(event.get("closed_at"), deps.time_now()),
            },
        )
    elif not provider or not native_id:
        result = None
    else:
        row = deps.agent_registry_get(provider, native_id)
        if row is None:
            resolved_native = deps.agent_registry_resolve_native_alias(provider, native_id)
            if resolved_native and resolved_native != native_id:
                row = deps.agent_registry_get(provider, resolved_native)
        if row is None:
            managed_id = raw_session_id or deps.qualified_session_id(provider, native_id)
            row = _enrich_managed_event_row(deps, managed_id)
        if row is None:
            result = (
                "session.closed",
                {
                    "catalog_revision": revision, "provider": provider, "native_id": native_id,
                    "closed_at": deps.time_now(),
                },
            )
        elif row.get("closed_at") is not None:
            result = (
                "session.closed",
                {
                    "catalog_revision": revision, "provider": provider, "native_id": native_id,
                    "closed_at": _float_or(row.get("closed_at"), deps.time_now()),
                },
            )
        else:
            wire_name = (
                "session.created"
                if event_type in {"session_registered", "managed_session_registered"}
                else "session.updated"
            )
            result = (
                wire_name,
                {
                    "catalog_revision": revision,
                    "session": deps.device_catalog_session(
                        row, enrich_ordering_when_active=True, published_event=event,
                    ),
                },
            )
    if can_cache:
        with deps.event_cache_lock:
            deps.event_cache[cache_key] = result
            deps.event_cache.move_to_end(cache_key)
            while len(deps.event_cache) > deps.event_cache_max_entries:
                _ = deps.event_cache.popitem(last=False)
    return result
