"""Typed /agent-activity, /agent-activity/stream, and backfill indexer routes."""

from __future__ import annotations

import math
import re
import threading
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from typing import Protocol

from daemon_infra import coerce_float, coerce_int

type _Query = Mapping[str, Sequence[str]]

_PROVIDER_TOKEN_RE = re.compile(r"[a-z0-9_-]{1,64}")


class _LeaseLike(Protocol):
    def is_set(self) -> bool: ...


class _ActivityStoreLike(Protocol):
    @property
    def current_version(self) -> int: ...
    def set_index_state(
        self, state: str, *, indexed_through: float = ..., message: str = ...
    ) -> object: ...
    def indexed_seq(self, session_key: str, version: int) -> int: ...
    def query(self, **kwargs: object) -> Mapping[str, object]: ...
    def changes_after(self, version: int, *, limit: int) -> Mapping[str, object]: ...
    def wait_for_change(self, version: int, *, timeout: float) -> object: ...


@dataclass(frozen=True, slots=True)
class AgentActivityDeps:
    send_response: Callable[[int], None]
    send_header: Callable[[str, str], None]
    end_headers: Callable[[], None]
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    get_wfile: Callable[[], object]
    acquire_stream_lease: Callable[..., _LeaseLike]
    stream_authorization_is_current: Callable[[], bool]
    collect_visible_session_rows: Callable[..., Sequence[Mapping[str, object]]]
    project_agent_activity_session: Callable[[dict[str, object]], tuple[bool, str | None]]
    request_agent_activity_index: Callable[..., None]
    ensure_agent_activity_store: Callable[[], _ActivityStoreLike | None]
    shared_provider_process_scan_scope: Callable[[], AbstractContextManager[object]]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    sse_write_json_event: Callable[..., bool]
    sse_transcript_max_event_bytes: int
    index_lock: AbstractContextManager[object]
    backfill_state: MutableMapping[str, object]
    backfill_cooldown_seconds: float
    get_index_running: Callable[[], bool]
    set_index_running: Callable[[bool], None]
    time_fn: Callable[[], float]
    monotonic_fn: Callable[[], float]
    make_background_worker: (
        Callable[
            [],
            tuple[
                Callable[..., Sequence[Mapping[str, object]]],
                Callable[[dict[str, object]], tuple[bool, str | None]],
            ],
        ]
        | None
    ) = None
    close_all_current_thread_resources: Callable[[], None] | None = None


def query_value(q: _Query, name: str) -> str | None:
    vals = q.get(name)
    if not vals:
        return None
    raw = vals[0]
    value = str(raw).strip()
    return value or None


def request_agent_activity_index(
    since_min: int,
    *,
    announce_backfill: bool = False,
    force: bool = False,
    deps: AgentActivityDeps,
) -> None:
    activity = deps.ensure_agent_activity_store()
    if activity is None:
        return
    requested_minutes = max(1, min(int(since_min), 60 * 24 * 14))
    now_mono = deps.monotonic_fn()
    with deps.index_lock:
        same_store = deps.backfill_state.get("store_id") == id(activity)
        covered = (
            (coerce_int(deps.backfill_state.get("covered_minutes")) or 0) if same_store else 0
        )
        completed_mono = (
            (coerce_float(deps.backfill_state.get("completed_monotonic")) or 0.0)
            if same_store
            else 0.0
        )
        if deps.get_index_running():
            return
        if (
            not force
            and completed_mono > 0.0
            and covered >= requested_minutes
            and (now_mono - completed_mono) < deps.backfill_cooldown_seconds
        ):
            return
        deps.set_index_running(True)
        is_cold_backfill = completed_mono == 0.0
    if announce_backfill and is_cold_backfill:
        _ = activity.set_index_state("backfilling")

    scan_scope = deps.shared_provider_process_scan_scope
    index_lock = deps.index_lock
    backfill_state = deps.backfill_state
    set_index_running = deps.set_index_running
    time_fn = deps.time_fn
    monotonic_fn = deps.monotonic_fn
    make_worker = deps.make_background_worker
    fallback_collect = None if make_worker is not None else deps.collect_visible_session_rows
    fallback_project = None if make_worker is not None else deps.project_agent_activity_session
    close_thread_resources = deps.close_all_current_thread_resources

    def run() -> None:
        failures: list[str] = []
        collection_metadata: dict[str, object] = {}
        try:
            if make_worker is not None:
                collect_fn, project_fn = make_worker()
            else:
                assert fallback_collect is not None and fallback_project is not None
                collect_fn, project_fn = fallback_collect, fallback_project
            with scan_scope():
                rows = collect_fn(
                    "all",
                    active_within_min=requested_minutes,
                    limit=250,
                    live_only=False,
                    collection_metadata=collection_metadata,
                )
            for row in rows:
                try:
                    ok, reason = project_fn(dict(row))
                except Exception as error:  # allow-swallow: per-session failure degrades index cleanly
                    ok, reason = False, str(error)[:160]
                if not ok:
                    failures.append(reason or "session_index_failed")
            if collection_metadata.get("truncated"):
                failures.append("session_inventory_truncated")
            if failures:
                unique = ", ".join(dict.fromkeys(failures[:4]))
                _ = activity.set_index_state(
                    "degraded",
                    indexed_through=time_fn(),
                    message=(
                        f"{len(failures)} session"
                        f"{'s' if len(failures) != 1 else ''} could not be indexed"
                        + (f": {unique}" if unique else "")
                    ),
                )
            else:
                _ = activity.set_index_state("ready", indexed_through=time_fn())
            with index_lock:
                prev_cov = (
                    (coerce_int(backfill_state.get("covered_minutes")) or 0)
                    if backfill_state.get("store_id") == id(activity)
                    else 0
                )
                backfill_state["store_id"] = id(activity)
                backfill_state["covered_minutes"] = max(prev_cov, requested_minutes)
                backfill_state["completed_monotonic"] = monotonic_fn()
        except Exception as error:  # allow-swallow: background indexer records degraded state
            _ = activity.set_index_state(
                "degraded",
                indexed_through=0,
                message=str(error)[:240] or type(error).__name__,
            )
        finally:
            with index_lock:
                set_index_running(False)
            if close_thread_resources is not None:
                close_thread_resources()

    threading.Thread(target=run, name="pairling-agent-activity-index", daemon=True).start()


def handle_agent_activity(q: _Query, *, deps: AgentActivityDeps) -> None:
    allowed = {
        "before",
        "limit",
        "since",
        "provider",
        "category",
        "project",
        "q",
        "session",
        "include_context",
    }
    unknown = set(q) - allowed
    if unknown:
        deps.send_json(
            {"schema_version": 1, "error": "unknown_query", "fields": sorted(unknown)},
            status=400,
            headers={"Cache-Control": "no-store"},
        )
        return
    activity = deps.ensure_agent_activity_store()
    if activity is None:
        deps.send_json(
            {"schema_version": 1, "error": "activity_store_unavailable"},
            status=503,
            headers={"Cache-Control": "no-store"},
        )
        return
    now = deps.time_fn()
    try:
        lim_vals = q.get("limit", ["50"])
        limit = int(lim_vals[0] if lim_vals else "50")
        since_vals = q.get("since", [str(now - 24 * 3600)])
        since = float(since_vals[0] if since_vals else str(now - 24 * 3600))
        if not math.isfinite(since) or since < 0:
            raise ValueError
        provider = query_value(q, "provider")
        if provider and provider != "all" and not _PROVIDER_TOKEN_RE.fullmatch(provider):
            raise ValueError
        session_filter = query_value(q, "session")
        if session_filter and len(session_filter) > 512:
            raise ValueError
        include_context = query_value(q, "include_context") in {"1", "true", "yes"}
        if session_filter:
            s_provider, s_native = deps.parse_agent_session_ref(session_filter)
            if s_provider and s_native:
                normalized_session = deps.qualified_session_id(s_provider, s_native)
                session_filter = normalized_session
                if activity.indexed_seq(normalized_session, 1) == 0:
                    reg = deps.registry_get(s_provider, s_native)
                    candidate_row: dict[str, object] = (
                        dict(reg)
                        if isinstance(reg, Mapping)
                        else {"id": normalized_session, "provider": s_provider, "native_id": s_native}
                    )
                    with suppress(Exception):
                        _ = deps.project_agent_activity_session(candidate_row)
        result = activity.query(
            before=query_value(q, "before"),
            limit=limit,
            since=since,
            provider=provider,
            category=query_value(q, "category"),
            project_id=query_value(q, "project"),
            session_key=session_filter,
            search=query_value(q, "q"),
            include_context=include_context,
        )
    except ValueError as error:
        deps.send_json(
            {
                "schema_version": 1,
                "error": "invalid_query",
                "message": str(error) or "invalid activity query",
            },
            status=400,
            headers={"Cache-Control": "no-store"},
        )
        return
    if not session_filter:
        since_min = max(1, int((now - since) / 60))
        deps.request_agent_activity_index(since_min, announce_backfill=True)
    deps.send_json(result, headers={"Cache-Control": "no-store"})


def handle_agent_activity_stream(q: _Query, *, deps: AgentActivityDeps) -> None:
    allowed = {"version", "since"}
    unknown = set(q) - allowed
    if unknown:
        deps.send_json(
            {"schema_version": 1, "error": "unknown_query", "fields": sorted(unknown)},
            status=400,
            headers={"Cache-Control": "no-store"},
        )
        return
    activity = deps.ensure_agent_activity_store()
    if activity is None:
        deps.send_error(503, "agent activity unavailable")
        return
    try:
        ver_vals = q.get("version", ["0"])
        version = max(0, int(ver_vals[0] if ver_vals else "0"))
        since_vals = q.get("since", [str(deps.time_fn() - 24 * 3600)])
        since = float(since_vals[0] if since_vals else str(deps.time_fn() - 24 * 3600))
        if not math.isfinite(since) or since < 0:
            raise ValueError
    except ValueError:
        deps.send_error(400, "invalid activity stream query")
        return
    deps.request_agent_activity_index(
        max(1, int((deps.time_fn() - since) / 60)), announce_backfill=False
    )
    lease = deps.acquire_stream_lease("agent_activity", max_per_bucket=1)
    deps.send_response(200)
    deps.send_header("Content-Type", "text/event-stream")
    deps.send_header("Cache-Control", "no-store")
    deps.send_header("Connection", "keep-alive")
    deps.end_headers()
    wfile = deps.get_wfile()
    deadline = deps.time_fn() + 10 * 60
    last_keepalive = deps.time_fn()
    try:
        while deps.time_fn() < deadline:
            if lease.is_set() or not deps.stream_authorization_is_current():
                return
            if activity.current_version > version:
                changes = activity.changes_after(version, limit=100)
                current = coerce_int(changes.get("version")) or version
                if current != version or changes.get("items"):
                    if changes.get("items") or changes.get("index_state") != "ready":
                        if not deps.sse_write_json_event(
                            wfile,
                            "activity_update",
                            changes,
                            max_bytes=deps.sse_transcript_max_event_bytes,
                            stats_key="agent_activity_update",
                        ):
                            return
                        last_keepalive = deps.time_fn()
                    version = current
                    continue
            remaining = min(3.0, max(0.5, deadline - deps.time_fn()))
            _ = activity.wait_for_change(version, timeout=remaining)
            if lease.is_set():
                return
            if activity.current_version <= version and deps.time_fn() - last_keepalive >= 20.0:
                if not deps.sse_write_json_event(
                    wfile,
                    "keepalive",
                    {"version": version},
                    stats_key="agent_activity_keepalive",
                ):
                    return
                last_keepalive = deps.time_fn()
        _ = deps.sse_write_json_event(
            wfile, "done", {"version": version}, stats_key="agent_activity_done"
        )
    except (BrokenPipeError, ConnectionResetError):
        return
