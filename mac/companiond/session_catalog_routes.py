"""HTTP & SSE route handlers for /sessions-catalog, /device-events, and agent activity projection."""

from __future__ import annotations

import os
import secrets
import stat
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import sse_stream as _sse_stream


def _text(value: object) -> str:
    return str(value or "").strip()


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


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float = ...) -> Mapping[str, object] | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe(self, topic: str, *, max_queue: int = ...) -> _SubscriptionLike: ...


class _DeviceRegistryLike(Protocol):
    def tailnet_node_id(self, device_id: str) -> str | None: ...


class _LeaseLike(Protocol):
    def is_set(self) -> bool: ...


class _ActivityStoreLike(Protocol):
    def register_session(self, session_key: str, **kwargs: object) -> object: ...
    def indexed_seq(self, session_key: str, generation: int) -> int: ...
    def project_events(self, session_key: str, generation: int, events: Sequence[Mapping[str, object]], **kwargs: object) -> object: ...


class _ManagedStoreLike(Protocol):
    def get(self, session_key: str) -> Mapping[str, object] | None: ...
    def history(self, session_key: str, *, since_seq: int, limit: int) -> list[Mapping[str, object]]: ...


class _EventLogLike(Protocol):
    def get_generation(self, session_key: str) -> int: ...
    def read_with_generation_bounded(
        self, session_key: str, *, since_seq: int, limit: int, include_raw: bool,
    ) -> tuple[int, list[Mapping[str, object]], int, int, bool]: ...


class _IngestorLike(Protocol):
    def ensure(self, session_key: str, provider: str, native_id: str, path: Path, *, passive: bool = ...) -> bool: ...
    def drain_now(self, session_key: str) -> Mapping[str, object]: ...


@dataclass(frozen=True, slots=True)
class CatalogRouteDeps:
    device_stream_contract_header: str
    device_stream_contract_version: str
    device_stream_schema_version: int
    device_stream_heartbeat_seconds: float
    session_catalog_topic: str
    session_event_hub: _EventHubLike | None
    device_registry: _DeviceRegistryLike | None
    pairing_store: object
    revision_lock: threading.Lock
    projection_state: object
    activity_cache_lock: threading.Lock
    activity_cache: OrderedDict[tuple[object, ...], tuple[object, ...]]
    activity_cache_max: int
    device_catalog_scope_key: Callable[..., str]
    cached_device_catalog_run: Callable[[int, str], list[dict[str, object]] | None]
    refresh_device_catalog_ambient_truth: Callable[[], None]
    current_device_catalog_revision: Callable[[], int]
    prewarm_device_catalog_caches: Callable[..., None]
    device_catalog_page_payload: Callable[..., dict[str, object]]
    publish_session_event: Callable[[str, Mapping[str, object]], None]
    annotate_catalog_rows_with_unseen_counts: Callable[[Sequence[Mapping[str, object]], str], list[dict[str, object]]]
    connectd_peer_node_id: Callable[[object], str]
    replace_device_catalog_lease: Callable[[str], _LeaseLike]
    release_device_catalog_lease: Callable[[str, _LeaseLike], None]
    runtime_info_snapshot: Callable[[], Mapping[str, object]]
    device_catalog_replay_since: Callable[[int, int], list[Mapping[str, object]] | None]
    device_catalog_event: Callable[..., tuple[str, dict[str, object]] | None]
    device_catalog_stream_snapshot_payload: Callable[..., dict[str, object]]
    sse_write_json_event: Callable[..., bool]
    reply_error: Callable[..., None]
    send_error: Callable[[object, int, str], None]
    send_json: Callable[[object, Mapping[str, object]], None]
    stream_authorization_is_current: Callable[[object], bool]
    ensure_agent_activity_store: Callable[[], _ActivityStoreLike | None]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    ensure_session_event_log: Callable[[], _EventLogLike | None]
    ensure_session_log_ingestor: Callable[[], _IngestorLike | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    resolve_session_transcript_path: Callable[[object, str, str, str], Path | None]
    time_now: Callable[[], float]


def _headers_get(handler: object, key: str, default: str = "") -> str:
    headers = cast(object, getattr(handler, "headers", None))
    get_fn = cast(Callable[[str, str], str] | None, getattr(headers, "get", None))
    return get_fn(key, default) if callable(get_fn) else default


def handle_sessions_catalog(
    deps: CatalogRouteDeps, handler: object, q: Mapping[str, Sequence[str]],
) -> None:
    if _headers_get(handler, deps.device_stream_contract_header, "") != deps.device_stream_contract_version:
        deps.reply_error(
            handler, 426, "runtime_contract_mismatch",
            "Update Pairling before loading this Mac's session catalog.",
        )
        return
    try:
        cursor = max(0, int((q.get("cursor") or ("0",))[0]))
        limit = max(1, min(int((q.get("limit") or ("200",))[0]), 200))
        expected_revision = max(0, int((q.get("revision") or ("0",))[0]))
        raw_within = _text((q.get("active_within_min") or ("",))[0])
        active_within_min = int(raw_within) if raw_within else None
        if active_within_min is not None and active_within_min <= 0:
            raise ValueError("active_within_min must be positive")
    except ValueError:
        deps.reply_error(
            handler, 400, "invalid_catalog_cursor",
            "Catalog cursor, limit, and revision must be integers.",
        )
        return
    raw_scope = _text((q.get("scope") or ("all",))[0] or "all").lower()
    scope = "live" if raw_scope == "live" else "all"
    raw_state = _text((q.get("state") or ("all",))[0] or "all").lower()
    state = raw_state if raw_state in {"all", "live", "closed"} else "all"
    if _text((q.get("live_only") or ("0",))[0] or "0").lower() in {"1", "true"}:
        state = "live"
    provider_filter = _text((q.get("provider") or ("all",))[0] or "all").lower() or "all"
    scope_key = deps.device_catalog_scope_key(
        scope=scope, state=state, provider_filter=provider_filter,
        active_within_min=active_within_min,
    )
    if cursor > 0 and expected_revision > 0:
        cached_rows = deps.cached_device_catalog_run(expected_revision, scope_key)
        if cached_rows is not None:
            end = min(len(cached_rows), cursor + limit)
            deps.send_json(handler, {
                "ok": True,
                "schema_version": deps.device_stream_schema_version,
                "contract_version": deps.device_stream_contract_version,
                "catalog_revision": int(expected_revision),
                "sessions": cached_rows[cursor:end],
                "next_cursor": str(end) if end < len(cached_rows) else None,
                "complete": end >= len(cached_rows),
            })
            return
    if cursor == 0:
        deps.refresh_device_catalog_ambient_truth()
        if not expected_revision or expected_revision == deps.current_device_catalog_revision():
            deps.prewarm_device_catalog_caches(
                scope=scope, state=state, provider_filter=provider_filter,
            )
    deferred_events: list[Mapping[str, object]] = []
    prev_deferred = cast(object, getattr(deps.projection_state, "deferred_events", None))
    projection_started = False
    has_filters = (
        scope != "all" or state != "all" or provider_filter != "all" or active_within_min is not None
    )
    payload: dict[str, object] | None = None
    try:
        with deps.revision_lock:
            revision = deps.current_device_catalog_revision()
        if expected_revision and expected_revision != revision:
            payload = None
        else:
            projection_started = True
            setattr(deps.projection_state, "deferred_events", deferred_events)
            try:
                if has_filters:
                    payload = deps.device_catalog_page_payload(
                        revision, cursor=cursor, limit=limit, scope=scope, state=state,
                        provider_filter=provider_filter, active_within_min=active_within_min,
                    )
                else:
                    payload = deps.device_catalog_page_payload(
                        revision, cursor=cursor, limit=limit,
                    )
            finally:
                setattr(deps.projection_state, "deferred_events", prev_deferred)
            if expected_revision and deps.current_device_catalog_revision() != revision:
                payload = None
    finally:
        if projection_started:
            if isinstance(prev_deferred, list):
                cast(list[Mapping[str, object]], prev_deferred).extend(deferred_events)
            else:
                for event in deferred_events:
                    deps.publish_session_event(deps.session_catalog_topic, event)
    if payload is None:
        deps.reply_error(
            handler, 409, "catalog_revision_changed",
            "The session catalog changed while pages were loading.",
        )
        return
    auth = cast(object, getattr(handler, "pairling_auth", None))
    auth_device_id = _text(getattr(auth, "device_id", ""))
    raw_sessions = payload.get("sessions")
    if isinstance(raw_sessions, list) and auth_device_id:
        payload = {
            **payload,
            "sessions": deps.annotate_catalog_rows_with_unseen_counts(
                cast(list[Mapping[str, object]], raw_sessions), auth_device_id,
            ),
        }
    deps.send_json(handler, {
        "ok": True,
        "schema_version": deps.device_stream_schema_version,
        "contract_version": deps.device_stream_contract_version,
        **payload,
    })


def serve_device_catalog(
    deps: CatalogRouteDeps, handler: object, q: Mapping[str, Sequence[str]],
) -> None:
    if _headers_get(handler, deps.device_stream_contract_header, "") != deps.device_stream_contract_version:
        deps.reply_error(
            handler, 426, "runtime_contract_mismatch",
            "Update Pairling before opening this Mac's device stream.",
        )
        return
    if deps.session_event_hub is None or deps.device_registry is None:
        deps.send_error(handler, 503, "device catalog unavailable")
        return
    auth = cast(object, getattr(handler, "pairling_auth", None))
    device_id = _text(getattr(auth, "device_id", ""))
    authenticated_install_id = _text(getattr(auth, "install_id", ""))
    local_install_id = _text(
        getattr(deps.pairing_store, "install_id", "") if deps.pairing_store else "",
    )
    bound_node_id = _text(deps.device_registry.tailnet_node_id(device_id))
    current_node_id = deps.connectd_peer_node_id(cast(object, getattr(handler, "headers", None)))
    if not device_id or not local_install_id or authenticated_install_id != local_install_id:
        deps.reply_error(
            handler, 403, "connection_identity_mismatch",
            "The authenticated device does not belong to this Mac.",
        )
        return
    if not bound_node_id:
        deps.reply_error(
            handler, 409, "tailnet_node_unbound",
            "Finish the secure Tailscale binding for this pairing.",
        )
        return
    if not current_node_id or not secrets.compare_digest(bound_node_id, current_node_id):
        deps.reply_error(
            handler, 403, "tailnet_node_mismatch",
            "This Tailscale node does not match the node bound during pairing.",
        )
        return
    try:
        since_revision = max(0, int((q.get("since_revision") or ("0",))[0]))
    except ValueError:
        deps.send_error(handler, 400, "since_revision must be an integer")
        return
    raw_scope = _text((q.get("scope") or ("all",))[0] or "all").lower()
    scope = "live" if raw_scope == "live" else "all"

    deps.refresh_device_catalog_ambient_truth()
    lease = deps.replace_device_catalog_lease(device_id)
    subscription = deps.session_event_hub.subscribe(deps.session_catalog_topic, max_queue=1024)
    attach_fn = cast(Callable[[object], None] | None, getattr(lease, "attach_subscription", None))
    if callable(attach_fn):
        attach_fn(subscription)
    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(object, getattr(handler, "wfile"))

    last_keepalive = deps.time_now()
    try:
        revision = deps.current_device_catalog_revision()
        runtime = deps.runtime_info_snapshot()
        if not deps.sse_write_json_event(wfile, "hello", {
            "schema_version": deps.device_stream_schema_version,
            "contract_version": deps.device_stream_contract_version,
            "install_id": local_install_id,
            "device_id": device_id,
            "tailnet_binding": "matched",
            "runtime_version": runtime.get("runtime_version"),
            "catalog_revision": revision,
            "heartbeat_seconds": deps.device_stream_heartbeat_seconds,
        }, stats_key="device_catalog_hello"):
            return
        last_sent_revision = revision
        if since_revision != revision:
            replayed = deps.device_catalog_replay_since(since_revision, revision)
            if replayed is not None:
                for replayed_event in replayed:
                    projected = (
                        deps.device_catalog_event(replayed_event)
                        if scope == "all"
                        else deps.device_catalog_event(replayed_event, scope=scope)
                    )
                    if projected is not None:
                        ev_name, ev_payload = projected
                        if not deps.sse_write_json_event(
                            wfile, ev_name, ev_payload, stats_key="device_catalog_event",
                        ):
                            return
                        last_keepalive = deps.time_now()
            else:
                snap = (
                    deps.device_catalog_stream_snapshot_payload(revision)
                    if scope == "all"
                    else deps.device_catalog_stream_snapshot_payload(revision, scope=scope)
                )
                raw_snap_sessions = snap.get("sessions")
                if isinstance(raw_snap_sessions, list) and device_id:
                    snap = {
                        **snap,
                        "sessions": deps.annotate_catalog_rows_with_unseen_counts(
                            cast(list[Mapping[str, object]], raw_snap_sessions), device_id,
                        ),
                    }
                if not deps.sse_write_json_event(
                    wfile, "catalog.snapshot", snap, stats_key="device_catalog_snapshot",
                ):
                    return
        while not lease.is_set():
            if not deps.stream_authorization_is_current(handler):
                return
            if bool(getattr(wfile, "closed", False)):
                return
            wait_s = min(
                5.0,
                max(0.25, deps.device_stream_heartbeat_seconds - (deps.time_now() - last_keepalive)),
            )
            wake = subscription.get(timeout=wait_s)
            while wake is not None:
                wake_dict = dict(wake)
                wake_rev = _int_or(wake_dict.get("catalog_revision"))
                if (
                    str(wake_dict.get("type") or "") != "queue_gap"
                    and wake_rev > 0
                    and wake_rev <= last_sent_revision
                ):
                    wake = subscription.get(timeout=0)
                    continue
                projected = (
                    deps.device_catalog_event(wake_dict)
                    if scope == "all"
                    else deps.device_catalog_event(wake_dict, scope=scope)
                )
                if projected is not None:
                    ev_name, ev_payload = projected
                    if not deps.sse_write_json_event(
                        wfile, ev_name, ev_payload, stats_key="device_catalog_event",
                    ):
                        return
                    if wake_rev > last_sent_revision:
                        last_sent_revision = wake_rev
                    last_keepalive = deps.time_now()
                wake = subscription.get(timeout=0)
            if deps.time_now() - last_keepalive >= deps.device_stream_heartbeat_seconds:
                if not deps.sse_write_json_event(
                    wfile, "keepalive", {}, stats_key="device_catalog_keepalive",
                ):
                    return
                last_keepalive = deps.time_now()
    except (BrokenPipeError, ConnectionResetError):
        return
    finally:
        subscription.close()
        deps.release_device_catalog_lease(device_id, lease)


def _record_activity_cache(
    deps: CatalogRouteDeps, key: tuple[object, ...], sig: tuple[object, ...],
) -> None:
    with deps.activity_cache_lock:
        deps.activity_cache[key] = sig
        deps.activity_cache.move_to_end(key)
        while len(deps.activity_cache) > deps.activity_cache_max:
            _ = deps.activity_cache.popitem(last=False)


def project_agent_activity_session(
    deps: CatalogRouteDeps, handler: object, row: Mapping[str, object],
) -> tuple[bool, str | None]:
    activity = deps.ensure_agent_activity_store()
    if activity is None:
        return False, "activity_store_unavailable"
    raw_session = str(row.get("id") or row.get("session_id") or "")
    provider = _text(row.get("provider")).lower()
    parsed_provider, parsed_native = deps.parse_agent_session_ref(raw_session)
    if not provider or provider == "unknown":
        provider = parsed_provider
    native_id = str(row.get("native_id") or parsed_native or raw_session)
    if not provider or not native_id:
        return False, "session_identity_unavailable"
    session_key = deps.qualified_session_id(provider, native_id)
    project = str(row.get("project") or "") or None
    session_title = _text(row.get("working_on") or row.get("first_prompt")) or None

    if bool(row.get("managed")):
        managed = deps.ensure_managed_store()
        managed_row = managed.get(session_key) if managed is not None else None
        if managed is None or managed_row is None:
            return False, "managed_session_unavailable"
        generation = max(1, _int_or(managed_row.get("capability_generation"), 1))
        managed_sig: tuple[object, ...] = (
            generation, _int_or(managed_row.get("last_seq"), -1), managed_row.get("updated_at"), project,
        )
        managed_key: tuple[object, ...] = ("managed", id(activity), id(managed), session_key)
        with deps.activity_cache_lock:
            if deps.activity_cache.get(managed_key) == managed_sig:
                deps.activity_cache.move_to_end(managed_key)
                return True, None
        _ = activity.register_session(
            session_key, provider_id=provider, native_id=native_id, project=project,
            session_title=session_title, generation=generation,
        )
        cursor = activity.indexed_seq(session_key, generation)
        while True:
            events = managed.history(session_key, since_seq=cursor, limit=500)
            if not events:
                break
            neutral: list[dict[str, object]] = []
            for ev in events:
                raw_payload = ev.get("payload")
                payload_dict: dict[str, object] = (
                    dict(cast(Mapping[str, object], raw_payload))
                    if isinstance(raw_payload, Mapping)
                    else {}
                )
                raw_meta = ev.get("metadata")
                if isinstance(raw_meta, Mapping) and raw_meta:
                    payload_dict["provider_metadata"] = dict(cast(Mapping[str, object], raw_meta))
                neutral.append({
                    "seq": _int_or(ev.get("seq")),
                    "kind": ev.get("kind"),
                    "payload": payload_dict,
                    "ingested_at": _float_or(ev.get("observed_at"), deps.time_now()),
                })
            _ = activity.project_events(
                session_key, generation, neutral, provider_id=provider, native_id=native_id,
                project=project, session_title=session_title,
            )
            next_cursor = max(_int_or(item["seq"]) for item in neutral)
            if next_cursor <= cursor:
                break
            cursor = next_cursor
        _record_activity_cache(deps, managed_key, managed_sig)
        return True, None

    log = deps.ensure_session_event_log()
    ingestor = deps.ensure_session_log_ingestor()
    if log is None or ingestor is None:
        return False, "session_log_unavailable"

    ambient_key: tuple[object, ...] = ("ambient", id(activity), id(log), session_key)
    claude_uuid_hint = str(row.get("claude_uuid") or "")
    with deps.activity_cache_lock:
        cached_entry = deps.activity_cache.get(ambient_key)
    if (
        cached_entry is not None
        and len(cached_entry) == 7
        and cached_entry[5] == project
        and cached_entry[6] == claude_uuid_hint
    ):
        cached_path_str, c_dev, c_ino, c_mtime_ns, c_size, _, _ = cached_entry
        if isinstance(cached_path_str, str):
            with suppress(OSError):
                st = os.stat(cached_path_str)
                if (
                    stat.S_ISREG(st.st_mode)
                    and int(st.st_dev) == c_dev
                    and int(st.st_ino) == c_ino
                    and int(st.st_mtime_ns) == c_mtime_ns
                    and int(st.st_size) == c_size
                ):
                    with deps.activity_cache_lock:
                        deps.activity_cache.move_to_end(ambient_key)
                    return True, None

    try:
        transcript_path = deps.resolve_session_transcript_path(handler, provider, native_id, raw_session)
    except Exception:  # allow-swallow: unresolvable path falls through to log-only projection
        transcript_path = None
    if transcript_path is not None:
        with suppress(OSError):
            st = os.stat(transcript_path)
            if stat.S_ISREG(st.st_mode):
                sig: tuple[object, ...] = (
                    str(transcript_path), int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns),
                    int(st.st_size), project, claude_uuid_hint,
                )
                if cached_entry == sig:
                    with deps.activity_cache_lock:
                        deps.activity_cache.move_to_end(ambient_key)
                    return True, None
        try:
            if not ingestor.ensure(session_key, provider, native_id, transcript_path, passive=True):
                return False, "session_log_registration_failed"
            drained = ingestor.drain_now(session_key)
            if drained.get("ok") is not True:
                return False, str(drained.get("reason") or "session_log_ingest_failed")
        except Exception as error:
            return False, str(error)[:160] or "session_log_ingest_failed"

    generation = max(1, int(log.get_generation(session_key)))
    _ = activity.register_session(
        session_key, provider_id=provider, native_id=native_id, project=project,
        session_title=session_title, generation=generation,
    )
    cursor = activity.indexed_seq(session_key, generation)
    while True:
        _, events, _, _, _ = log.read_with_generation_bounded(
            session_key, since_seq=cursor, limit=500, include_raw=False,
        )
        if not events:
            break
        _ = activity.project_events(
            session_key, generation, events, provider_id=provider, native_id=native_id,
            project=project, session_title=session_title,
        )
        next_cursor = max(_int_or(ev.get("seq")) for ev in events)
        if next_cursor <= cursor:
            break
        cursor = next_cursor
    if transcript_path is not None:
        with suppress(OSError):
            post_st = os.stat(transcript_path)
            if stat.S_ISREG(post_st.st_mode):
                _record_activity_cache(deps, ambient_key, (
                    str(transcript_path), int(post_st.st_dev), int(post_st.st_ino),
                    int(post_st.st_mtime_ns), int(post_st.st_size), project, claude_uuid_hint,
                ))
    return True, None
