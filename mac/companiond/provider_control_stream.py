"""Provider controls snapshot and SSE streaming routes."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, cast

import sse_stream as _sse_stream
from daemon_infra import is_callable_unpatched
from provider_control_core import (
    PROVIDER_CONTROL_SCHEMA_VERSION,
    PROVIDER_CONTROL_STREAM_KEEPALIVE_SECONDS,
    PROVIDER_CONTROL_STREAM_POLL_SECONDS,
    PROVIDER_CONTROL_STREAM_SECONDS,
    ProviderControlRouteError,
    public_json,
    snapshot_renewal_at,
)


def _text(value: object) -> str:
    return str(value or "").strip()


class LeaseLike(Protocol):
    def is_set(self) -> bool: ...


class WFileLike(Protocol):
    def write(self, data: bytes) -> object: ...
    def flush(self) -> object: ...


class PairDropStoreAttachLike(Protocol):
    def prepare_attachment_handles(self, records: object, **kwargs: object) -> Sequence[object]: ...


@dataclass(frozen=True, slots=True)
class ProviderControlRouteDeps:
    control_service: object
    service_error_cls: type[Exception]
    contract_error_cls: type[Exception]
    route_error_cls: type[ProviderControlRouteError]
    operation_correlation_cls: Callable[..., object] | None
    client_disconnected_cls: type[Exception]
    sse_max_event_bytes: int
    resolve_target: Callable[[object, str], Mapping[str, object] | None]
    snapshot_envelope: Callable[[Mapping[str, object]], Mapping[str, object]]
    send_control_error: Callable[[object, object], None]
    contract_error: Callable[[Exception], Mapping[str, object]]
    exact_session_id: Callable[[object], tuple[str, str, str]]
    valid_client_action_id: Callable[[object], bool]
    session_mutation_receipt_scope: Callable[[object, str], str | None]
    receipt_duplicate_response: Callable[..., tuple[object, object]]
    receipt_body_hash: Callable[[Mapping[str, object]], str]
    send_receipted_mutation_duplicate: Callable[[object, object, object], bool]
    begin_receipted_mutation: Callable[..., dict[str, object] | None]
    mark_receipted_mutation_running: Callable[..., object]
    finalize_receipted_mutation: Callable[..., object]
    make_action_receipt: Callable[..., dict[str, object]]
    receipt_phases: Callable[..., dict[str, object]]
    receipt_attach_response: Callable[..., dict[str, object]]
    confirmation_issue: Callable[..., tuple[str, float]]
    confirmation_consume: Callable[..., tuple[object, ...]]
    sse_write_json_event: Callable[..., bool]
    reply_error: Callable[..., None]
    acquire_stream_lease: Callable[..., LeaseLike]
    stream_authorization_is_current: Callable[[object], bool]
    pairdrop_store: Callable[[object], PairDropStoreAttachLike]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    stream_seconds: float = PROVIDER_CONTROL_STREAM_SECONDS
    stream_poll_seconds: float = PROVIDER_CONTROL_STREAM_POLL_SECONDS
    stream_keepalive_seconds: float = PROVIDER_CONTROL_STREAM_KEEPALIVE_SECONDS
    shutdown_event: threading.Event | None = None


def _stream_stopping(deps: ProviderControlRouteDeps, lease: LeaseLike) -> bool:
    return lease.is_set() or (deps.shutdown_event is not None and deps.shutdown_event.is_set())


def _wait_poll_tick(
    deps: ProviderControlRouteDeps, lease: LeaseLike, seconds: float,
) -> bool:
    if _stream_stopping(deps, lease):
        return True
    wait_fn = getattr(lease, "wait", None)
    if is_callable_unpatched(deps.sleep) and callable(wait_fn):
        if deps.shutdown_event is None or deps.shutdown_event is lease:
            return bool(wait_fn(timeout=seconds))
        remaining = max(0.0, seconds)
        while remaining > 0.0:
            step = min(0.2, remaining)
            if bool(wait_fn(timeout=step)) or deps.shutdown_event.is_set():
                return True
            remaining -= step
        return _stream_stopping(deps, lease)
    deps.sleep(seconds)
    return _stream_stopping(deps, lease)


def send_json(handler: object, payload: Mapping[str, object], *, status: int = 200) -> None:
    send_fn = cast(Callable[..., None], getattr(handler, "_send_json"))
    if status == 200:
        send_fn(payload)
    else:
        send_fn(payload, status=status)


def event_batch(driver: object, cursor: object) -> tuple[tuple[object, ...], object]:
    poll = cast(Callable[[object], object] | None, getattr(driver, "poll_events", None))
    if not callable(poll):
        return (), cursor
    try:
        raw = poll(cursor)
    except (TypeError, ValueError):
        if cursor in (None, "", 0):
            raise
        raw = poll(0)
    next_cursor = cursor
    if isinstance(raw, Mapping):
        rmap = cast(Mapping[str, object], raw)
        events = rmap.get("events")
        next_cursor = rmap.get("provider_cursor", cursor)
    else:
        events = raw
    if not isinstance(events, (list, tuple)):
        return (), cursor
    return tuple(cast(Sequence[object], events)[:256]), next_cursor


def public_event(
    target: Mapping[str, object], event: object,
) -> tuple[dict[str, object], str] | None:  # allow-wire-dict
    if not isinstance(event, Mapping):
        return None
    emap = cast(Mapping[str, object], event)
    if (
        emap.get("provider_id") not in {None, target["provider_id"]}
        or emap.get("session_id") not in {None, target["session_id"]}
    ):
        return None
    binding_id = emap.get("binding_id")
    truth = cast(Mapping[str, object], target["session_truth"])
    if binding_id not in {None, truth.get("binding_id")}:
        return None
    provider_cursor = str(emap.get("provider_cursor") or emap.get("cursor") or "").strip()
    if not provider_cursor or len(provider_cursor) > 512:
        return None
    try:
        public = public_json(emap)
    except ProviderControlRouteError:
        return None
    if not isinstance(public, dict):
        return None
    return cast(dict[str, object], public), provider_cursor


def handle_provider_controls_snapshot(
    deps: ProviderControlRouteDeps, handler: object, q: Mapping[str, list[str]],
) -> None:
    raw_session = _text(q.get("session_id", [""])[0])
    target = deps.resolve_target(handler, raw_session)
    if target is None:
        return
    try:
        envelope = deps.snapshot_envelope(target)
    except deps.route_error_cls as exc:
        deps.send_control_error(handler, exc)
        return
    send_json(handler, envelope)


def handle_provider_controls_stream(
    deps: ProviderControlRouteDeps, handler: object, q: Mapping[str, list[str]],
) -> None:
    raw_session = _text(q.get("session_id", [""])[0])
    target = deps.resolve_target(handler, raw_session)
    if target is None:
        return
    try:
        initial = deps.snapshot_envelope(target)
    except deps.route_error_cls as exc:
        deps.send_control_error(handler, exc)
        return

    lease = deps.acquire_stream_lease(
        handler, "provider_controls", str(target.get("session_id") or ""), max_per_bucket=2,
    )
    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    setattr(handler, "close_connection", True)
    wfile = cast(WFileLike, getattr(handler, "wfile"))

    started_at = deps.monotonic()
    last_keepalive = started_at
    last_snapshot_poll_at = started_at
    last_semantic_hash = initial["content_hash"]
    next_freshness_emission_at = snapshot_renewal_at(initial)
    initial_status = cast(Mapping[str, object], initial["status"])
    provider_cursor: object = initial_status.get("provider_cursor")
    driver = target["driver"]

    try:
        if _stream_stopping(deps, lease) or not deps.stream_authorization_is_current(handler):
            return
        if not deps.sse_write_json_event(
            wfile, "snapshot", initial, max_bytes=deps.sse_max_event_bytes,
        ):
            return
        while deps.monotonic() - started_at < deps.stream_seconds:
            if _stream_stopping(deps, lease) or not deps.stream_authorization_is_current(handler):
                return
            events, batch_cursor = event_batch(driver, provider_cursor)
            for event in events:
                normalized = public_event(target, event)
                if normalized is None:
                    continue
                pub_ev, event_cursor = normalized
                provider_cursor = event_cursor
                ev_payload: dict[str, object] = {
                    "schema_version": PROVIDER_CONTROL_SCHEMA_VERSION,
                    "session_id": target["session_id"],
                    "provider_id": target["provider_id"],
                    "provider_cursor": event_cursor,
                    "event": pub_ev,
                }
                if not deps.sse_write_json_event(
                    wfile, "provider_event", ev_payload, max_bytes=deps.sse_max_event_bytes,
                ):
                    return
            if batch_cursor not in (None, ""):
                provider_cursor = str(batch_cursor)

            now_mono = deps.monotonic()
            freshness_due = deps.time_now() >= next_freshness_emission_at
            if events or freshness_due or (now_mono - last_snapshot_poll_at >= 3.0):
                last_snapshot_poll_at = now_mono
                current = deps.snapshot_envelope(target)
                semantic_changed = current["content_hash"] != last_semantic_hash
                if semantic_changed or freshness_due:
                    if not deps.sse_write_json_event(
                        wfile, "snapshot", current, max_bytes=deps.sse_max_event_bytes,
                    ):
                        return
                    last_semantic_hash = current["content_hash"]
                    next_freshness_emission_at = snapshot_renewal_at(current)
                    cur_status = cast(Mapping[str, object], current["status"])
                    provider_cursor = cur_status.get("provider_cursor", provider_cursor)
            now = deps.monotonic()
            if now - last_keepalive >= deps.stream_keepalive_seconds:
                _ = wfile.write(b": keepalive\n\n")
                _ = wfile.flush()
                last_keepalive = now
            renewal_delay = max(0.01, next_freshness_emission_at - deps.time_now())
            if _wait_poll_tick(deps, lease, min(deps.stream_poll_seconds, renewal_delay)):
                return
    except (BrokenPipeError, ConnectionResetError, OSError, deps.client_disconnected_cls):
        return
    except Exception as exc:  # noqa: BLE001 - emit terminal SSE error frame before closing stream
        error: Mapping[str, object] = (
            deps.contract_error(exc)
            if isinstance(exc, deps.contract_error_cls)
            else {"code": "provider_stream_unavailable", "message": "provider control stream stopped"}
        )
        _ = deps.sse_write_json_event(
            wfile, "error", {"ok": False, "error": error}, max_bytes=deps.sse_max_event_bytes,
        )
    _ = deps.sse_write_json_event(
        wfile, "done", {"schema_version": PROVIDER_CONTROL_SCHEMA_VERSION},
        max_bytes=deps.sse_max_event_bytes,
    )
