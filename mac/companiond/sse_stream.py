"""Shared Server-Sent Events (SSE) writer, signature-stream engine, and kqueue waiter.

Replaces repeated 6-line SSE header blocks and duplicated snapshot/keepalive/done
poll loops across streaming handlers in pairlingd.py. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import os
import select
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from typing import Protocol, assert_never, cast

from daemon_types import (
    SseCloseFrame,
    SseDataFrame,
    SseFrame,
    SseKeepaliveFrame,
    SseResetFrame,
)


class SseWriter(Protocol):
    def write(self, data: bytes, /) -> object: ...
    def flush(self) -> object: ...


class SseHeaderTarget(Protocol):
    def send_response(self, code: int, message: str | None = None) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...


def begin_sse_response(
    handler: SseHeaderTarget,
    *,
    cache_control: str = "no-store",
    extra_headers: tuple[tuple[str, str], ...] = (),
) -> None:
    """Write standard HTTP 200 SSE response headers."""
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", cache_control)
    handler.send_header("Connection", "keep-alive")
    handler.send_header("X-Accel-Buffering", "no")
    for key, value in extra_headers:
        handler.send_header(key, value)
    handler.end_headers()


def encode_sse_frame(frame: SseFrame) -> bytes:
    """Serialize any typed SseFrame variant exhaustively to SSE wire bytes."""
    match frame:
        case SseDataFrame(event=ev, payload_json=body, event_id=eid):
            prefix = f"id: {eid}\n" if eid is not None else ""
            return f"{prefix}event: {ev}\ndata: {body}\n\n".encode()
        case SseKeepaliveFrame(comment=c):
            return f": {c}\n\n".encode()
        case SseResetFrame(next_since=ns, reason=r):
            body = json.dumps({"next_since": ns, "reason": r}, separators=(",", ":"))
            return f"event: reset\ndata: {body}\n\n".encode()
        case SseCloseFrame(reason=r):
            body = json.dumps({"reason": r}, separators=(",", ":"))
            return f"event: done\ndata: {body}\n\n".encode()
        case _:
            assert_never(frame)


def write_raw_sse(wfile: SseWriter, event: str, payload: bytes) -> bool:
    """Write one named SSE event with raw UTF-8 JSON bytes; return False on disconnect."""
    try:
        _ = wfile.write(f"event: {event}\ndata: ".encode() + payload + b"\n\n")
        _ = wfile.flush()
        return True
    except (BrokenPipeError, ConnectionResetError, OSError):
        return False


def write_sse_frame(wfile: SseWriter, frame: SseFrame) -> bool:
    """Write one typed SseFrame; return False if the client disconnected."""
    try:
        _ = wfile.write(encode_sse_frame(frame))
        _ = wfile.flush()
        return True
    except (BrokenPipeError, ConnectionResetError, OSError):
        return False


def _wait_for_lease_or_shutdown(
    lease: threading.Event,
    timeout: float,
    shutdown_event: threading.Event | None,
) -> bool:
    if lease.is_set() or (shutdown_event is not None and shutdown_event.is_set()):
        return True
    if shutdown_event is None or shutdown_event is lease:
        return lease.wait(timeout=timeout)
    remaining = max(0.0, timeout)
    while remaining > 0.0:
        slice_s = min(0.2, remaining)
        if lease.wait(timeout=slice_s) or shutdown_event.is_set():
            return True
        remaining -= slice_s
    return lease.is_set() or shutdown_event.is_set()


def run_signature_sse_stream(
    wfile: SseWriter,
    *,
    lease: threading.Event,
    is_authorized: Callable[[], bool],
    read_signature: Callable[[], str],
    build_frame: Callable[[str], tuple[str, bytes]],
    event_name: str = "catalog",
    max_seconds: float = 60.0,
    poll_interval: float = 5.0,
    keepalive_seconds: float = 20.0,
    since_version: str = "",
    build_up_to_date: Callable[[str], bytes] | None = None,
    clock: Callable[[], float] = time.time,
    shutdown_event: threading.Event | None = None,
) -> None:
    """Generic SSE loop emitting full snapshots whenever `read_signature()` changes.

    Unifies /commands-stream, /invocations-stream, and similar catalog streams.
    """
    if shutdown_event is not None and shutdown_event.is_set():
        return
    last_sig = ""
    last_keepalive = clock()
    deadline = clock() + max_seconds

    try:
        current_sig = read_signature()
        if since_version and since_version == current_sig and build_up_to_date is not None:
            if not write_raw_sse(wfile, "up_to_date", build_up_to_date(current_sig)):
                return
            last_sig = current_sig
        else:
            emitted_sig, body_bytes = build_frame(current_sig)
            if not write_raw_sse(wfile, event_name, body_bytes):
                return
            last_sig = emitted_sig
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    except Exception:  # allow-swallow: stream closes after best-effort error event
        _ = write_raw_sse(wfile, "error", b"{}")
        return

    while clock() < deadline:
        if (shutdown_event is not None and shutdown_event.is_set()) or not is_authorized():
            return
        if _wait_for_lease_or_shutdown(lease, poll_interval, shutdown_event):
            return
        try:
            sig = read_signature()
        except Exception:  # allow-swallow: transient stat failure keeps last_sig
            sig = last_sig
        if sig != last_sig:
            try:
                emitted_sig, body_bytes = build_frame(sig)
            except Exception:  # allow-swallow: transient build error retries next tick
                emitted_sig = ""
                body_bytes = b""
            if body_bytes:
                if not write_raw_sse(wfile, event_name, body_bytes):
                    return
                last_sig = emitted_sig
        now = clock()
        if now - last_keepalive >= keepalive_seconds:
            if not write_raw_sse(wfile, "keepalive", b"{}"):
                return
            last_keepalive = now

    _ = write_raw_sse(wfile, "done", b"{}")


def wait_for_fd_change(
    fd: int,
    timeout: float,
    *,
    shutdown_event: threading.Event | None = None,
) -> bool:
    """Block until a file descriptor is written/extended/renamed via BSD kqueue.

    Falls back to a short bounded sleep on platforms without `select.kqueue`.
    Returns True if an event fired before `timeout`.
    """
    if shutdown_event is not None and shutdown_event.is_set():
        return False
    kqueue_fn = getattr(select, "kqueue", None)
    kevent_fn = getattr(select, "kevent", None)
    if not callable(kqueue_fn) or not callable(kevent_fn):
        wait_s = max(0.01, min(timeout, 0.25))
        if shutdown_event is not None:
            _ = shutdown_event.wait(timeout=wait_s)
        else:
            time.sleep(wait_s)
        return False
    flags = (
        select.KQ_NOTE_WRITE
        | select.KQ_NOTE_EXTEND
        | select.KQ_NOTE_DELETE
        | select.KQ_NOTE_RENAME
        | select.KQ_NOTE_ATTRIB
    )
    kq = select.kqueue()
    try:
        ev = select.kevent(
            fd,
            filter=select.KQ_FILTER_VNODE,
            flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR | select.KQ_EV_ONESHOT,
            fflags=flags,
        )
        fired = kq.control([ev], 1, max(0.0, timeout))
        return bool(fired)
    except OSError:
        wait_s = max(0.01, min(timeout, 0.25))
        if shutdown_event is not None:
            _ = shutdown_event.wait(timeout=wait_s)
        else:
            time.sleep(wait_s)
        return False
    finally:
        try:
            os.close(kq.fileno())
        except OSError:
            pass


class BoundedLRUDict[K, V](OrderedDict[K, V]):
    """dict/OrderedDict-compatible bounded LRU map for stream cursor caches."""

    max_keys: int

    def __init__(self, max_keys: int = 4096) -> None:
        self.max_keys = max(1, int(max_keys))
        super().__init__()

    def _evict_excess(self) -> None:
        while len(self) > self.max_keys:
            _ = self.popitem(last=False)

    def __setitem__(self, key: K, value: V) -> None:
        if key in self:
            super().move_to_end(key)
        super().__setitem__(key, value)
        self._evict_excess()

    def __getitem__(self, key: K) -> V:
        value = super().__getitem__(key)
        super().move_to_end(key)
        return value

    def get(self, key: K, default: V | None = None) -> V | None:  # type: ignore[override]
        if key in self:
            super().move_to_end(key)
            return super().__getitem__(key)
        return default

    def update(self, *args: object, **kwargs: V) -> None:  # type: ignore[override]
        super().update(*args, **kwargs)  # type: ignore[arg-type]
        self._evict_excess()


def wake_stream_leases(
    hub: object,
    single_maps: Iterable[tuple[threading.Lock, Mapping[object, threading.Event]]],
    bucket_maps: Iterable[tuple[threading.Lock, Mapping[object, Iterable[threading.Event]]]],
    notify_waiters: Callable[[], None] | None = None,
) -> None:
    """Wake all blocking SSE hubs, lease events, and truth waiters on shutdown."""
    wake_all = getattr(hub, "wake_all", None)
    if callable(wake_all):
        with suppress(Exception):
            _ = wake_all()
    for lock, lease_map in single_maps:
        with lock:
            events = list(lease_map.values())
        for ev in events:
            with suppress(Exception):
                ev.set()
    for lock, bucket_map in bucket_maps:
        with lock:
            events = [ev for bucket in bucket_map.values() for ev in bucket]
        for ev in events:
            with suppress(Exception):
                ev.set()
    if notify_waiters is not None:
        with suppress(Exception):
            notify_waiters()


def close_active_sockets(lock: threading.Lock | None, reqs: set[object] | None) -> None:
    """Shutdown and close tracked active client request sockets during server close."""
    if lock is None or reqs is None:
        return
    with lock:
        active = list(reqs)
        reqs.clear()
    for req in active:
        shutdown_fn = getattr(req, "shutdown", None)
        if callable(shutdown_fn):
            with suppress(OSError, Exception):
                _ = shutdown_fn(socket.SHUT_RDWR)
        close_fn = getattr(req, "close", None)
        if callable(close_fn):
            with suppress(OSError, Exception):
                _ = close_fn()


def connectd_bus_stats_snapshot(bus: object) -> dict[str, object]:  # allow-wire-dict
    """Defensively collect connectd bus telemetry without raising if stats() is absent."""
    if bus is None:
        return {"started": False, "connected": False}
    stats_fn = getattr(bus, "stats", None)
    if callable(stats_fn):
        with suppress(Exception):
            raw = stats_fn()
            if isinstance(raw, Mapping):
                return {"started": True, **dict(cast(Mapping[str, object], raw))}
    connected_fn = getattr(bus, "is_connected", None)
    connected = False
    if callable(connected_fn):
        with suppress(Exception):
            connected = bool(connected_fn())
    return {"started": True, "connected": connected}


def extract_connectd_sse_hub_summary(
    connect: Mapping[str, object] | None,
) -> dict[str, object] | None:  # allow-wire-dict
    """Extract Go sse_hub telemetry from a connectd health snapshot or redacted summary."""
    if not isinstance(connect, Mapping):
        return None
    direct = connect.get("sse_hub")
    if isinstance(direct, Mapping):
        return dict(cast(Mapping[str, object], direct))
    summary = connect.get("summary")
    if isinstance(summary, Mapping):
        nested = cast(Mapping[str, object], summary).get("sse_hub")
        if isinstance(nested, Mapping):
            return dict(cast(Mapping[str, object], nested))
    return None
