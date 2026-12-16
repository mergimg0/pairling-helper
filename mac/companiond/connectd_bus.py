"""Binary Unix-socket pub/sub bus client for Go pairling-connectd SSE edge hub.

Implements the exact 32-byte big-endian wire envelope (!HBBBBHIIQQ) matching
mac/connectd/internal/ssehub/protocol.go, dedicated 0600 bus secret handling,
non-blocking bounded publish fan-out, push revocation with monotonic epoch and
out-of-process devices.sqlite revocation detection, and OP_DEMAND tracking that
resets cleanly on bus disconnect.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import errno
import json
import secrets
import selectors
import socket
import struct
import sys
import threading
import time
from collections import deque
from contextlib import suppress
from typing import TYPE_CHECKING, Final, cast

from connectd_bus_wire import (
    FLAG_LATEST_ONLY, FLAG_PREFORMATTED_SSE, FLAG_REPLAYABLE, FLAG_TERMINAL,
    FRAME_MAGIC, HEADER_FORMAT, HEADER_SIZE, MAX_PAYLOAD_LEN, MAX_TOPIC_LEN,
    OP_DEMAND, OP_HELLO, OP_HELLO_ACK, OP_PING, OP_PONG, OP_PUBLISH,
    OP_RESET_TOPIC, OP_REVOKE, PROTOCOL_VERSION, TOKEN_HEX_LEN,
    BusFrame, BusFrameHeader, ConnectdBusStats, ensure_bus_token_file,
    format_sse_frame, pack_bus_frame, read_bus_frame, read_valid_owner_secret,
    unpack_bus_frame_header,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_read_valid_owner_secret = read_valid_owner_secret

__all__ = [
    "FLAG_LATEST_ONLY", "FLAG_PREFORMATTED_SSE", "FLAG_REPLAYABLE", "FLAG_TERMINAL",
    "FRAME_MAGIC", "HEADER_FORMAT", "HEADER_SIZE", "MAX_PAYLOAD_LEN", "MAX_TOPIC_LEN",
    "OP_DEMAND", "OP_HELLO", "OP_HELLO_ACK", "OP_PING", "OP_PONG", "OP_PUBLISH",
    "OP_RESET_TOPIC", "OP_REVOKE", "PROTOCOL_VERSION", "TOKEN_HEX_LEN",
    "BusFrame", "BusFrameHeader", "ConnectdBusClient", "ConnectdBusStats",
    "ensure_bus_token_file", "format_sse_frame", "pack_bus_frame", "read_bus_frame",
    "read_valid_owner_secret", "unpack_bus_frame_header",
]

_OUTBOUND_QUEUE_MAX: Final[int] = 4096
_PRIORITY_OPCODES: Final[frozenset[int]] = frozenset({OP_REVOKE, OP_RESET_TOPIC, OP_PONG, OP_PING})
_PING_INTERVAL_SECONDS: Final[float] = 10.0
_REVOKE_POLL_INTERVAL_SECONDS: Final[float] = 5.0
_SELECT_TIMEOUT_SECONDS: Final[float] = 0.5
_MIN_BACKOFF_SECONDS: Final[float] = 0.25
_MAX_BACKOFF_SECONDS: Final[float] = 3.0
_LOG_RATE_LIMIT_SECONDS: Final[float] = 5.0


class ConnectdBusClient:
    """Non-blocking background client publishing pre-encoded SSE frames to Go connectd."""

    def __init__(
        self,
        socket_path: Path,
        token_path: Path,
        *,
        instance_id: str | None = None,
        on_demand_change: Callable[[str, int, int, int], None] | None = None,
        devices_db_sig_fn: Callable[[], object] | None = None,
        on_disconnect: Callable[[], None] | None = None,
        on_external_revocation: Callable[[], None] | None = None,
    ) -> None:
        self._socket_path = socket_path
        self._token_path = token_path
        self._instance_id = instance_id or secrets.token_hex(8)
        self._on_demand_change = on_demand_change
        self._devices_db_sig_fn = devices_db_sig_fn
        self._on_disconnect = on_disconnect
        self._on_external_revocation = on_external_revocation

        self._lock = threading.Lock()
        self._db_sig_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._log_last_at: dict[str, float] = {}
        self._log_suppressed: dict[str, int] = {}
        self._priority_outbound: deque[bytes] = deque()
        self._outbound: deque[tuple[str, int, bytes]] = deque(maxlen=_OUTBOUND_QUEUE_MAX)
        self._overflow_reset_topics: dict[str, int] = {}
        self._connected = False
        self._ever_connected = False
        self._reconnect_count = 0
        self._last_error = ""
        self._outbound_dropped = 0
        self._oversized_dropped = 0
        self._revocation_epoch = 1
        self._keep_awake_streams = 0
        self._topic_subscribers: dict[str, int] = {}
        self._last_db_sig: object = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.settimeout(0.0)
        self._wake_w.settimeout(0.0)

    def _log_stderr(self, key: str, message: str, *, rate_limit: float = _LOG_RATE_LIMIT_SECONDS) -> None:
        now = time.monotonic()
        suppressed = 0
        with self._log_lock:
            if rate_limit > 0.0:
                last = self._log_last_at.get(key)
                if last is not None and (now - last) < rate_limit:
                    self._log_suppressed[key] = self._log_suppressed.get(key, 0) + 1
                    return
                suppressed = self._log_suppressed.pop(key, 0)
                self._log_last_at[key] = now
        suffix = f" (suppressed={suppressed})" if suppressed > 0 else ""
        with suppress(OSError):
            _ = sys.stderr.write(f"[connectd-bus] {message}{suffix}\n")
            _ = sys.stderr.flush()

    def stats(self) -> ConnectdBusStats:
        """Return a bounded snapshot of bus connectivity and drop telemetry."""
        with self._lock:
            return {
                "connected": self._connected,
                "reconnect_count": self._reconnect_count,
                "last_error": self._last_error,
                "outbound_dropped": self._outbound_dropped,
                "oversized_dropped": self._oversized_dropped,
                "queue_depth": len(self._outbound),
            }

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def revocation_epoch(self) -> int:
        with self._lock:
            return self._revocation_epoch

    @property
    def keep_awake_streams(self) -> int:
        with self._lock:
            return self._keep_awake_streams

    def bus_token(self) -> str:
        """Return the current dedicated 0600 bus secret."""
        return ensure_bus_token_file(self._token_path)

    def start(self) -> None:
        """Start the background bus connection loop."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="pairling-connectd-bus",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        """Stop the background bus loop and close sockets."""
        self._stop_event.set()
        self._wake()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
        with suppress(OSError):
            self._wake_r.close()
        with suppress(OSError):
            self._wake_w.close()

    def _wake(self) -> None:
        with suppress(OSError):
            _ = self._wake_w.send(b"1")

    def _enqueue_frame(self, frame: BusFrame) -> bool:
        try:
            wire = pack_bus_frame(frame)
        except ValueError as exc:
            with self._lock:
                self._oversized_dropped += 1
                total_oversized = self._oversized_dropped
            self._log_stderr(
                "oversized_drop",
                f"dropped oversized bus frame opcode=0x{frame.opcode:02x} topic={frame.topic!r}: {exc} (total={total_oversized})",
            )
            return False
        dropped_now = False
        total_dropped = 0
        with self._lock:
            if not self._connected:
                return False
            if frame.opcode in _PRIORITY_OPCODES:
                self._priority_outbound.append(wire)
                if frame.opcode == OP_RESET_TOPIC and frame.topic:
                    _ = self._overflow_reset_topics.pop(frame.topic, None)
            else:
                maxlen = self._outbound.maxlen
                if maxlen is not None and len(self._outbound) >= maxlen:
                    evicted_topic, evicted_gen, _ = self._outbound.popleft()
                    self._outbound_dropped += 1
                    total_dropped = self._outbound_dropped
                    dropped_now = True
                    if evicted_topic:
                        prev_gen = self._overflow_reset_topics.get(evicted_topic, 0)
                        self._overflow_reset_topics[evicted_topic] = max(prev_gen, evicted_gen)
                self._outbound.append((frame.topic, frame.generation, wire))
        if dropped_now:
            self._log_stderr(
                "outbound_drop",
                f"outbound queue full (maxlen={_OUTBOUND_QUEUE_MAX}); dropped oldest frame (total_dropped={total_dropped})",
            )
        self._wake()
        return True

    def publish_sse(
        self,
        topic: str,
        sse_bytes: bytes,
        *,
        generation: int = 0,
        seq: int = 0,
        flags: int = FLAG_PREFORMATTED_SSE | FLAG_REPLAYABLE,
    ) -> bool:
        """Enqueue one pre-formatted SSE frame for zero-copy Go fan-out."""
        return self._enqueue_frame(
            BusFrame(
                opcode=OP_PUBLISH,
                flags=flags | FLAG_PREFORMATTED_SSE,
                topic=topic,
                payload=sse_bytes,
                generation=generation,
                seq=seq,
            )
        )

    def reset_topic(self, topic: str, *, generation: int = 0, sse_bytes: bytes = b"") -> bool:
        """Clear a topic's ring buffer in Go and optionally push a reset SSE frame."""
        flags = FLAG_PREFORMATTED_SSE if sse_bytes else 0
        return self._enqueue_frame(
            BusFrame(
                opcode=OP_RESET_TOPIC,
                flags=flags,
                topic=topic,
                payload=sse_bytes,
                generation=generation,
            )
        )

    def revoke(
        self,
        scope: str = "all_devices",
        *,
        device_id: str | None = None,
        token_hash: str | None = None,
        sync_db_sig: bool = True,
    ) -> int:
        """Bump monotonic revocation_epoch and push OP_REVOKE to Go."""
        if sync_db_sig and scope in {"all", "all_devices"} and self._devices_db_sig_fn is not None:
            with self._db_sig_lock:
                fresh_sig: object = None
                with suppress(Exception):
                    fresh_sig = self._devices_db_sig_fn()
                with self._lock:
                    self._revocation_epoch += 1
                    epoch = self._revocation_epoch
                    if fresh_sig is not None:
                        self._last_db_sig = fresh_sig
        else:
            with self._lock:
                self._revocation_epoch += 1
                epoch = self._revocation_epoch
        payload: dict[str, object] = {"scope": scope, "revocation_epoch": epoch}
        if device_id:
            payload["device_id"] = device_id
        if token_hash:
            payload["token_hash"] = token_hash
        _ = self._enqueue_frame(
            BusFrame(
                opcode=OP_REVOKE,
                flags=0,
                topic="",
                payload=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            )
        )
        return epoch

    def _reset_demand_on_disconnect(self) -> None:
        with self._lock:
            had_topics = list(self._topic_subscribers.keys())
            had_keep_awake = self._keep_awake_streams > 0
            self._connected = False
            self._keep_awake_streams = 0
            self._topic_subscribers.clear()
            self._priority_outbound.clear()
            self._overflow_reset_topics.clear()
            self._outbound.clear()
        if self._on_demand_change is not None:
            for topic in had_topics:
                with suppress(Exception):
                    self._on_demand_change(topic, 0, 0, 0)
            if not had_topics and had_keep_awake:
                with suppress(Exception):
                    self._on_demand_change("", 0, 0, 0)
        if self._on_disconnect is not None:
            with suppress(Exception):
                self._on_disconnect()

    def _run_loop(self) -> None:
        backoff = _MIN_BACKOFF_SECONDS
        while not self._stop_event.is_set():
            sock = self._connect_and_handshake()
            if sock is None:
                _ = self._stop_event.wait(timeout=backoff)
                backoff = min(backoff * 2.0, _MAX_BACKOFF_SECONDS)
                continue
            connected_at = time.monotonic()
            disconnect_reason = "closed"
            try:
                self._serve_connected(sock)
            except (OSError, EOFError, ValueError) as exc:
                disconnect_reason = f"{type(exc).__name__}: {exc}"
                with self._lock:
                    self._last_error = disconnect_reason
            finally:
                with suppress(OSError):
                    sock.close()
                self._reset_demand_on_disconnect()
                if not self._stop_event.is_set():
                    self._log_stderr(
                        "disconnect_transition",
                        f"disconnected from connectd bus: {disconnect_reason}",
                        rate_limit=1.0,
                    )
            if not self._stop_event.is_set():
                if (time.monotonic() - connected_at) >= 2.0:
                    backoff = _MIN_BACKOFF_SECONDS
                else:
                    _ = self._stop_event.wait(timeout=backoff)
                    backoff = min(backoff * 2.0, _MAX_BACKOFF_SECONDS)

    def _connect_and_handshake(self) -> socket.socket | None:
        token = self.bus_token()
        if not token:
            with self._lock:
                self._last_error = "missing or invalid bus token"
            self._log_stderr("token_error", "connectd bus token missing or failed 0600 owner validation")
            return None
        if not self._socket_path.exists():
            with self._lock:
                self._last_error = "bus socket unavailable"
            self._log_stderr("socket_missing", "connectd bus socket unavailable", rate_limit=10.0)
            return None
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        try:
            sock.connect(str(self._socket_path))
            with self._lock:
                epoch = self._revocation_epoch
            hello = json.dumps(
                {
                    "token": token,
                    "instance_id": self._instance_id,
                    "protocol_version": PROTOCOL_VERSION,
                    "revocation_epoch": epoch,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            sock.sendall(pack_bus_frame(BusFrame(opcode=OP_HELLO, flags=0, topic="", payload=hello)))
            ack = read_bus_frame(sock)
            if ack.opcode != OP_HELLO_ACK:
                err_msg = f"unexpected handshake opcode 0x{ack.opcode:02x}"
                with self._lock:
                    self._last_error = err_msg
                self._log_stderr("handshake_error", f"connectd bus handshake rejected: {err_msg}")
                sock.close()
                return None
            ack_epoch = 0
            with suppress(UnicodeDecodeError, ValueError):
                raw_ack = cast("object", json.loads(ack.payload.decode("utf-8")))
                if isinstance(raw_ack, dict):
                    ack_dict = cast("dict[str, object]", raw_ack)
                    ev = ack_dict.get("revocation_epoch")
                    if isinstance(ev, int) and ev > 0:
                        ack_epoch = ev
            sock.settimeout(0.0)
            with self._db_sig_lock:
                initial_sig: object = None
                if self._devices_db_sig_fn is not None:
                    with suppress(Exception):
                        initial_sig = self._devices_db_sig_fn()
                with self._lock:
                    if self._ever_connected:
                        self._reconnect_count += 1
                    self._ever_connected = True
                    self._last_error = ""
                    self._revocation_epoch = max(self._revocation_epoch, ack_epoch)
                    self._connected = True
                    reconn = self._reconnect_count
                    if initial_sig is not None:
                        self._last_db_sig = initial_sig
            self._log_stderr(
                "connect_transition",
                f"connected to connectd bus (reconnect_count={reconn})",
                rate_limit=1.0,
            )
        except (OSError, EOFError, ValueError) as exc:
            err_msg = (
                f"bus handshake rejected/closed: {exc}"
                if isinstance(exc, EOFError)
                else f"{type(exc).__name__}: {exc}"
            )
            with self._lock:
                self._last_error = err_msg
            self._log_stderr("handshake_error", f"connectd bus connect/handshake failed: {err_msg}")
            with suppress(OSError):
                sock.close()
            return None
        else:
            return sock

    def _handle_inbound(self, frame: BusFrame) -> None:
        if frame.opcode == OP_PING:
            _ = self._enqueue_frame(BusFrame(opcode=OP_PONG, flags=0, topic="", payload=frame.payload))
            return
        if frame.opcode != OP_DEMAND:
            return
        try:
            raw = cast("object", json.loads(frame.payload.decode("utf-8")))
        except (UnicodeDecodeError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        d = cast("dict[str, object]", raw)
        subs_val = d.get("subscribers")
        total_val = d.get("total_live_streams")
        ka_val = d.get("keep_awake_streams")
        subs = subs_val if isinstance(subs_val, int) else 0
        total = total_val if isinstance(total_val, int) else 0
        keep_awake = ka_val if isinstance(ka_val, int) else 0
        with self._lock:
            self._keep_awake_streams = keep_awake
            if frame.topic:
                if subs > 0:
                    self._topic_subscribers[frame.topic] = subs
                else:
                    _ = self._topic_subscribers.pop(frame.topic, None)
        if self._on_demand_change is not None:
            with suppress(Exception):
                self._on_demand_change(frame.topic, subs, total, keep_awake)

    def _drain_outbound(self, sock: socket.socket, pending: bytearray) -> None:
        if not pending:
            with self._lock:
                while self._priority_outbound and len(pending) < 256 * 1024:
                    pending.extend(self._priority_outbound.popleft())
                while self._overflow_reset_topics and len(pending) < 256 * 1024:
                    reset_topic, reset_gen = next(iter(self._overflow_reset_topics.items()))
                    del self._overflow_reset_topics[reset_topic]
                    pending.extend(
                        pack_bus_frame(
                            BusFrame(opcode=OP_RESET_TOPIC, flags=0, topic=reset_topic, payload=b"", generation=reset_gen)
                        )
                    )
                while self._outbound and len(pending) < 256 * 1024:
                    pending.extend(self._outbound.popleft()[2])
        while pending:
            try:
                sent = sock.send(pending)
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return
                raise
            if sent <= 0:
                raise EOFError("bus write closed")
            del pending[:sent]

    def _consume_inbound(self, sock: socket.socket, rx_buf: bytearray) -> None:
        while True:
            try:
                chunk = sock.recv(65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            if not chunk:
                raise EOFError("bus peer closed")
            rx_buf.extend(chunk)
        while len(rx_buf) >= HEADER_SIZE:
            hdr = unpack_bus_frame_header(bytes(rx_buf[:HEADER_SIZE]))
            total_len = HEADER_SIZE + hdr.topic_len + hdr.payload_len
            if len(rx_buf) < total_len:
                break
            topic_end = HEADER_SIZE + hdr.topic_len
            topic = bytes(rx_buf[HEADER_SIZE:topic_end]).decode("utf-8", errors="replace")
            payload = bytes(rx_buf[topic_end:total_len])
            del rx_buf[:total_len]
            self._handle_inbound(
                BusFrame(
                    opcode=hdr.opcode,
                    flags=hdr.flags,
                    topic=topic,
                    payload=payload,
                    generation=hdr.generation,
                    seq=hdr.seq,
                )
            )

    def _maybe_check_external_revocation(self, now: float, last_check: float) -> float:
        if self._devices_db_sig_fn is None or (now - last_check) < _REVOKE_POLL_INTERVAL_SECONDS:
            return last_check
        changed = False
        with self._db_sig_lock, suppress(Exception):
            sig = self._devices_db_sig_fn()
            with self._lock:
                changed = self._last_db_sig is not None and sig != self._last_db_sig
                self._last_db_sig = sig
        if changed:
            if self._on_external_revocation is not None:
                with suppress(Exception):
                    self._on_external_revocation()
            _ = self.revoke("all_devices", sync_db_sig=False)
        return now

    def _serve_connected(self, sock: socket.socket) -> None:
        sel = selectors.DefaultSelector()
        pending = bytearray()
        rx_buf = bytearray()
        last_ping = time.monotonic()
        last_revoke_check = last_ping
        try:
            _ = sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
            _ = sel.register(sock, selectors.EVENT_READ, data="sock")
            while not self._stop_event.is_set():
                now = time.monotonic()
                if (now - last_ping) >= _PING_INTERVAL_SECONDS:
                    _ = self._enqueue_frame(
                        BusFrame(opcode=OP_PING, flags=0, topic="", payload=struct.pack("!Q", int(now * 1000)))
                    )
                    last_ping = now
                last_revoke_check = self._maybe_check_external_revocation(now, last_revoke_check)
                with self._lock:
                    want_write = bool(
                        pending or self._priority_outbound or self._overflow_reset_topics or self._outbound
                    )
                events_mask = selectors.EVENT_READ | (selectors.EVENT_WRITE if want_write else 0)
                _ = sel.modify(sock, events_mask, data="sock")
                ready = sel.select(timeout=_SELECT_TIMEOUT_SECONDS)
                for key, mask in ready:
                    if key.fileobj is self._wake_r:
                        with suppress(OSError):
                            _ = self._wake_r.recv(4096)
                        continue
                    if mask & selectors.EVENT_READ:
                        self._consume_inbound(sock, rx_buf)
                    if mask & selectors.EVENT_WRITE:
                        self._drain_outbound(sock, pending)
        finally:
            sel.close()
