"""Wire framing and owner-secret helpers for Go pairling-connectd SSE bus.

Implements the exact 32-byte big-endian wire envelope (!HBBBBHIIQQ) matching
mac/connectd/internal/ssehub/protocol.go, pre-encoded SSE formatting, and
dedicated 0600 bus secret file creation/validation.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import socket
import stat
import struct
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, TypedDict

if TYPE_CHECKING:
    from pathlib import Path

FRAME_MAGIC: Final[int] = 0x5042  # "PB"
PROTOCOL_VERSION: Final[int] = 1
HEADER_FORMAT: Final[str] = "!HBBBBHIIQQ"
HEADER_SIZE: Final[int] = 32
MAX_TOPIC_LEN: Final[int] = 256
MAX_PAYLOAD_LEN: Final[int] = 512 * 1024
TOKEN_HEX_LEN: Final[int] = 64

OP_HELLO: Final[int] = 0x01
OP_HELLO_ACK: Final[int] = 0x02
OP_PUBLISH: Final[int] = 0x10
OP_RESET_TOPIC: Final[int] = 0x11
OP_REVOKE: Final[int] = 0x12
OP_DEMAND: Final[int] = 0x20
OP_PING: Final[int] = 0x30
OP_PONG: Final[int] = 0x31

FLAG_REPLAYABLE: Final[int] = 0x01
FLAG_LATEST_ONLY: Final[int] = 0x02
FLAG_TERMINAL: Final[int] = 0x04
FLAG_PREFORMATTED_SSE: Final[int] = 0x08


class ConnectdBusStats(TypedDict):
    connected: bool
    reconnect_count: int
    last_error: str
    outbound_dropped: int
    oversized_dropped: int
    queue_depth: int


@dataclass(frozen=True, slots=True)
class BusFrameHeader:
    opcode: int
    flags: int
    topic_len: int
    payload_len: int
    generation: int
    seq: int


@dataclass(frozen=True, slots=True)
class BusFrame:
    opcode: int
    flags: int
    topic: str
    payload: bytes
    generation: int = 0
    seq: int = 0


def pack_bus_frame(frame: BusFrame) -> bytes:
    """Encode one BusFrame into the exact 32-byte header + topic + payload bytes."""
    topic_bytes = frame.topic.encode("utf-8")
    if len(topic_bytes) > MAX_TOPIC_LEN:
        msg = f"bus topic exceeds {MAX_TOPIC_LEN} bytes"
        raise ValueError(msg)
    if len(frame.payload) > MAX_PAYLOAD_LEN:
        msg = f"bus payload exceeds {MAX_PAYLOAD_LEN} bytes"
        raise ValueError(msg)
    header = struct.pack(
        HEADER_FORMAT,
        FRAME_MAGIC,
        PROTOCOL_VERSION,
        frame.opcode & 0xFF,
        frame.flags & 0xFF,
        0,
        len(topic_bytes),
        len(frame.payload),
        0,
        max(0, int(frame.generation)),
        max(0, int(frame.seq)),
    )
    return header + topic_bytes + frame.payload


def unpack_bus_frame_header(raw_header: bytes) -> BusFrameHeader:
    """Decode and validate one 32-byte big-endian frame header."""
    if len(raw_header) != HEADER_SIZE:
        msg = f"expected {HEADER_SIZE}-byte header, got {len(raw_header)}"
        raise ValueError(msg)
    magic, ver, opcode, flags, _res1, topic_len, payload_len, _res2, gen, seq = (
        struct.unpack(HEADER_FORMAT, raw_header)
    )
    if magic != FRAME_MAGIC:
        msg = f"invalid bus frame magic: 0x{magic:04x}"
        raise ValueError(msg)
    if ver != PROTOCOL_VERSION:
        msg = f"unsupported bus protocol version: {ver}"
        raise ValueError(msg)
    if topic_len > MAX_TOPIC_LEN or payload_len > MAX_PAYLOAD_LEN:
        msg = "bus frame length exceeds limits"
        raise ValueError(msg)
    return BusFrameHeader(
        opcode=opcode,
        flags=flags,
        topic_len=topic_len,
        payload_len=payload_len,
        generation=gen,
        seq=seq,
    )


def format_sse_frame(event_name: str, payload: object) -> bytes:
    """Pre-serialize one wire SSE event frame once for zero-copy Go fan-out."""
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"event: {event_name}\ndata: {encoded}\n\n".encode()


def read_valid_owner_secret(path: Path) -> str:
    try:
        st = path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or (stat.S_IMODE(st.st_mode) & 0o077) != 0
            or int(st.st_uid) != os.getuid()
        ):
            return ""
        token = path.read_text(encoding="utf-8").strip()
        if len(token) != TOKEN_HEX_LEN:
            return ""
        _ = bytes.fromhex(token)
    except (OSError, ValueError):
        return ""
    else:
        return token


def _fsync_dir(dir_path: Path) -> None:
    dir_fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        with suppress(OSError):
            os.close(dir_fd)


def _classify_bus_token_target(path: Path) -> tuple[bool, bool]:
    """Return (absent, self_healable) for path without following symlinks."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return (True, False)
    except OSError:
        return (False, False)
    if (
        stat.S_ISREG(st.st_mode)
        and (stat.S_IMODE(st.st_mode) & 0o077) == 0
        and int(st.st_uid) == os.getuid()
    ):
        return (False, True)
    return (False, False)


def _acquire_bus_token_lock(parent: Path) -> int:
    lock_path = parent / ".connectd-bus-token.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode) or int(st.st_uid) != os.getuid():
            msg = "invalid bus token lock file"
            raise OSError(msg)
        with suppress(OSError):
            os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except Exception:
        with suppress(OSError):
            os.close(lock_fd)
        raise
    else:
        return lock_fd


def _write_temp_secret_file(tmp_path: Path, token: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1  # os.fdopen now owns fd; never double-close on ENOSPC.
            _ = fh.write(token + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            tmp_path.unlink()
        raise


def ensure_bus_token_file(path: Path) -> str:
    """Read or crash-safely create/self-heal a 0600 owner-only bus secret file."""
    existing = read_valid_owner_secret(path)
    if existing:
        return existing
    lock_fd = -1
    tmp_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        lock_fd = _acquire_bus_token_lock(path.parent)
        existing = read_valid_owner_secret(path)
        if existing:
            return existing
        absent, self_healable = _classify_bus_token_target(path)
        if not absent and not self_healable:
            # Fail closed on symlinks, foreign UID, or unsafe perms (e.g. 0644).
            return ""
        token = secrets.token_hex(32)
        tmp_path = path.parent / f".connectd-bus-token-{os.getpid()}-{secrets.token_hex(8)}.tmp"
        _write_temp_secret_file(tmp_path, token)
        if absent:
            try:
                os.link(tmp_path, path)
            except FileExistsError:
                with suppress(OSError):
                    tmp_path.unlink()
                tmp_path = None
                return read_valid_owner_secret(path)
            with suppress(OSError):
                tmp_path.unlink()
            tmp_path = None
        else:
            os.replace(tmp_path, path)
            tmp_path = None
        with suppress(OSError):
            _fsync_dir(path.parent)
    except OSError:
        if tmp_path is not None:
            with suppress(OSError):
                tmp_path.unlink()
        return ""
    else:
        return token
    finally:
        if lock_fd >= 0:
            with suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            with suppress(OSError):
                os.close(lock_fd)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        part = sock.recv(remaining)
        if not part:
            raise EOFError("bus socket closed")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def read_bus_frame(sock: socket.socket) -> BusFrame:
    """Read one complete binary frame from a blocking bus socket."""
    hdr = unpack_bus_frame_header(_recv_exact(sock, HEADER_SIZE))
    topic_b = _recv_exact(sock, hdr.topic_len) if hdr.topic_len else b""
    payload = _recv_exact(sock, hdr.payload_len) if hdr.payload_len else b""
    return BusFrame(
        opcode=hdr.opcode,
        flags=hdr.flags,
        topic=topic_b.decode("utf-8", errors="replace"),
        payload=payload,
        generation=hdr.generation,
        seq=hdr.seq,
    )
