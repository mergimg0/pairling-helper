#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import select
import socket
import struct
import sys
import termios
import time
import tty
from pathlib import Path


def _socket_path() -> Path:
    override = os.environ.get("PAIRLING_PTY_BROKER_SOCKET")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".claude" / "companion" / "pty-broker.sock"


def _broker_token() -> str:
    override = os.environ.get("PAIRLING_PTY_BROKER_TOKEN")
    if override:
        return override.strip()
    token_path = Path(os.environ.get("PAIRLING_PTY_BROKER_TOKEN_FILE") or Path.home() / ".claude" / "companion" / "pty-broker-token")
    try:
        return token_path.expanduser().read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _read_exact(conn: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise EOFError("broker closed connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _session_still_live(sock_path: Path, session_id: str, token: str, *, timeout: float = 2.5) -> bool:
    """Probe the broker after an EOF to distinguish a brief hot-reexec from real session exit."""
    payload = json.dumps(
        {"op": "get", "session_id": session_id, "token": token},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    frame = struct.pack(">I", len(payload)) + payload
    deadline = time.monotonic() + max(0.2, timeout)
    while time.monotonic() < deadline:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.5)
            probe.connect(str(sock_path))
            probe.sendall(frame)
            header = _read_exact(probe, 4)
            length = struct.unpack(">I", header)[0]
            if 0 < length <= 1024 * 1024:
                body = json.loads(_read_exact(probe, length).decode("utf-8"))
                if body.get("ok"):
                    session = body.get("session")
                    return bool(isinstance(session, dict) and session.get("alive") is not False)
        except Exception:
            time.sleep(0.05)
        finally:
            try:
                probe.close()
            except OSError:
                pass
    return False


def _connect_attach(sock_path: Path, session_id: str, token: str, *, resume: bool) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(str(sock_path))
        hello: dict[str, object] = {"op": "attach", "session_id": session_id, "token": token}
        if resume:
            hello["resume"] = True
        sock.sendall(json.dumps(hello).encode() + b"\n")
        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not argv[0].strip():
        print("usage: pairling attach <session-id>", file=sys.stderr)
        return 2
    session_id = argv[0].strip()
    sock_path = _socket_path()
    if not sock_path.exists():
        print(f"pairling attach: broker socket not found at {sock_path}", file=sys.stderr)
        return 1
    token = _broker_token()
    if not token:
        print("pairling attach: broker token not found; update Pairling runtime and retry", file=sys.stderr)
        return 1

    try:
        sock = _connect_attach(sock_path, session_id, token, resume=False)
    except OSError as exc:
        detail = exc.strerror or str(exc)
        print(
            f"pairling attach: could not connect to broker at {sock_path} ({detail}); "
            "run 'pairling start' or 'pairling doctor'",
            file=sys.stderr,
        )
        return 1

    stdin_fd = sys.stdin.fileno()
    old_attrs = termios.tcgetattr(stdin_fd) if sys.stdin.isatty() else None
    if old_attrs is not None:
        tty.setraw(stdin_fd)
    try:
        while True:
            readable, _, _ = select.select([stdin_fd, sock], [], [])
            if sock in readable:
                try:
                    data = sock.recv(8192)
                except OSError:
                    data = b""
                if not data:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    if _session_still_live(sock_path, session_id, token):
                        try:
                            sock = _connect_attach(sock_path, session_id, token, resume=True)
                            continue
                        except OSError:
                            pass
                    return 0
                os.write(sys.stdout.fileno(), data)
            if stdin_fd in readable:
                data = os.read(stdin_fd, 8192)
                if not data:
                    return 0
                try:
                    sock.sendall(data)
                except OSError:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    if _session_still_live(sock_path, session_id, token):
                        try:
                            sock = _connect_attach(sock_path, session_id, token, resume=True)
                            sock.sendall(data)
                            continue
                        except OSError:
                            pass
                    return 0
    finally:
        if old_attrs is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_attrs)
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
