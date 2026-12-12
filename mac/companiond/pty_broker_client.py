from __future__ import annotations

import base64
import errno
import json
import os
import queue
import secrets
import signal
import socket
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any


_RPC_MAX_FRAME_BYTES = 16 * 1024 * 1024
_READ_RPC_TIMEOUT_SECONDS = 0.35
_LARGE_SURFACE_RPC_TIMEOUT_SECONDS = 2.0
_RETRYABLE_SOCKET_ERRNOS = {
    errno.EAGAIN,
    errno.ECONNREFUSED,
    errno.ECONNRESET,
    errno.ENOENT,
    errno.ETIMEDOUT,
}


class PTYBrokerOutcomeUnknownError(RuntimeError):
    """A mutating request may have reached the broker without a response."""


def _secure_companion_directory(companion_dir: Path) -> None:
    companion_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = companion_dir.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise OSError(f"broker credential path must be a real directory: {companion_dir}")
    if metadata.st_uid != os.geteuid():
        raise PermissionError("broker credential path must be owned by the current user")
    os.chmod(companion_dir, 0o700, follow_symlinks=False)


def ensure_pty_broker_token(companion_dir: Path) -> str:
    token_path = companion_dir / "pty-broker-token"
    try:
        _secure_companion_directory(companion_dir)
        if token_path.exists():
            token = token_path.read_text(encoding="utf-8").strip()
            if len(token) == 64 and all(ch in "0123456789abcdef" for ch in token):
                try:
                    os.chmod(token_path, 0o600)
                except OSError:
                    pass
                return token
        token = secrets.token_hex(32)
        tmp = token_path.with_name(token_path.name + f".tmp.{os.getpid()}")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, token_path)
        return token
    except OSError:
        return secrets.token_hex(32)


def _read_exact(conn: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise EOFError("socket closed while reading frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_frame(conn: socket.socket) -> dict[str, Any]:
    header = _read_exact(conn, 4)
    length = struct.unpack(">I", header)[0]
    if length <= 0 or length > _RPC_MAX_FRAME_BYTES:
        raise ValueError("invalid broker RPC frame length")
    payload = _read_exact(conn, length)
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("broker RPC response must be an object")
    return value


def _encode_frame(payload: dict[str, Any]) -> bytes:
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(data) <= 0 or len(data) > _RPC_MAX_FRAME_BYTES:
        raise ValueError("broker RPC request exceeds bounded transport limit")
    return struct.pack(">I", len(data)) + data


def _write_frame(conn: socket.socket, payload: dict[str, Any]) -> None:
    conn.sendall(_encode_frame(payload))


class PTYBrokerClient:
    MAX_POOLED_SOCKETS = 16

    def __init__(self, socket_path: Path, token: str, *, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.token = token
        self.timeout = timeout
        self._pool: queue.LifoQueue[socket.socket] = queue.LifoQueue(maxsize=self.MAX_POOLED_SOCKETS)
        self._sockets_lock = threading.Lock()
        self._open_sockets: set[socket.socket] = set()

    @staticmethod
    def _is_peer_closed(conn: socket.socket) -> bool:
        try:
            conn.setblocking(False)
            peeked = conn.recv(1, socket.MSG_PEEK)
            return peeked == b""
        except BlockingIOError:
            return False
        except InterruptedError:
            return False
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return False
            return True

    def _acquire_conn(self, remaining: float) -> tuple[socket.socket, bool]:
        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                break
            if conn.fileno() >= 0 and not self._is_peer_closed(conn):
                conn.settimeout(max(0.001, remaining))
                return conn, True
            self._close_conn(conn)

        fresh = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            fresh.settimeout(max(0.001, remaining))
            fresh.connect(str(self.socket_path))
        except BaseException:
            fresh.close()
            raise
        with self._sockets_lock:
            self._open_sockets.add(fresh)
        return fresh, False

    def _release_conn(self, conn: socket.socket | None) -> None:
        if conn is None:
            return
        if conn.fileno() < 0:
            self._close_conn(conn)
            return
        try:
            self._pool.put_nowait(conn)
        except queue.Full:
            self._close_conn(conn)

    def _close_conn(self, conn: socket.socket | None) -> None:
        if conn is None:
            return
        with self._sockets_lock:
            self._open_sockets.discard(conn)
        try:
            conn.close()
        except OSError:
            pass

    def close_thread_connection(self) -> None:
        """Compatibility hook for transient HTTP thread teardown (connections are pooled, not thread-bound)."""
        return None

    def close(self) -> None:
        while True:
            try:
                pooled = self._pool.get_nowait()
            except queue.Empty:
                break
            self._close_conn(pooled)
        with self._sockets_lock:
            sockets = list(self._open_sockets)
            self._open_sockets.clear()
        for conn in sockets:
            try:
                conn.close()
            except OSError:
                pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _rpc(
        self,
        op: str,
        *,
        rpc_timeout: float | None = None,
        mutating: bool = False,
        **fields,
    ) -> dict:
        request = {"op": op, "token": self.token, **fields}
        request_frame = _encode_frame(request)
        timeout = self.timeout if rpc_timeout is None else max(0.05, float(rpc_timeout))
        deadline = time.time() + timeout
        reconnected_stale = False
        while True:
            request_may_have_reached_broker = False
            response_received = False
            reused = False
            conn: socket.socket | None = None
            try:
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise socket.timeout("broker RPC deadline exceeded")
                conn, reused = self._acquire_conn(remaining)
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise socket.timeout("broker RPC deadline exceeded")
                conn.settimeout(max(0.001, remaining))
                # sendall can fail after a partial write. From this point a
                # mutating request has an unknown outcome unless the broker
                # returns a complete response.
                request_may_have_reached_broker = True
                conn.sendall(request_frame)
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise socket.timeout("broker RPC deadline exceeded")
                conn.settimeout(max(0.001, remaining))
                response = _read_frame(conn)
                response_received = True
                self._release_conn(conn)
                conn = None
                if not response.get("ok"):
                    error = response.get("error") if isinstance(response.get("error"), dict) else {}
                    raise RuntimeError(str(error.get("message") or error.get("code") or "broker RPC failed"))
                return response
            except EOFError as exc:
                self._close_conn(conn)
                conn = None
                if reused and not reconnected_stale and not mutating and time.time() < deadline:
                    reconnected_stale = True
                    continue
                if mutating and request_may_have_reached_broker and not response_received:
                    raise PTYBrokerOutcomeUnknownError(
                        f"PTY broker {op} outcome unknown after request transmission: "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc
                if time.time() >= deadline:
                    raise RuntimeError(f"PTY broker unavailable: {type(exc).__name__}: {exc}") from exc
                time.sleep(0.02)
            except (FileNotFoundError, ConnectionRefusedError, socket.timeout, OSError) as exc:
                self._close_conn(conn)
                conn = None
                if (
                    reused
                    and not reconnected_stale
                    and not mutating
                    and isinstance(exc, (BrokenPipeError, ConnectionResetError))
                    and time.time() < deadline
                ):
                    reconnected_stale = True
                    continue
                if mutating and request_may_have_reached_broker and not response_received:
                    raise PTYBrokerOutcomeUnknownError(
                        f"PTY broker {op} outcome unknown after request transmission: "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc
                if (
                    isinstance(exc, OSError)
                    and not isinstance(exc, (FileNotFoundError, ConnectionRefusedError, socket.timeout, BrokenPipeError, ConnectionResetError))
                    and exc.errno not in _RETRYABLE_SOCKET_ERRNOS
                ):
                    raise RuntimeError(
                        f"PTY broker unavailable: {type(exc).__name__}: {exc}"
                    ) from exc
                if time.time() >= deadline:
                    raise RuntimeError(f"PTY broker unavailable: {type(exc).__name__}: {exc}") from exc
                time.sleep(0.05)
            except Exception as exc:
                if not response_received:
                    self._close_conn(conn)
                    conn = None
                if mutating and request_may_have_reached_broker and not response_received:
                    raise PTYBrokerOutcomeUnknownError(
                        f"PTY broker {op} outcome unknown after request transmission: "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc
                raise

    def _read_rpc(self, op: str, **fields) -> dict:
        return self._rpc(op, rpc_timeout=min(self.timeout, _READ_RPC_TIMEOUT_SECONDS), **fields)

    def spawn(self, *, session_id: str, provider: str, native_id: str, project: str, command: str,
              rows: int = 30, columns: int = 120, env: dict[str, str] | None = None) -> dict:
        return self._rpc(
            "spawn",
            mutating=True,
            session_id=session_id,
            provider=provider,
            native_id=native_id,
            project=project,
            command=command,
            rows=rows,
            columns=columns,
            env=env or {},
        )["session"]

    def get(self, session_id: str) -> dict | None:
        return self._read_rpc("get", session_id=session_id).get("session")

    def get_by_tty(self, tty: str) -> dict | None:
        return self._read_rpc("get_by_tty", tty=tty).get("session")

    def register_alias(self, alias: str, session: str | dict) -> None:
        session_id = session.get("session_id") if isinstance(session, dict) else str(session or "")
        if session_id:
            self._rpc("register_alias", mutating=True, alias=alias, session_id=session_id)

    def snapshot(self, session_id: str, public_session_id: str | None = None) -> dict | None:
        return self._read_rpc("snapshot", session_id=session_id, public_session_id=public_session_id or "").get("snapshot")

    def snapshot_v2(
        self,
        session_id: str,
        public_session_id: str | None = None,
        window_start: int | None = None,
        window_size: int | None = None,
    ) -> dict | None:
        kwargs: dict = {"session_id": session_id, "public_session_id": public_session_id or ""}
        if window_start is not None:
            kwargs["window_start"] = int(window_start)
        if window_size is not None:
            kwargs["window_size"] = int(window_size)
        return self._rpc(
            "snapshot_v2",
            rpc_timeout=min(self.timeout, _LARGE_SURFACE_RPC_TIMEOUT_SECONDS),
            **kwargs,
        ).get("surface")

    def snapshot_pair(
        self,
        session_id: str,
        public_session_id: str | None = None,
    ) -> dict | None:
        pair = self._rpc(
            "snapshot_pair",
            rpc_timeout=min(self.timeout, _LARGE_SURFACE_RPC_TIMEOUT_SECONDS),
            session_id=session_id,
            public_session_id=public_session_id or "",
        ).get("pair")
        return pair if isinstance(pair, dict) else None

    def delta_v2(self, session_id: str, since_generation: int, public_session_id: str | None = None) -> dict | None:
        return self._rpc(
            "delta_v2",
            rpc_timeout=min(self.timeout, _LARGE_SURFACE_RPC_TIMEOUT_SECONDS),
            session_id=session_id,
            since_generation=max(0, int(since_generation or 0)),
            public_session_id=public_session_id or "",
        ).get("delta")

    def raw_offset(self, session_id: str) -> int | None:
        value = self._read_rpc("raw_offset", session_id=session_id).get("raw_offset")
        if value is None:
            return None
        return int(value)

    def raw_tail(self, session_id: str, since: int = 0) -> tuple[bytes, int, int, bool, int, float | None] | None:
        tail = self._read_rpc("raw_tail", session_id=session_id, since=max(0, int(since or 0))).get("tail")
        if not isinstance(tail, dict):
            return None
        data = base64.b64decode(str(tail.get("b64") or ""))
        raw_feed_at = tail.get("feed_at")
        return (
            data,
            int(tail.get("next_offset") or 0),
            int(tail.get("total") or 0),
            bool(tail.get("reset")),
            int(tail.get("gap_bytes") or 0),
            float(raw_feed_at) if isinstance(raw_feed_at, (int, float)) else None,
        )

    def control(self, session_id: str, action: dict) -> dict:
        return self._rpc("control", mutating=True, session_id=session_id, action=action).get("result") or {"ok": False, "reason": "empty broker result"}

    def interrupt(self, session_id: str) -> dict:
        return self._rpc("interrupt", mutating=True, session_id=session_id).get("result") or {"ok": False, "reason": "empty broker result"}

    def send_text(self, session_id: str, text: str) -> dict:
        return self._rpc("send_text", mutating=True, session_id=session_id, text=text).get("result") or {"ok": False, "reason": "empty broker result"}

    def terminate(self, session_id: str, sig: int = signal.SIGTERM) -> dict:
        return self._rpc("terminate", mutating=True, session_id=session_id, sig=int(sig)).get("result") or {"ok": False, "reason": "empty broker result"}

    def status(self) -> dict:
        status = self._read_rpc("status").get("status")
        return status if isinstance(status, dict) else {}

    def reexec(
        self,
        *,
        python_bin: str,
        script_path: str,
        expected_payload_sha256: str | None = None,
        expected_python_sha256: str | None = None,
        plist_sha256: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 25.0,
    ) -> dict:
        """Request an in-place os.execve handover and wait synchronously for post-adoption reply."""
        request: dict[str, Any] = {
            "op": "reexec",
            "token": self.token,
            "python_bin": str(python_bin),
            "script_path": str(script_path),
        }
        if expected_payload_sha256:
            request["expected_payload_sha256"] = str(expected_payload_sha256)
        if expected_python_sha256:
            request["expected_python_sha256"] = str(expected_python_sha256)
        if plist_sha256:
            request["plist_sha256"] = str(plist_sha256)
        if env:
            request["env"] = {str(k): str(v) for k, v in env.items()}

        request_frame = _encode_frame(request)
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            conn.settimeout(max(1.0, float(timeout)))
            conn.connect(str(self.socket_path))
            conn.sendall(request_frame)
            response = _read_frame(conn)
        except Exception as exc:
            raise PTYBrokerOutcomeUnknownError(
                f"PTY broker reexec failed before confirmation: {type(exc).__name__}: {exc}"
            ) from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass
        # Any pooled sockets from before reexec may belong to the previous image.
        self.close()
        if not response.get("ok"):
            error = response.get("error") if isinstance(response.get("error"), dict) else {}
            code = str(error.get("code") or "reexec_failed")
            message = str(error.get("message") or code)
            raise RuntimeError(f"{code}: {message}")
        return response

    def list_sessions(self) -> list[dict]:
        sessions = self._read_rpc("list_sessions").get("sessions")
        return sessions if isinstance(sessions, list) else []

    def live_sessions(self) -> list[dict]:
        return [
            {
                "broker_id": item.get("session_id"),
                "provider": item.get("provider"),
                "native_id": item.get("native_id"),
                "slave_tty": item.get("slave_tty"),
                "pid": item.get("pid"),
            }
            for item in self.list_sessions()
            if isinstance(item, dict)
        ]
