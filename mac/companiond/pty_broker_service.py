#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path

from pty_broker import (
    PTYBrokerManager,
    _write_rpc_frame,
    cleanup_orphan_scrollback,
    ensure_pty_broker_token,
    read_handover_envelope,
    secure_sensitive_local_storage,
)

try:
    import fd_watchdog as _fd_watchdog
except Exception:
    _fd_watchdog = None


SERVICE_SCRIPT_PATH = Path(__file__).resolve()


def _app_support_root() -> Path:
    raw = os.environ.get("PAIRLING_APP_SUPPORT_ROOT")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / "Library" / "Application Support" / "Pairling"


def _companion_dir() -> Path:
    raw = os.environ.get("PAIRLING_COMPANION_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".claude" / "companion"


def _runtime_root() -> Path:
    return SERVICE_SCRIPT_PATH.parent.parent


def _source_revision(runtime_root: Path) -> str | None:
    for path in [
        runtime_root / "manifest.json",
        runtime_root / "store-manifest.json",
        runtime_root / "mac" / "SOURCE_REVISION",
        runtime_root / "SOURCE_REVISION",
    ]:
        try:
            if path.suffix == ".json":
                payload = json.loads(path.read_text(encoding="utf-8"))
                revision = payload.get("source_revision")
                if revision:
                    return str(revision)
                continue
            revision = path.read_text(encoding="utf-8").strip()
            return revision or None
        except FileNotFoundError:
            continue
        except Exception:
            continue
    return None


def _clear_inheritable_safe(fd: int) -> None:
    if isinstance(fd, int) and fd > 2:
        try:
            os.set_inheritable(fd, False)
        except OSError:
            pass


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Pairling PTY Broker service")
    parser.add_argument("--preflight-adopt-fd", type=int, default=None)
    parser.add_argument("--adopt-handover-fd", type=int, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)

    if args.preflight_adopt_fd is not None:
        fd = int(args.preflight_adopt_fd)
        _clear_inheritable_safe(fd)
        try:
            header, slabs = read_handover_envelope(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        runtime_root = _runtime_root()
        companion_dir = _companion_dir()
        manager = PTYBrokerManager(
            socket_path=Path(str(header.get("socket_path") or (companion_dir / "pty-broker.sock"))),
            log_dir=companion_dir / "terminal-capture",
            runtime_root=runtime_root,
            script_path=SERVICE_SCRIPT_PATH,
            source_revision=_source_revision(runtime_root),
            exec_generation=int(header.get("exec_generation") or 1),
        )
        session_count = manager.adopt_handover(header, slabs, dry_run=True)
        print(json.dumps({"ok": True, "preflight": True, "sessions": session_count}, sort_keys=True))
        return 0

    if _fd_watchdog is not None:
        _fd_watchdog.raise_soft_limit()

    adopted_header: dict | None = None
    adopted_slabs: list[bytes] = []
    adopted_listen_fd: int | None = None
    adopted_reexec_rpc_fd: int | None = None
    adopted_scrollback_paths: list[str] = []

    if args.adopt_handover_fd is not None:
        handover_fd = int(args.adopt_handover_fd)
        _clear_inheritable_safe(handover_fd)
        try:
            adopted_header, adopted_slabs = read_handover_envelope(handover_fd)
        finally:
            try:
                os.close(handover_fd)
            except OSError:
                pass
        # Restore FD_CLOEXEC immediately on every inherited FD before spawning
        # anything or running setup work so future children can never inherit them.
        raw_listen = adopted_header.get("listen_fd")
        if isinstance(raw_listen, int) and raw_listen > 2:
            _clear_inheritable_safe(raw_listen)
            adopted_listen_fd = raw_listen
        raw_rpc = adopted_header.get("reexec_rpc_fd")
        if isinstance(raw_rpc, int) and raw_rpc > 2:
            _clear_inheritable_safe(raw_rpc)
            adopted_reexec_rpc_fd = raw_rpc
        for record in adopted_header.get("sessions") or []:
            if not isinstance(record, dict):
                continue
            raw_master = record.get("master_fd")
            if isinstance(raw_master, int) and raw_master > 2:
                _clear_inheritable_safe(raw_master)
            screen_state = record.get("screen")
            if isinstance(screen_state, dict) and screen_state.get("scrollback_path"):
                adopted_scrollback_paths.append(str(screen_state["scrollback_path"]))

    home = Path.home()
    companion_dir = _companion_dir()
    terminal_capture_dir = companion_dir / "terminal-capture"
    audit_dir = home / ".claude" / "audit"
    logs_dir = Path(
        os.environ.get("PAIRLING_LOGS_ROOT")
        or home / "Library" / "Logs" / "Pairling"
    ).expanduser()
    secure_sensitive_local_storage(
        companion_dir,
        terminal_capture_dir,
        audit_dir=audit_dir,
        logs_dir=logs_dir,
    )
    try:
        os.chdir(str(companion_dir))
    except OSError:
        pass
    cleanup_orphan_scrollback(
        terminal_capture_dir,
        exclude_paths=adopted_scrollback_paths,
    )
    token = ensure_pty_broker_token(companion_dir)
    socket_path = (
        Path(str(adopted_header.get("socket_path")))
        if isinstance(adopted_header, dict) and adopted_header.get("socket_path")
        else companion_dir / "pty-broker.sock"
    )
    runtime_root = _runtime_root()
    manager = PTYBrokerManager(
        socket_path=socket_path,
        log_dir=terminal_capture_dir,
        token=token,
        runtime_root=runtime_root,
        script_path=SERVICE_SCRIPT_PATH,
        source_revision=_source_revision(runtime_root),
        exec_generation=int(adopted_header.get("exec_generation") or 0) if adopted_header else 0,
    )

    if adopted_header is not None:
        adopted_count = manager.adopt_handover(adopted_header, adopted_slabs, dry_run=False)
        print(
            f"pairling pty broker adopted handover pid={os.getpid()} "
            f"exec_generation={manager.exec_generation} live_sessions={adopted_count} "
            f"runtime_root={runtime_root}",
            file=sys.stderr,
            flush=True,
        )

    stopping = False

    def _handle_signal(signum, _frame) -> None:
        nonlocal stopping
        stopping = True
        print(
            f"pairling pty broker received {signal.Signals(signum).name}; live PTYs will hang up if the service exits",
            file=sys.stderr,
            flush=True,
        )

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    print(
        f"pairling pty broker starting socket={socket_path} app_support={_app_support_root()} "
        f"exec_generation={manager.exec_generation}",
        file=sys.stderr,
        flush=True,
    )
    manager.start_attach_server(adopt_listen_fd=adopted_listen_fd)

    if adopted_reexec_rpc_fd is not None:
        rpc_conn = None
        try:
            rpc_conn = socket.socket(fileno=adopted_reexec_rpc_fd)
            rpc_conn.setblocking(True)
            rpc_conn.settimeout(5.0)
            _write_rpc_frame(
                rpc_conn,
                {
                    "ok": True,
                    "reexec": True,
                    "status": manager.status(),
                },
            )
        except OSError as exc:
            print(
                f"pairling pty broker handover reply failed: {type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
        finally:
            if rpc_conn is not None:
                try:
                    rpc_conn.close()
                except OSError:
                    pass

    while not stopping:
        time.sleep(1.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
