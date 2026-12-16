"""Cached, strictly typed macOS libproc/sysctl/getpeereid process table helpers.

Replaces /bin/ps and lsof forks with in-process macOS kernel calls (sysctl,
proc_listchildpids, proc_pidinfo, proc_pidfdinfo, proc_pidpath, getpeereid).
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import ctypes
import errno
import os
import shlex
import socket
import stat
import struct
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

_CTL_KERN: Final[int] = 1
_KERN_PROC: Final[int] = 14
_KERN_PROC_UID: Final[int] = 5
_KERN_PROCARGS2: Final[int] = 49
_PROC_PIDLISTFDS: Final[int] = 1
_PROC_PIDTBSDINFO: Final[int] = 3
_PROC_PIDVNODEPATHINFO: Final[int] = 9
_PROC_PIDFDVNODEPATHINFO: Final[int] = 2
_PROX_FDTYPE_VNODE: Final[int] = 1

_PROC_PIDTBSDINFO_SIZE: Final[int] = 136
_PROC_PIDVNODEPATHINFO_SIZE: Final[int] = 2352
_PROC_PIDVNODEPATHINFO_CWD_OFFSET: Final[int] = 152
_PROC_FDINFO_SIZE: Final[int] = 8
_VNODE_FDINFOWITHPATH_SIZE: Final[int] = 1200
_VNODE_FDINFO_PATH_OFFSET: Final[int] = 176
_MAXPATHLEN: Final[int] = 1024
_PROC_PIDPATHINFO_MAXSIZE: Final[int] = 4096
_MAX_PROCARGS_BYTES: Final[int] = 16 * 1024 * 1024
_MAX_ARGC: Final[int] = 4096
_CHILD_PID_INITIAL_SLOTS: Final[int] = 128
_CHILD_PID_MAX_SLOTS: Final[int] = 4096
_DEVNAME_BUF_SIZE: Final[int] = 64
_LP64_PTR_SIZE: Final[int] = 8
_SYSCTL_RETRY_ATTEMPTS: Final[int] = 3
_NODEV: Final[int] = 0xFFFFFFFF

_BSDINFO_PPID_OFFSET: Final[int] = 16
_BSDINFO_TDEV_OFFSET: Final[int] = 108
_BSDINFO_TV_SEC_OFFSET: Final[int] = 120

# macOS LP64 struct kinfo_proc offsets (arm64 and x86_64)
_KINFO_PROC_SIZE: Final[int] = 648
_KINFO_START_SEC_OFFSET: Final[int] = 0
_KINFO_STAT_OFFSET: Final[int] = 36
_KINFO_PID_OFFSET: Final[int] = 40
_KINFO_COMM_OFFSET: Final[int] = 243
_KINFO_COMM_LEN: Final[int] = 17
_KINFO_EPROC_IDS_OFFSET: Final[int] = 560  # ppid, pgid, jobc, tdev, tpgid

_PSTAT_CODE_TO_STATE: Final[dict[int, str]] = {1: "I", 2: "R", 3: "S", 4: "T", 5: "Z"}
_ARGV_HINT_SUBSTRINGS: Final[tuple[str, ...]] = (
    "claude", "codex", "omp", "agy", "antigrav", "node", "bun", "script",
)


@dataclass(frozen=True, slots=True)
class _DarwinLibC:
    lib: ctypes.CDLL
    proc_listchildpids: Callable[[int, object, int], int]
    proc_pidinfo: Callable[[int, int, int, object, int], int]
    proc_pidfdinfo: Callable[[int, int, int, object, int], int]
    proc_pidpath: Callable[[int, object, int], int]
    sysctl: Callable[[object, int, object, object, object, int], int]
    getpeereid: Callable[[int, object, object], int]
    devname_r: Callable[[int, int, object, int], bytes | None]


@dataclass(slots=True)
class _LibCache:
    initialized: bool = False
    handle: _DarwinLibC | None = None


_lib_lock: Final[threading.Lock] = threading.Lock()
_lib_cache: Final[_LibCache] = _LibCache()
_ORIG_SUBPROCESS_RUN: Final[object] = subprocess.run
_tty_dev_cache_lock: Final[threading.Lock] = threading.Lock()
_tty_dev_cache: Final[dict[int, str]] = {}
_TTY_DEV_CACHE_MAX: Final[int] = 1024


def subprocess_run_is_native(run_fn: object) -> bool:
    """Return True only when subprocess.run has not been monkeypatched."""
    return run_fn is _ORIG_SUBPROCESS_RUN


def _load_darwin_libc() -> _DarwinLibC | None:
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)  # allow-cached-cdll
        fn_list = lib.proc_listchildpids
        fn_list.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        fn_list.restype = ctypes.c_int

        fn_info = lib.proc_pidinfo
        fn_info.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        fn_info.restype = ctypes.c_int

        fn_fdinfo = lib.proc_pidfdinfo
        fn_fdinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        fn_fdinfo.restype = ctypes.c_int

        fn_path = lib.proc_pidpath
        fn_path.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        fn_path.restype = ctypes.c_int

        fn_sysctl = lib.sysctl
        fn_sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        fn_sysctl.restype = ctypes.c_int

        fn_peereid = lib.getpeereid
        fn_peereid.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(ctypes.c_uint),
        ]
        fn_peereid.restype = ctypes.c_int

        fn_devname = lib.devname_r
        fn_devname.argtypes = [ctypes.c_int32, ctypes.c_uint16, ctypes.c_char_p, ctypes.c_int]
        fn_devname.restype = ctypes.c_char_p

        return _DarwinLibC(
            lib=lib,
            proc_listchildpids=cast("Callable[[int, object, int], int]", fn_list),
            proc_pidinfo=cast("Callable[[int, int, int, object, int], int]", fn_info),
            proc_pidfdinfo=cast("Callable[[int, int, int, object, int], int]", fn_fdinfo),
            proc_pidpath=cast("Callable[[int, object, int], int]", fn_path),
            sysctl=cast("Callable[[object, int, object, object, object, int], int]", fn_sysctl),
            getpeereid=cast("Callable[[int, object, object], int]", fn_peereid),
            devname_r=cast("Callable[[int, int, object, int], bytes | None]", fn_devname),
        )
    except (AttributeError, OSError):
        return None


def _get_darwin_libc() -> _DarwinLibC | None:
    if sys.platform != "darwin":
        return None
    if _lib_cache.initialized:
        return _lib_cache.handle
    with _lib_lock:
        if not _lib_cache.initialized:
            _lib_cache.handle = _load_darwin_libc()
            _lib_cache.initialized = True
        return _lib_cache.handle


def darwin_libsystem() -> ctypes.CDLL | None:
    """Return the cached libSystem.B.dylib handle on macOS (or None)."""
    handle = _get_darwin_libc()
    return None if handle is None else handle.lib


def proc_tty_name(tdev: int) -> str:
    """Resolve a macOS character device number (e_tdev) to /dev/<name>."""
    if tdev <= 0 or tdev == _NODEV:
        return ""
    with _tty_dev_cache_lock:
        cached = _tty_dev_cache.get(tdev)
    if cached is not None:
        return cached
    handle = _get_darwin_libc()
    if handle is None:
        return ""
    try:
        buf = ctypes.create_string_buffer(_DEVNAME_BUF_SIZE)
        res = handle.devname_r(tdev, stat.S_IFCHR, buf, _DEVNAME_BUF_SIZE)
        name = res.decode("utf-8", errors="replace").strip() if res else ""
        resolved = "" if not name or name == "??" else f"/dev/{name}"
    except (OSError, ctypes.ArgumentError, ValueError):
        return ""
    with _tty_dev_cache_lock:
        if len(_tty_dev_cache) >= _TTY_DEV_CACHE_MAX:
            _tty_dev_cache.clear()
        _tty_dev_cache[tdev] = resolved
    return resolved


def _list_child_pids_once(handle: _DarwinLibC, parent: int) -> list[int] | None:
    slots = _CHILD_PID_INITIAL_SLOTS
    while True:
        buf = (ctypes.c_int * slots)()
        try:
            count = int(handle.proc_listchildpids(parent, buf, ctypes.sizeof(buf)))
        except (OSError, ctypes.ArgumentError, ValueError):
            return None
        if count >= slots and slots < _CHILD_PID_MAX_SLOTS:
            slots = min(slots * 2, _CHILD_PID_MAX_SLOTS)
            continue
        out: list[int] = []
        for idx in range(min(max(0, count), slots)):
            child = cast("int", buf[idx])  # type: ignore[redundant-cast]
            if child > 0:
                out.append(child)
        return out


def proc_descendant_pids(root_pid: int, *, max_depth: int = 8) -> list[int] | None:
    """Return [root_pid, ...descendants] via macOS libproc with dynamic growth."""
    root = int(root_pid or 0)
    handle = _get_darwin_libc() if root > 0 else None
    if handle is None:
        return None
    result: list[int] = [root]
    seen: set[int] = {root}
    frontier: list[int] = [root]
    for _ in range(max_depth):
        if not frontier:
            break
        next_frontier: list[int] = []
        for parent in frontier:
            children = _list_child_pids_once(handle, parent)
            if children is None:
                return None
            for child in children:
                if child not in seen:
                    seen.add(child)
                    result.append(child)
                    next_frontier.append(child)
        frontier = next_frontier
    return result


def proc_cwd(pid: int) -> str | None:
    """Read a process's cwd via PROC_PIDVNODEPATHINFO without spawning lsof."""
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    if handle is None:
        return None
    try:
        raw = ctypes.create_string_buffer(_PROC_PIDVNODEPATHINFO_SIZE)
        ret = int(
            handle.proc_pidinfo(target, _PROC_PIDVNODEPATHINFO, 0, raw, _PROC_PIDVNODEPATHINFO_SIZE)
        )
        if ret < _PROC_PIDVNODEPATHINFO_CWD_OFFSET + 2:
            return None
        chunk = raw.raw[
            _PROC_PIDVNODEPATHINFO_CWD_OFFSET : _PROC_PIDVNODEPATHINFO_CWD_OFFSET + _MAXPATHLEN
        ]
        cwd = chunk.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        return cwd if cwd.startswith("/") else None
    except (OSError, ctypes.ArgumentError, ValueError):
        return None


def proc_cwds(pids: list[int]) -> tuple[bool, dict[int, str]]:
    """Resolve cwds for every requested PID in-process via PROC_PIDVNODEPATHINFO."""
    unique_pids = sorted({int(pid) for pid in pids if int(pid or 0) > 0})
    if not unique_pids:
        return True, {}
    if _get_darwin_libc() is None:
        return False, {}
    cwds: dict[int, str] = {}
    for pid in unique_pids:
        cwd = proc_cwd(pid)
        if not cwd:
            return False, {}
        cwds[pid] = cwd
    return True, cwds


def _read_bsdinfo_bytes(pid: int) -> bytes | None:
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    if handle is None:
        return None
    try:
        raw = ctypes.create_string_buffer(_PROC_PIDTBSDINFO_SIZE)
        ret = int(handle.proc_pidinfo(target, _PROC_PIDTBSDINFO, 0, raw, _PROC_PIDTBSDINFO_SIZE))
        return raw.raw[:_PROC_PIDTBSDINFO_SIZE] if ret >= _PROC_PIDTBSDINFO_SIZE else None
    except (OSError, ctypes.ArgumentError, ValueError):
        return None


def proc_bsdinfo(pid: int) -> tuple[int, float] | None:
    """Return (ppid, start_epoch_seconds) via PROC_PIDTBSDINFO without spawning ps."""
    data = _read_bsdinfo_bytes(pid)
    if data is None:
        return None
    ppid_raw: int = struct.unpack_from("<I", data, _BSDINFO_PPID_OFFSET)[0]
    tv_sec_raw: int = struct.unpack_from("<Q", data, _BSDINFO_TV_SEC_OFFSET)[0]
    return (ppid_raw, float(tv_sec_raw)) if tv_sec_raw > 0 else None


def proc_tty(pid: int) -> str | None:
    """Return controlling TTY (/dev/...) or '' for one PID via PROC_PIDTBSDINFO."""
    data = _read_bsdinfo_bytes(pid)
    if data is None:
        return None
    tdev: int = struct.unpack_from("<i", data, _BSDINFO_TDEV_OFFSET)[0]
    return proc_tty_name(tdev)


def proc_pidpath(pid: int) -> str:
    """Read a process's executable path via proc_pidpath without spawning lsof."""
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    if handle is None:
        return ""
    try:
        buf = ctypes.create_string_buffer(_PROC_PIDPATHINFO_MAXSIZE)
        ret = int(handle.proc_pidpath(target, buf, _PROC_PIDPATHINFO_MAXSIZE))
        if ret <= 0:
            return ""
        return buf.raw[:ret].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    except (OSError, ctypes.ArgumentError, ValueError):
        return ""


def parse_kern_procargs2(payload: bytes) -> list[str] | None:
    """Decode one macOS KERN_PROCARGS2 payload into its exact argv."""
    int_size = ctypes.sizeof(ctypes.c_int)
    if len(payload) < int_size:
        return None
    argc = int(ctypes.c_int.from_buffer_copy(payload[:int_size]).value)
    idx = payload.find(b"\x00", int_size) if 0 < argc <= _MAX_ARGC else -1
    if idx < 0:
        return None
    while idx < len(payload) and payload[idx] == 0:
        idx += 1
    argv: list[str] = []
    for _ in range(argc):
        if idx >= len(payload):
            return None
        end = payload.find(b"\x00", idx)
        if end < 0:
            end = len(payload)
        argv.append(payload[idx:end].decode("utf-8", errors="surrogateescape"))
        idx = end + 1
    return argv if argv and argv[0] else None


def proc_argv(pid: int) -> tuple[bool, list[str]]:
    """Read one process's exact argv through macOS KERN_PROCARGS2."""
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    if handle is None:
        return False, []
    try:
        mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, target)
        payload_size = ctypes.c_size_t(0)
        if int(handle.sysctl(mib, 3, None, ctypes.byref(payload_size), None, 0)) != 0:
            return False, []
        size_val = int(payload_size.value)
        if size_val <= 0 or size_val > _MAX_PROCARGS_BYTES:
            return False, []
        payload = ctypes.create_string_buffer(size_val)
        if int(handle.sysctl(mib, 3, payload, ctypes.byref(payload_size), None, 0)) != 0:
            return False, []
        argv = parse_kern_procargs2(bytes(payload.raw[: int(payload_size.value)]))
    except (AttributeError, ctypes.ArgumentError, OSError, OverflowError, ValueError):
        return False, []
    return (True, argv) if argv is not None else (False, [])


def proc_command(pid: int) -> str | None:
    """Return one process's command string via KERN_PROCARGS2 or proc_pidpath."""
    ok, argv = proc_argv(pid)
    if ok and argv:
        return shlex.join(argv)
    path = proc_pidpath(pid)
    return path if path else None


def _list_proc_fds(handle: _DarwinLibC, pid: int) -> list[tuple[int, int]] | None:
    try:
        needed = int(handle.proc_pidinfo(pid, _PROC_PIDLISTFDS, 0, None, 0))
        if needed <= 0:
            return None
        cap = needed + (16 * _PROC_FDINFO_SIZE)
        buf = ctypes.create_string_buffer(cap)
        got = int(handle.proc_pidinfo(pid, _PROC_PIDLISTFDS, 0, buf, cap))
        if got <= 0:
            return None
        raw = buf.raw[:got]
        limit = (got // _PROC_FDINFO_SIZE) * _PROC_FDINFO_SIZE
        return [struct.unpack_from("<iI", raw, off) for off in range(0, limit, _PROC_FDINFO_SIZE)]
    except (OSError, ctypes.ArgumentError, struct.error, ValueError):
        return None


def _vnode_fd_path(handle: _DarwinLibC, pid: int, fd: int, vbuf: ctypes.Array[ctypes.c_char]) -> str:
    try:
        got = int(
            handle.proc_pidfdinfo(
                pid, fd, _PROC_PIDFDVNODEPATHINFO, vbuf, _VNODE_FDINFOWITHPATH_SIZE
            )
        )
        if got <= _VNODE_FDINFO_PATH_OFFSET:
            return ""
        chunk = vbuf.raw[_VNODE_FDINFO_PATH_OFFSET : _VNODE_FDINFO_PATH_OFFSET + _MAXPATHLEN]
        return chunk.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    except (OSError, ctypes.ArgumentError, ValueError):
        return ""


def proc_stdio_fd_paths(pid: int) -> dict[int, str] | None:
    """Return {0: path, 1: path, 2: path} via PROC_PIDLISTFDS without spawning lsof."""
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    fds = _list_proc_fds(handle, target) if handle is not None else None
    if handle is None or fds is None:
        return None
    vbuf = ctypes.create_string_buffer(_VNODE_FDINFOWITHPATH_SIZE)
    out: dict[int, str] = {}
    for fd, fdtype in fds:
        if fd not in (0, 1, 2):
            continue
        if fdtype == _PROX_FDTYPE_VNODE:
            out[fd] = _vnode_fd_path(handle, target, fd, vbuf) or f"<vnode:{fd}>"
        else:
            out[fd] = f"<fdtype:{fdtype}>"
    return out


def proc_open_vnode_paths(pid: int, *, prefix: str = "", suffix: str = "") -> list[str] | None:
    """Return open vnode file paths for one PID via libproc (zero lsof fork)."""
    target = int(pid or 0)
    handle = _get_darwin_libc() if target > 0 else None
    fds = _list_proc_fds(handle, target) if handle is not None else None
    if handle is None or fds is None:
        return None
    vbuf = ctypes.create_string_buffer(_VNODE_FDINFOWITHPATH_SIZE)
    paths: list[str] = []
    for fd, fdtype in fds:
        if fdtype != _PROX_FDTYPE_VNODE:
            continue
        path = _vnode_fd_path(handle, target, fd, vbuf)
        if path and (not prefix or path.startswith(prefix)) and (not suffix or path.endswith(suffix)):
            paths.append(path)
    return paths


def _read_kinfo_proc_uid_buffer(handle: _DarwinLibC, target_uid: int) -> bytes | None:
    mib = (ctypes.c_int * 4)(_CTL_KERN, _KERN_PROC, _KERN_PROC_UID, target_uid)
    for _ in range(_SYSCTL_RETRY_ATTEMPTS):
        size_val = ctypes.c_size_t(0)
        if int(handle.sysctl(mib, 4, None, ctypes.byref(size_val), None, 0)) != 0:
            return None
        est = int(size_val.value)
        if est <= 0:
            return b""
        cap = est + (32 * _KINFO_PROC_SIZE)
        buf = ctypes.create_string_buffer(cap)
        out_size = ctypes.c_size_t(cap)
        if int(handle.sysctl(mib, 4, buf, ctypes.byref(out_size), None, 0)) == 0:
            return buf.raw[: int(out_size.value)]
        if ctypes.get_errno() != errno.ENOMEM:
            return None
    return None


def _decode_kinfo_proc_row(raw: bytes, off: int) -> tuple[int, dict[str, object]] | None:  # allow-wire-dict
    pid: int = struct.unpack_from("<i", raw, off + _KINFO_PID_OFFSET)[0]
    if pid <= 0:
        return None
    started_sec: int = struct.unpack_from("<q", raw, off + _KINFO_START_SEC_OFFSET)[0]
    pstat = raw[off + _KINFO_STAT_OFFSET]
    comm = (
        raw[off + _KINFO_COMM_OFFSET : off + _KINFO_COMM_OFFSET + _KINFO_COMM_LEN]
        .split(b"\x00", 1)[0]
        .decode("utf-8", errors="replace")
    )
    ppid, pgid, _jobc, tdev, tpgid = struct.unpack_from("<5i", raw, off + _KINFO_EPROC_IDS_OFFSET)
    tty = proc_tty_name(tdev)
    lower = comm.lower()
    command = comm
    if tty or (lower and (lower[0].isdigit() or any(h in lower for h in _ARGV_HINT_SUBSTRINGS))):
        ok_argv, argv = proc_argv(pid)
        command = shlex.join(argv) if (ok_argv and argv) else (proc_pidpath(pid) or comm)
    return pid, {
        "pid": pid,
        "ppid": max(0, ppid),
        "ppid_observed": True,
        "state": _PSTAT_CODE_TO_STATE.get(pstat, ""),
        "process_group_id": max(0, pgid),
        "foreground_process_group_id": max(0, tpgid),
        "job_control_observed": True,
        "tty": tty,
        "started_at": float(max(0, started_sec)),
        "command": command,
        "legacy_fixture_format": False,
    }


def proc_snapshot_for_uid(uid: int | None = None) -> dict[int, dict[str, object]] | None:  # allow-wire-dict
    """Read all processes for one UID in a single sysctl(KERN_PROC_UID) syscall."""
    if sys.platform != "darwin" or ctypes.sizeof(ctypes.c_void_p) != _LP64_PTR_SIZE:
        return None
    handle = _get_darwin_libc()
    if handle is None:
        return None
    raw = _read_kinfo_proc_uid_buffer(handle, os.getuid() if uid is None else int(uid))
    if raw is None or len(raw) % _KINFO_PROC_SIZE != 0:
        return None
    snapshot: dict[int, dict[str, object]] = {}
    for idx in range(len(raw) // _KINFO_PROC_SIZE):
        decoded = _decode_kinfo_proc_row(raw, idx * _KINFO_PROC_SIZE)
        if decoded is not None:
            snapshot[decoded[0]] = decoded[1]
    return snapshot


def peer_uid_for_socket(connection: socket.socket) -> int | None:
    """Return peer effective UID for a connected Unix domain socket."""
    try:
        handle = _get_darwin_libc()
        if handle is not None:
            uid = ctypes.c_uint()
            gid = ctypes.c_uint()
            if (
                int(handle.getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)))
                != 0
            ):
                return None
            return int(uid.value)
        so_peercred_obj = cast("object", getattr(socket, "SO_PEERCRED", None))
        if isinstance(so_peercred_obj, int):
            creds = connection.getsockopt(socket.SOL_SOCKET, so_peercred_obj, struct.calcsize("3i"))
            _, uid_i, _ = struct.unpack("3i", creds)
            return int(uid_i)
    except (AttributeError, ctypes.ArgumentError, OSError, struct.error, ValueError):
        return None
    return None


def run_lsof_pids(
    pids: list[int],
    *,
    fd_spec: str | None = None,
    fields: str = "pn",
    timeout: float = 2.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[bool, str]:
    """Invoke lsof with `-n -P` always enabled (fallback when libproc is unavailable)."""
    if not pids:
        return True, ""
    cmd = ["lsof" if runner is not None else "/usr/sbin/lsof", "-n", "-P", "-a", "-p", ",".join(str(p) for p in pids)]
    if fd_spec:
        cmd.extend(["-d", fd_spec])
    cmd.append(f"-F{fields}")
    invoke = runner or subprocess.run
    try:
        proc = invoke(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
        return False, ""
    return (True, proc.stdout) if proc.returncode == 0 else (False, "")


def run_ps_command(
    cmd: list[str], *, timeout: float = 2.0, env: Mapping[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[bool, str]:
    """Invoke `ps` / `/bin/ps` through one consistent helper."""
    invoke = runner or subprocess.run
    try:
        proc = invoke(cmd, capture_output=True, text=True, timeout=timeout, env=dict(env)) if env is not None else invoke(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
        return False, ""
    return (True, proc.stdout) if proc.returncode == 0 else (False, "")
