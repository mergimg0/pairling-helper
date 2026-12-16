from __future__ import annotations

import base64, codecs, errno, fcntl, hashlib, json, os, pty, re, resource, secrets, select, selectors, shlex, shutil, signal, socket, stat, struct, subprocess, sys, termios, threading, time, unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

OUTPUT_SUBSCRIBER_WRITE_TIMEOUT_SECONDS = 4.5
ATTACH_HANDSHAKE_TIMEOUT_SECONDS = 10.0
MAX_ACTIVE_CLIENT_CONNECTIONS = 128

from terminal_text_sanitizer import TERMINAL_TEXT_MAX_CHARS, sanitize_terminal_text_input
from terminal_screen_backend import (
    TERMINAL_LINK_ID_MAX_CHARS,
    TERMINAL_LINK_URI_MAX_CHARS,
    TERMINAL_TITLE_MAX_CHARS,
    create_terminal_screen_backend,
    detect_terminal_pending_input,
)
from ptybroker_manifest import (
    BROKER_CODE_VERSION,
    BROKER_PROTOCOL_VERSION,
    PTYBROKER_CONFIG_SHA256_ENV,
    ptybroker_payload_sha256,
    ptybroker_python_sha256,
)


_ABSOLUTE_PATH_ROOT_TOKENS = {
    "Applications",
    "Library",
    "System",
    "Users",
    "Volumes",
    "bin",
    "dev",
    "etc",
    "home",
    "opt",
    "private",
    "sbin",
    "tmp",
    "usr",
    "var",
}
_ANSI_COLOR_NAMES = ("black", "red", "green", "yellow", "blue", "magenta", "cyan", "white")
_PRINTABLE_ASCII_RE = re.compile(r"[\x20-\x7e]+")
# A fully styled 200x500 TerminalSurfaceV2 frame is larger than 8 MiB. Keep
# the local-socket contract bounded, but large enough for the maximum grid the
# broker itself permits.
_RPC_MAX_FRAME_BYTES = 16 * 1024 * 1024
_FOCUS_REPORTING_ENABLE = b"\x1b[?1004h"
_FOCUS_REPORTING_DISABLE = b"\x1b[?1004l"
_FOCUS_IN = b"\x1b[I"
_PASTE_RENDER_TIMEOUT_SECONDS = 2.0
TYPE_MODE_MAX_GENERATION_DRIFT = 25_000
TERMINAL_SURFACE_MAX_LINKS = 128

# Capture retention (Wave A): recordings are the replay corpus and the
# forensic record, but they must not grow without bound or keep old
# sessions' bytes at rest forever. On session close each file truncates
# from the head to the tail cap, recording the dropped byte count in a
# .pruned sidecar so nothing vanishes silently; the directory prunes
# oldest-first to the budget at broker startup and on spawn.
CAPTURE_TAIL_BYTES = max(64 * 1024, int(os.environ.get("PAIRLING_CAPTURE_TAIL_BYTES", str(4 * 1024 * 1024))))
CAPTURE_DIR_BUDGET_BYTES = max(16 * 1024 * 1024, int(os.environ.get("PAIRLING_CAPTURE_DIR_BUDGET_BYTES", str(512 * 1024 * 1024))))
SCROLLBACK_DISK_BUDGET_BYTES = max(
    8 * 1024 * 1024,
    int(os.environ.get("PAIRLING_SCROLLBACK_DISK_BUDGET_BYTES", str(256 * 1024 * 1024))),
)
SCROLLBACK_SPARSE_INDEX_BYTES = 64 * 1024


def _secure_private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise OSError(f"private storage path must be a real directory: {path}")
    if metadata.st_uid != os.geteuid():
        raise PermissionError(f"private storage path must be owned by the current user: {path}")
    os.chmod(path, 0o700, follow_symlinks=False)


def _secure_private_file(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise OSError(f"private storage path must be a regular file: {path}")
    if metadata.st_uid != os.geteuid():
        raise PermissionError(f"private storage file must be owned by the current user: {path}")
    os.chmod(path, 0o600, follow_symlinks=False)


def secure_sensitive_local_storage(
    companion_dir: Path,
    terminal_capture_dir: Path,
    *,
    audit_dir: Path | None = None,
    logs_dir: Path | None = None,
) -> None:
    """Create and repair private modes for local terminal and receipt data."""
    companion_dir = Path(companion_dir)
    terminal_capture_dir = Path(terminal_capture_dir)
    private_dirs = [companion_dir, terminal_capture_dir]
    if audit_dir is not None:
        private_dirs.append(Path(audit_dir))
    if logs_dir is not None:
        private_dirs.append(Path(logs_dir))
    for directory in private_dirs:
        _secure_private_directory(directory)

    for entry in terminal_capture_dir.rglob("*"):
        metadata = entry.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise OSError(f"terminal capture storage must not contain links: {entry}")
        if stat.S_ISDIR(metadata.st_mode):
            _secure_private_directory(entry)
        elif stat.S_ISREG(metadata.st_mode):
            _secure_private_file(entry)

    private_suffixes = (".sqlite", ".sqlite-wal", ".sqlite-shm", ".jsonl")
    for entry in companion_dir.iterdir():
        if entry.name == "pty-broker-token" or entry.name.endswith(private_suffixes):
            _secure_private_file(entry)
    for directory in (audit_dir, logs_dir):
        if directory is None:
            continue
        for entry in Path(directory).iterdir():
            metadata = entry.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                raise OSError(f"private storage must not contain links: {entry}")
            if stat.S_ISREG(metadata.st_mode):
                _secure_private_file(entry)


def _capture_path_identity(path: Path | str) -> str:
    return os.path.abspath(os.fspath(path))


def _capture_pruned_bytes(sidecar: Path) -> int:
    try:
        _secure_private_file(sidecar)
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
        value = payload.get("dropped_bytes") if isinstance(payload, dict) else None
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass
    return 0


def truncate_capture_tail(path, tail_bytes: int = CAPTURE_TAIL_BYTES) -> int:
    """Keeps the newest tail_bytes of a recording, writes a .pruned sidecar
    naming the dropped byte count, and returns it. 0 means untouched."""
    try:
        if path is None:
            return 0
        path = Path(path)
        _secure_private_file(path)
        size = path.stat().st_size
        if size <= tail_bytes:
            return 0
        with open(path, "rb") as handle:
            handle.seek(size - tail_bytes)
            tail = handle.read()
        unique = f"{os.getpid()}.{secrets.token_hex(4)}"
        tmp = path.with_name(path.name + f".tmp.{unique}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(tmp, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(tail)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)
        _secure_private_file(path)
        dropped = size - tail_bytes
        sidecar = path.with_name(path.name + ".pruned")
        total_dropped = _capture_pruned_bytes(sidecar) + dropped
        sidecar_tmp = sidecar.with_name(sidecar.name + f".tmp.{unique}")
        sidecar_payload = json.dumps({
            "dropped_bytes": total_dropped,
            "last_dropped_bytes": dropped,
            "retained_bytes": len(tail),
            "pruned_at": time.time(),
        }, sort_keys=True) + "\n"
        descriptor = os.open(sidecar_tmp, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(sidecar_payload)
            handle.flush()
            os.fsync(handle.fileno())
        sidecar_tmp.replace(sidecar)
        _secure_private_file(sidecar)
        return dropped
    except OSError:
        return 0


def _open_capture_append(path: Path) -> BinaryIO:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    os.fchmod(descriptor, 0o600)
    return os.fdopen(descriptor, "ab")


def _bound_live_capture(
    handle: BinaryIO,
    path: Path,
    *,
    tail_bytes: int,
) -> BinaryIO | None:
    """Compact an active capture at a bounded high-water mark.

    Keeping twice the final tail avoids rewriting a multi-megabyte file for
    every PTY chunk while still placing a hard bound on a session that runs for
    days. A failed compaction disables further disk capture for this session so
    a forensic write can never exhaust the user's disk.
    """

    tail_bytes = max(1, int(tail_bytes))
    live_limit = tail_bytes * 2
    try:
        size = os.fstat(handle.fileno()).st_size
    except OSError:
        handle.close()
        return None
    if size <= live_limit:
        return handle

    handle.close()
    dropped = truncate_capture_tail(path, tail_bytes=tail_bytes)
    try:
        retained_size = path.stat().st_size
    except OSError:
        return None
    if dropped <= 0 or retained_size > tail_bytes:
        return None
    try:
        return _open_capture_append(path)
    except OSError:
        return None


def prune_capture_dir(
    log_dir,
    budget_bytes: int = CAPTURE_DIR_BUDGET_BYTES,
    *,
    excluded_paths: Iterable[Path | str] = (),
) -> list[str]:
    """Removes oldest recordings (and their sidecars) until the directory
    fits the budget. Returns the removed file names, oldest first."""
    removed: list[str] = []
    try:
        log_dir = Path(log_dir)
        _secure_private_directory(log_dir)
        excluded = {_capture_path_identity(path) for path in excluded_paths}
        entries = []
        total = 0
        for entry in log_dir.glob("broker-*.log"):
            try:
                stat = entry.stat()
            except OSError:
                continue
            entries.append((stat.st_mtime, stat.st_size, entry))
            total += stat.st_size
        entries.sort()
        for _mtime, size, entry in entries:
            if total <= budget_bytes:
                break
            if _capture_path_identity(entry) in excluded:
                continue
            try:
                entry.unlink()
                entry.with_name(entry.name + ".pruned").unlink(missing_ok=True)
                removed.append(entry.name)
                total -= size
            except OSError:
                continue
    except OSError:
        pass
    return removed


def cleanup_orphan_scrollback(
    log_dir,
    *,
    exclude_paths: Iterable[str | Path] | None = None,
) -> list[str]:
    """Remove scrollback spools left by a broker process that no longer owns PTYs."""
    removed: list[str] = []
    excluded = {
        os.path.realpath(os.fspath(item))
        for item in (exclude_paths or ())
        if item
    }
    try:
        log_dir = Path(log_dir)
        _secure_private_directory(log_dir)
        for entry in log_dir.glob("broker-*.log.scrollback.jsonl"):
            try:
                if excluded and os.path.realpath(os.fspath(entry)) in excluded:
                    continue
                entry.unlink()
                removed.append(entry.name)
            except OSError:
                continue
    except OSError:
        pass
    return removed


_TERMINAL_SURFACE_V2_NONCE_SALT = os.urandom(16).hex()
HANDOVER_MAGIC = b"PBRK1\x00\x00\x00"
HANDOVER_SCHEMA_VERSION = 1
_HANDOVER_MAX_HEADER_BYTES = 32 * 1024 * 1024
_HANDOVER_MAX_RAW_SLAB_BYTES = 4 * 1024 * 1024
_HANDOVER_SCRUB_ENV_KEYS = frozenset({"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"})
_HANDOVER_PRESERVE_ENV_KEYS = frozenset({
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "PATH",
    "PAIRLING_APP_SUPPORT_ROOT",
    "PAIRLING_LOGS_ROOT",
    "PAIRLING_COMPANION_DIR",
    "PAIRLING_CAPTURE_TAIL_BYTES",
    "PAIRLING_CAPTURE_DIR_BUDGET_BYTES",
    "PAIRLING_SCROLLBACK_DISK_BUDGET_BYTES",
    PTYBROKER_CONFIG_SHA256_ENV,
})


def _sanitize_handover_env(
    base_env: dict[str, str],
    env_overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in base_env.items():
        if key in _HANDOVER_SCRUB_ENV_KEYS or key.startswith("DYLD_"):
            continue
        if key in _HANDOVER_PRESERVE_ENV_KEYS or key.startswith("LC_"):
            cleaned[str(key)] = str(value)
    if env_overrides:
        for key, value in env_overrides.items():
            k = str(key)
            if k in _HANDOVER_SCRUB_ENV_KEYS or k.startswith("DYLD_"):
                continue
            cleaned[k] = str(value)
    cleaned["PYTHONDONTWRITEBYTECODE"] = "1"
    return cleaned


def _force_cloexec_except(keep_fds: set[int]) -> None:
    """Ensure every FD > 2 outside keep_fds carries FD_CLOEXEC before execve."""
    for fd in keep_fds:
        if fd >= 0:
            os.set_inheritable(fd, True)
    try:
        names = os.listdir("/dev/fd")
    except OSError:
        names = []
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd <= 2 or fd in keep_fds:
            continue
        try:
            flags = fcntl.fcntl(fd, fcntl.F_GETFD)
            if not (flags & fcntl.FD_CLOEXEC):
                fcntl.fcntl(fd, fcntl.F_SETFD, flags | fcntl.FD_CLOEXEC)
        except OSError:
            continue


def _create_unlinked_handover_fd(directory: Path) -> int:
    """Create a mode-0600 anonymous unlinked file descriptor in directory."""
    _secure_private_directory(directory)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    for _ in range(16):
        candidate = directory / f".pty-broker-handover.{os.getpid()}.{secrets.token_hex(8)}"
        try:
            fd = os.open(candidate, flags, 0o600)
        except FileExistsError:
            continue
        try:
            os.fchmod(fd, 0o600)
            os.unlink(candidate)
            return fd
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    raise OSError("could not allocate unlinked handover descriptor")


def _write_all_fd(fd: int, data: bytes | memoryview) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write to handover descriptor")
        written += count


def _read_exact_fd(fd: int, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        if not chunk:
            raise EOFError("unexpected EOF reading handover descriptor")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_handover_envelope(
    directory: Path,
    header: dict[str, Any],
    raw_slabs: list[bytes],
) -> int:
    """Write length-prefixed JSON header + raw binary slabs into an unlinked FD."""
    header_bytes = json.dumps(
        header,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(header_bytes) > _HANDOVER_MAX_HEADER_BYTES:
        raise ValueError("handover header exceeds bounded size limit")
    fd = _create_unlinked_handover_fd(directory)
    try:
        _write_all_fd(fd, HANDOVER_MAGIC)
        _write_all_fd(fd, struct.pack(">I", len(header_bytes)))
        _write_all_fd(fd, header_bytes)
        for slab in raw_slabs:
            if len(slab) > _HANDOVER_MAX_RAW_SLAB_BYTES:
                raise ValueError("handover raw slab exceeds bounded size limit")
            if slab:
                _write_all_fd(fd, slab)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_handover_envelope(fd: int) -> tuple[dict[str, Any], list[bytes]]:
    """Read and validate a handover envelope from an inherited FD."""
    os.lseek(fd, 0, os.SEEK_SET)
    magic = _read_exact_fd(fd, len(HANDOVER_MAGIC))
    if magic != HANDOVER_MAGIC:
        raise ValueError("invalid handover magic header")
    header_len = struct.unpack(">I", _read_exact_fd(fd, 4))[0]
    if header_len <= 0 or header_len > _HANDOVER_MAX_HEADER_BYTES:
        raise ValueError("invalid handover header length")
    header = json.loads(_read_exact_fd(fd, header_len).decode("utf-8"))
    if not isinstance(header, dict):
        raise ValueError("handover header must be an object")
    if header.get("schema_version") != HANDOVER_SCHEMA_VERSION:
        raise ValueError(f"unsupported handover schema_version: {header.get('schema_version')!r}")
    sessions = header.get("sessions")
    if not isinstance(sessions, list):
        raise ValueError("handover sessions must be a list")
    raw_slabs: list[bytes] = []
    for item in sessions:
        if not isinstance(item, dict):
            raise ValueError("handover session entry must be an object")
        slab_len = int(item.get("raw_slab_len") or 0)
        if slab_len < 0 or slab_len > _HANDOVER_MAX_RAW_SLAB_BYTES:
            raise ValueError(f"invalid handover raw_slab_len: {slab_len}")
        raw_slabs.append(_read_exact_fd(fd, slab_len) if slab_len else b"")
    return header, raw_slabs


def _read_broker_source_revision(runtime_root: Path | None) -> str | None:
    if runtime_root is None:
        return None
    candidates = [
        runtime_root / "manifest.json",
        runtime_root / "mac" / "SOURCE_REVISION",
        runtime_root / "SOURCE_REVISION",
    ]
    for path in candidates:
        try:
            if path.name == "manifest.json":
                payload = json.loads(path.read_text(encoding="utf-8"))
                revision = payload.get("source_revision")
                return str(revision) if revision else None
            revision = path.read_text(encoding="utf-8").strip()
            return revision or None
        except FileNotFoundError:
            continue
        except Exception:
            continue
    return None


def _file_sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return None


def ensure_pty_broker_token(companion_dir: Path) -> str:
    token_path = companion_dir / "pty-broker-token"
    try:
        _secure_private_directory(companion_dir)
        if token_path.exists():
            token = token_path.read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[0-9a-f]{64}", token):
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
        # Fallback keeps the broker functional for test fixtures; production
        # launchd and the daemon both use the file-backed path.
        return secrets.token_hex(32)


def _sha256_prefixed(material: dict) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _parse_session_ref(session_id: str) -> tuple[str, str]:
    if ":" in session_id:
        provider, native_id = session_id.split(":", 1)
        return provider, native_id
    return "claude", session_id


def _terminal_surface_v2_cell_payload(cell) -> dict:
    payload = {"text": str(getattr(cell, "text", ""))}
    width = int(getattr(cell, "width", 1) or 1)
    fg = str(getattr(cell, "fg", "default") or "default")
    bg = str(getattr(cell, "bg", "default") or "default")
    bold = bool(getattr(cell, "bold", False))
    italic = bool(getattr(cell, "italic", False))
    underline = bool(getattr(cell, "underline", False))
    inverse = bool(getattr(cell, "inverse", False))
    link_id = getattr(cell, "link_id", None)
    if width != 1:
        payload["width"] = width
    if fg != "default":
        payload["fg"] = fg
    if bg != "default":
        payload["bg"] = bg
    if bold:
        payload["bold"] = True
    if italic:
        payload["italic"] = True
    if underline:
        payload["underline"] = True
    if inverse:
        payload["inverse"] = True
    if link_id is not None and len(str(link_id)) <= TERMINAL_LINK_ID_MAX_CHARS:
        payload["link_id"] = str(link_id)
    return payload

def _bounded_terminal_surface_title(value: Any) -> str | None:
    if value is None:
        return None
    title = str(value)
    return title if len(title) <= TERMINAL_TITLE_MAX_CHARS else None


def _terminal_surface_link_payload(
    row_payloads: list[dict],
    raw_links: Any,
) -> dict[str, dict]:
    if not isinstance(raw_links, dict) or not raw_links:
        return {}
    links_payload: dict[str, dict] = {}
    for row in row_payloads:
        for cell in row.get("cells", ()):
            raw_link_id = cell.get("link_id") if isinstance(cell, dict) else None
            if raw_link_id is None:
                continue
            link_id = str(raw_link_id)
            if (
                not link_id
                or len(link_id) > TERMINAL_LINK_ID_MAX_CHARS
                or link_id in links_payload
            ):
                continue
            link_value = raw_links.get(link_id)
            if link_value is None:
                continue
            if isinstance(link_value, dict):
                url = link_value.get("url")
                label = link_value.get("label")
            else:
                url = link_value
                label = None
            url_text = str(url) if url is not None else None
            label_text = str(label) if label is not None else None
            if (
                (url_text is not None and len(url_text) > TERMINAL_LINK_URI_MAX_CHARS)
                or (label_text is not None and len(label_text) > TERMINAL_TITLE_MAX_CHARS)
            ):
                continue
            links_payload[link_id] = {"url": url_text, "label": label_text}
            if len(links_payload) >= TERMINAL_SURFACE_MAX_LINKS:
                return links_payload
    return links_payload




_ROW_PAYLOAD_CACHE_LOCK = threading.Lock()
_ROW_PAYLOAD_CACHE_MAX = 512
_ROW_PAYLOAD_CACHE: OrderedDict[int, tuple[tuple, list[dict], bool, str]] = OrderedDict()


def _cached_live_row_payload(row, live_window_start: int) -> dict:
    cells_obj = getattr(row, "cells", ())
    abs_index = live_window_start + int(getattr(row, "index", 0))
    wrapped = bool(getattr(row, "wrapped", False))
    dirty_gen = int(getattr(row, "dirty_generation", 0) or 0)
    if isinstance(cells_obj, tuple):
        key = id(cells_obj)
        with _ROW_PAYLOAD_CACHE_LOCK:
            cached = _ROW_PAYLOAD_CACHE.get(key)
            if cached is not None and cached[0] is cells_obj:
                _ROW_PAYLOAD_CACHE.move_to_end(key)
            else:
                cached = None
        if cached is not None:
            cells = cached[1]
            if cached[2] == wrapped:
                cells_hash = cached[3]
            else:
                cells_hash = _sha256_prefixed({
                    "wrapped": wrapped,
                    "cells": cells,
                })
                with _ROW_PAYLOAD_CACHE_LOCK:
                    _ROW_PAYLOAD_CACHE[key] = (cells_obj, cells, wrapped, cells_hash)
                    _ROW_PAYLOAD_CACHE.move_to_end(key)
                    while len(_ROW_PAYLOAD_CACHE) > _ROW_PAYLOAD_CACHE_MAX:
                        _ROW_PAYLOAD_CACHE.popitem(last=False)
            return {
                "index": abs_index,
                "wrapped": wrapped,
                "dirty_generation": dirty_gen,
                "cells_hash": cells_hash,
                "cells": cells,
            }
        cells = [_terminal_surface_v2_cell_payload(cell) for cell in cells_obj]
        cells_hash = _sha256_prefixed({
            "wrapped": wrapped,
            "cells": cells,
        })
        with _ROW_PAYLOAD_CACHE_LOCK:
            _ROW_PAYLOAD_CACHE[key] = (cells_obj, cells, wrapped, cells_hash)
            _ROW_PAYLOAD_CACHE.move_to_end(key)
            while len(_ROW_PAYLOAD_CACHE) > _ROW_PAYLOAD_CACHE_MAX:
                _ROW_PAYLOAD_CACHE.popitem(last=False)
        return {
            "index": abs_index,
            "wrapped": wrapped,
            "dirty_generation": dirty_gen,
            "cells_hash": cells_hash,
            "cells": cells,
        }

    cells = [_terminal_surface_v2_cell_payload(cell) for cell in cells_obj]
    row_material = {
        "wrapped": wrapped,
        "cells": cells,
    }
    return {
        "index": abs_index,
        "wrapped": wrapped,
        "dirty_generation": dirty_gen,
        "cells_hash": _sha256_prefixed(row_material),
        "cells": cells,
    }


_terminal_surface_v2_row_payload = _cached_live_row_payload


def terminal_surface_v2_payload_from_state(
    session_id: str,
    state,
    scrollback_rows: list[list[dict]] | None = None,
    scrollback_total: int = 0,
    scrollback_retained_start: int = 0,
    window_start: int | None = None,
    input_epoch: int = 0,
) -> dict:
    provider, native_id = _parse_session_ref(session_id)
    row_payloads: list[dict] = []
    links_payload: dict[str, dict]
    if scrollback_rows is not None and window_start is not None:
        # History window (SPEC-p4 §2.3): serve the requested slice with
        # ABSOLUTE indexes so the phone can stitch pages above the live view.
        for offset, history_cells in enumerate(scrollback_rows):
            cells = [dict(cell) for cell in history_cells]
            row_material = {
                "index": int(window_start) + offset,
                "wrapped": False,
                "cells": cells,
            }
            row_payloads.append({
                "index": row_material["index"],
                "wrapped": False,
                "dirty_generation": 0,
                "cells_hash": _sha256_prefixed(row_material),
                "cells": cells,
            })
    else:
        live_window_start = max(0, int(scrollback_total or 0))
        for row in getattr(state, "visible_rows", ()):
            row_payloads.append(_cached_live_row_payload(row, live_window_start))
    links_payload = _terminal_surface_link_payload(
        row_payloads,
        getattr(state, "links", None),
    )
    cursor = getattr(state, "cursor", None)
    cursor_payload = {
        "row": getattr(cursor, "row", None),
        "column": getattr(cursor, "column", None),
        "visible": bool(getattr(cursor, "visible", True)),
        "style": str(getattr(cursor, "style", "block") or "block"),
    }
    dimensions = {
        "rows": int(getattr(state, "rows", 0) or 0),
        "columns": int(getattr(state, "columns", 0) or 0),
    }
    capabilities = list(getattr(state, "capabilities", ()) or ())
    history_total = max(0, int(scrollback_total or 0))
    retained_start = max(0, min(int(scrollback_retained_start or 0), history_total))
    if scrollback_rows is not None and window_start is not None:
        actual_window_start = max(retained_start, int(window_start))
        scrollback = {
            "window_start": actual_window_start,
            "window_size": len(row_payloads),
            "total_rows": history_total + len(getattr(state, "visible_rows", ()) or ()),
            "retained_start": retained_start,
            "has_more_before": actual_window_start > retained_start,
            "truncated_before": retained_start > 0,
        }
    else:
        # Live view: the visible screen sits AFTER the retained history, and
        # retained_start says whether any older rows were actually discarded.
        scrollback = {
            "window_start": history_total,
            "window_size": len(row_payloads),
            "total_rows": history_total + len(row_payloads),
            "retained_start": retained_start,
            "has_more_before": history_total > retained_start,
            "truncated_before": retained_start > 0,
        }
    pending_input = getattr(state, "pending_input", None)
    pending_input_detection = getattr(state, "pending_input_detection", None)
    if pending_input_detection is None:
        pending_input_detection = {
            "status": "unknown",
            "parser_version": None,
            "surface": "v2",
            "confidence": None,
            "reason": "detection_metadata_missing",
        }
    pending_input_state = "present" if isinstance(pending_input, dict) else (
        "none" if pending_input_detection.get("status") == "ran" else "unknown"
    )
    hash_material = {
        "schema_version": 2,
        "session_id": session_id,
        "provider": provider,
        "native_id": native_id,
        "source": getattr(state, "source", "broker_vt"),
        "backend": getattr(state, "backend", "pty_broker"),
        "capabilities": capabilities,
        "degraded_reason": getattr(state, "degraded_reason", None),
        "generation": int(getattr(state, "generation", 0) or 0),
        "raw_offset": int(getattr(state, "raw_offset", 0) or 0),
        "dimensions": dimensions,
        "title": _bounded_terminal_surface_title(getattr(state, "title", None)),
        "alternate_screen": bool(getattr(state, "alternate_screen", False)),
        "cursor": cursor_payload,
        "scrollback": scrollback,
        "rows": row_payloads,
        "links": links_payload,
        "pending_input": pending_input,
        "pending_input_state": pending_input_state,
        "pending_input_detection": pending_input_detection,
    }
    digest_material = {
        key: value
        for key, value in hash_material.items()
        if key != "rows"
    }
    digest_material["row_digests"] = [
        (r["index"], r["wrapped"], r.get("dirty_generation", 0), r["cells_hash"])
        for r in row_payloads
    ]
    screen_hash = _sha256_prefixed(digest_material)
    nonce = _sha256_prefixed({
        "screen_hash": screen_hash,
        "generation": hash_material["generation"],
        "raw_offset": hash_material["raw_offset"],
        # The rendered screen may not repaint immediately after local input.
        # Bind the proof to every PTY write so a previously observed prompt
        # cannot be answered twice while its pixels still look unchanged.
        "input_epoch": max(0, int(input_epoch or 0)),
        "server_salt": _TERMINAL_SURFACE_V2_NONCE_SALT,
    })
    return {
        **hash_material,
        "screen_hash": screen_hash,
        "nonce": nonce,
        "changed_at": time.time(),
        "event_limits": {
            "max_event_bytes": 64 * 1024,
            "truncated": False,
            "truncation_reason": None,
        },
    }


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


def _read_rpc_frame(conn: socket.socket) -> dict[str, Any]:
    header = _read_exact(conn, 4)
    length = struct.unpack(">I", header)[0]
    if length <= 0 or length > _RPC_MAX_FRAME_BYTES:
        raise ValueError("invalid RPC frame length")
    payload = _read_exact(conn, length)
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("RPC frame must be a JSON object")
    return value


def _write_rpc_frame(conn: socket.socket, payload: dict[str, Any]) -> None:
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(data) <= 0 or len(data) > _RPC_MAX_FRAME_BYTES:
        raise ValueError("broker RPC frame exceeds bounded transport limit")
    conn.sendall(struct.pack(">I", len(data)) + data)


class PTYWriteError(RuntimeError):
    """A PTY write failure with the exact committed byte count."""

    def __init__(self, message: str, *, bytes_written: int, total_bytes: int) -> None:
        super().__init__(message)
        self.bytes_written = max(0, int(bytes_written))
        self.total_bytes = max(0, int(total_bytes))


def _pty_write_failure_result(error: PTYWriteError) -> dict:
    partial = error.bytes_written > 0
    return {
        "ok": False,
        "reason": "pty_write_partial" if partial else "pty_write_failed",
        "error_code": "pty_write_partial" if partial else "pty_write_failed",
        "error": str(error)[:200],
        "status": 502,
        "pty_written": partial,
        "bytes_written": error.bytes_written,
        "bytes_expected": error.total_bytes,
        "write_outcome": "partial" if partial else "none",
        "outcome_indeterminate": partial,
    }


def _is_direct_slash_invocation_text(text: str) -> bool:
    if "\n" in text or not text.startswith("/") or text.startswith("//"):
        return False
    token = text.split(maxsplit=1)[0]
    if "/" in token[1:]:
        return False
    command = token[1:]
    if not command or command in _ABSOLUTE_PATH_ROOT_TOKENS:
        return False
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*(?::[A-Za-z][A-Za-z0-9_-]*)*", command))


def _pending_input(rows: list[str]) -> dict | None:
    return detect_terminal_pending_input(rows)


class VTScreen:
    SCROLLBACK_MEMORY_ROWS = 5000
    SCROLLBACK_DISK_BACKED_MEMORY_ROWS = 1000
    SCROLLBACK_WRITE_BUFFER_BYTES = 64 * 1024
    MAX_CSI_CHARS = 256
    MAX_OSC_CHARS = 8192
    MAX_TITLE_CHARS = TERMINAL_TITLE_MAX_CHARS
    MAX_LINK_URI_CHARS = TERMINAL_LINK_URI_MAX_CHARS
    MAX_LINK_MAPPINGS = 512

    def __init__(
        self,
        rows: int = 30,
        columns: int = 120,
        *,
        scrollback_path: Path | None = None,
        scrollback_budget_bytes: int | None = None,
        adopt_scrollback: bool = False,
    ) -> None:
        self.rows = max(1, min(int(rows or 30), 200))
        self.columns = max(1, min(int(columns or 120), 500))
        self._default_cell_attr = self._default_attr()
        self._attr_intern_cache: dict[tuple, dict] = {
            ("default", "default", False, False, False, False, None): self._default_cell_attr,
        }
        self._active_attr_dict: dict | None = self._default_cell_attr
        self.grid = [self._blank_text_row() for _ in range(self.rows)]
        self.attrs = [self._blank_attr_row() for _ in range(self.rows)]
        self.wrapped = [False for _ in range(self.rows)]
        self.cursor_row = 0
        self.cursor_col = 0
        self.cursor_visible = True
        self.application_cursor_keys: bool = False
        self.bracketed_paste_mode: bool = False
        self._state = "normal"
        self._csi: list[str] = []
        self._osc: list[str] = []
        self._utf8_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.title: str | None = None
        self.alternate_screen = False
        self.scroll_top = 0
        self.scroll_bottom = self.rows - 1
        self.current_attr = self._default_attr()
        self.current_link_id: str | None = None
        self._saved_cursor: dict | None = None
        self.links: dict[str, str] = {}
        self._primary_state: dict | None = None
        # SPEC-p4 §2.3: rows that scroll off the top of the PRIMARY screen are
        # real scrollback, retained bounded so the phone can page history.
        # Alt-screen output and scroll-region tricks never land here — a real
        # emulator's semantics.
        mem_rows = (
            self.SCROLLBACK_DISK_BACKED_MEMORY_ROWS
            if scrollback_path is not None
            else self.SCROLLBACK_MEMORY_ROWS
        )
        self._scrollback: deque = deque(maxlen=mem_rows)
        self._scrollback_count = 0
        self._scrollback_path = Path(scrollback_path) if scrollback_path is not None else None
        self._scrollback_budget_bytes = max(
            1024,
            int(scrollback_budget_bytes or SCROLLBACK_DISK_BUDGET_BYTES),
        )
        self._scrollback_index_stride_bytes = max(
            1024,
            min(SCROLLBACK_SPARSE_INDEX_BYTES, self._scrollback_budget_bytes // 4),
        )
        self._scrollback_disk_start = 0
        self._scrollback_file_size = 0
        self._scrollback_write_buf = bytearray()
        self._scrollback_sparse_offsets: list[tuple[int, int]] = []
        self._scrollback_fd: int | None = None
        self._scrollback_disk_complete = False
        if self._scrollback_path is not None and not adopt_scrollback:
            _secure_private_directory(self._scrollback_path.parent)
            _secure_private_file(self._scrollback_path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            self._scrollback_fd = os.open(self._scrollback_path, flags, 0o600)
            self._scrollback_disk_complete = True
        # Rows touched since the last consume_dirty(). Every mutation path
        # marks here; the replay conformance corpus proves completeness by
        # reconstructing screens from dirty rows alone.
        self._dirty: set[int] = set(range(self.rows))
        self._row_revision = 1
        self._row_revisions: list[int] = [1 for _ in range(self.rows)]

    @staticmethod
    def _default_attr() -> dict:
        return {
            "fg": "default",
            "bg": "default",
            "bold": False,
            "italic": False,
            "underline": False,
            "inverse": False,
            "link_id": None,
        }

    def _blank_text_row(self) -> list[str]:
        return [" " for _ in range(self.columns)]

    def _blank_attr_row(self) -> list[dict]:
        return [self._default_cell_attr] * self.columns

    def _interned_active_attr(self) -> dict:
        cached = self._active_attr_dict
        if cached is not None:
            return cached
        cur = self.current_attr
        key = (
            cur["fg"],
            cur["bg"],
            cur["bold"],
            cur["italic"],
            cur["underline"],
            cur["inverse"],
            self.current_link_id,
        )
        interned = self._attr_intern_cache.get(key)
        if interned is None:
            interned = {
                "fg": key[0],
                "bg": key[1],
                "bold": key[2],
                "italic": key[3],
                "underline": key[4],
                "inverse": key[5],
                "link_id": key[6],
            }
            if len(self._attr_intern_cache) >= 512:
                self._attr_intern_cache.pop(next(iter(self._attr_intern_cache)), None)
            self._attr_intern_cache[key] = interned
        self._active_attr_dict = interned
        return interned

    def feed(self, data: bytes) -> None:
        # PTY reads split UTF-8 sequences at arbitrary byte boundaries; a
        # per-chunk decode turns the split character into replacement glyphs.
        # The incremental decoder buffers the partial tail until it completes.
        text = self._utf8_decoder.decode(data)
        try:
            pos = 0
            length = len(text)
            while pos < length:
                if self._state == "normal" and self.cursor_col < self.columns:
                    match = _PRINTABLE_ASCII_RE.match(text, pos)
                    if match is not None:
                        avail = self.columns - self.cursor_col
                        run_len = min(match.end() - pos, avail)
                        row = self.cursor_row
                        col = self.cursor_col
                        end = col + run_len
                        self._sanitize_wide_boundary(row, col, end)
                        attr = self._interned_active_attr()
                        self.grid[row][col:end] = list(text[pos : pos + run_len])
                        self.attrs[row][col:end] = [attr] * run_len
                        self._touch(row)
                        self.cursor_col = end
                        pos += run_len
                        continue
                self._feed_char(text[pos])
                pos += 1
        finally:
            if self._scrollback_write_buf:
                self._flush_scrollback_buffer()

    def text_row(self, index: int) -> str:
        return "".join(self.grid[index]).rstrip()

    def text_rows(self) -> list[str]:
        return ["".join(row).rstrip() for row in self.grid]

    def cell_row(self, index: int) -> list[dict]:
        return self._capture_cell_row(index)

    def cell_rows(self) -> list[list[dict]]:
        return [self._capture_cell_row(idx) for idx in range(len(self.grid))]

    def snapshot_from_rows(
        self,
        session_id: str,
        generation: int,
        rows: list[str],
        *,
        pending_input: dict | None = None,
        pending_computed: bool = False,
        source: str = "broker_vt",
    ) -> dict:
        dimensions = {"columns": self.columns, "rows": self.rows}
        cursor = {
            "row": self.cursor_row,
            "column": self.cursor_col,
            "visible": self.cursor_visible,
        }
        material = {
            "session_id": session_id,
            "source": source,
            "generation": generation,
            "dimensions": dimensions,
            "rows": rows,
            "cursor": cursor,
            "title": self.title,
        }
        screen_hash = hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()
        payload = {
            "session_id": session_id,
            "source": source,
            "screen_hash": screen_hash,
            "nonce": screen_hash,
            "generation": generation,
            "dimensions": dimensions,
            "rows": rows,
            "cursor": cursor,
            "title": self.title,
            "changed_at": time.time(),
        }
        pending = pending_input if pending_computed else _pending_input(rows)
        if pending is not None:
            payload["pending_input"] = pending
        return payload

    def snapshot(self, session_id: str, generation: int, source: str = "broker_vt") -> dict:
        return self.snapshot_from_rows(session_id, generation, self.text_rows(), source=source)

    def _touch(self, row: int) -> None:
        if 0 <= row < self.rows:
            self._dirty.add(row)
            self._row_revision += 1
            if row < len(self._row_revisions):
                self._row_revisions[row] = self._row_revision

    def _touch_span(self, top: int, bottom: int) -> None:
        start = max(0, top)
        end = min(self.rows - 1, bottom)
        if start <= end:
            self._row_revision += 1
            rev = self._row_revision
            for row in range(start, end + 1):
                self._dirty.add(row)
                if row < len(self._row_revisions):
                    self._row_revisions[row] = rev

    def _touch_all(self) -> None:
        self._dirty.update(range(self.rows))
        self._row_revision += 1
        rev = self._row_revision
        self._row_revisions = [rev for _ in range(self.rows)]

    def consume_dirty(self) -> tuple[int, ...]:
        dirty = tuple(sorted(self._dirty))
        self._dirty.clear()
        return dirty

    def _feed_char(self, ch: str) -> None:
        if self._state == "normal":
            if "\x20" <= ch <= "\x7e":
                self._put_ascii(ch)
            elif ch == "\x1b":
                self._state = "esc"
            elif ch == "\r":
                self.cursor_col = 0
            elif ch == "\n":
                self._linefeed()
            elif ch == "\b":
                self.cursor_col = max(0, self.cursor_col - 1)
            elif ch == "\t":
                next_tab = min(self.columns - 1, ((self.cursor_col // 8) + 1) * 8)
                while self.cursor_col < next_tab:
                    self._put_ascii(" ")
            elif ch >= " ":
                self._put(ch)
            return
        if self._state == "osc":
            if ch == "\x07":
                self._handle_osc("".join(self._osc))
                self._osc.clear()
                self._state = "normal"
            elif ch == "\x1b":
                self._state = "osc_esc"
            elif len(self._osc) >= self.MAX_OSC_CHARS:
                self._osc.clear()
                self._state = "osc_discard"
            else:
                self._osc.append(ch)
            return
        if self._state == "osc_esc":
            if ch == "\\":
                self._handle_osc("".join(self._osc))
                self._osc.clear()
                self._state = "normal"
            elif len(self._osc) + 2 > self.MAX_OSC_CHARS:
                self._osc.clear()
                self._state = "osc_discard"
            else:
                self._osc.extend(("\x1b", ch))
                self._state = "osc"
            return
        if self._state == "osc_discard":
            if ch == "\x07":
                self._state = "normal"
            elif ch == "\x1b":
                self._state = "osc_discard_esc"
            return
        if self._state == "osc_discard_esc":
            if ch in {"\\", "\x07"}:
                self._state = "normal"
            elif ch != "\x1b":
                self._state = "osc_discard"
            return
        if self._state == "esc_intermediate":
            self._state = "normal"
            return
        if self._state == "esc":
            if ch == "[":
                self._state = "csi"
                self._csi.clear()
            elif ch == "]":
                self._state = "osc"
                self._osc.clear()
            elif ch == "c":
                self._reset()
                self._state = "normal"
            elif ch == "7":
                self._save_cursor()
                self._state = "normal"
            elif ch == "8":
                self._restore_cursor()
                self._state = "normal"
            elif ch == "D":
                self._linefeed()
                self._state = "normal"
            elif ch == "E":
                self.cursor_col = 0
                self._linefeed()
                self._state = "normal"
            elif ch == "M":
                self._reverse_index()
                self._state = "normal"
            elif ch in {"(", ")", "*", "+", "-", ".", "/", "#", "%"}:
                self._state = "esc_intermediate"
            else:
                self._state = "normal"
            return
        if self._state == "csi":
            if "@" <= ch <= "~":
                self._handle_csi("".join(self._csi), ch)
                self._csi.clear()
                self._state = "normal"
            elif len(self._csi) >= self.MAX_CSI_CHARS:
                self._csi.clear()
                self._state = "csi_discard"
            else:
                self._csi.append(ch)
            return
        if self._state == "csi_discard":
            if "@" <= ch <= "~":
                self._state = "normal"
            return

    def _sanitize_wide_boundary(self, row_idx: int, start_col: int, end_col: int) -> None:
        if not (0 <= row_idx < self.rows) or start_col >= end_col:
            return
        row = self.grid[row_idx]
        attr_row = self.attrs[row_idx]
        cols = self.columns
        if 0 <= start_col < cols and row[start_col] == "":
            row[start_col] = " "
            attr_row[start_col] = self._default_cell_attr
            if start_col > 0:
                row[start_col - 1] = " "
                attr_row[start_col - 1] = self._default_cell_attr
        if 0 < end_col < cols and row[end_col] == "":
            row[end_col] = " "
            attr_row[end_col] = self._default_cell_attr

    def _put_ascii(self, ch: str) -> None:
        if self.cursor_col >= self.columns:
            self.wrapped[self.cursor_row] = True
            self._touch(self.cursor_row)
            self.cursor_col = 0
            self._linefeed()
        row = self.cursor_row
        col = self.cursor_col
        self._sanitize_wide_boundary(row, col, col + 1)
        attr = self._interned_active_attr()
        self.grid[row][col] = ch
        self.attrs[row][col] = attr
        self._touch(row)
        self.cursor_col = col + 1

    def _put(self, ch: str) -> None:
        width = self._char_width(ch)
        if width == 0:
            self._append_combining(ch)
            return
        if ord(ch[0]) > 0x7F and (self.cursor_col > 0 or self.cursor_row > 0):
            prev = self._prev_cell_pos()
            if prev is not None:
                prow, pcol = prev
                prev_text = self.grid[prow][pcol]
                if prev_text.endswith("\u200d"):
                    self.grid[prow][pcol] = prev_text + ch
                    if (
                        width == 2
                        and prow == self.cursor_row
                        and pcol == self.cursor_col - 1
                        and pcol + 1 < self.columns
                    ):
                        self._sanitize_wide_boundary(prow, pcol + 1, pcol + 2)
                        self.grid[prow][pcol + 1] = ""
                        self.attrs[prow][pcol + 1] = self.attrs[prow][pcol]
                        self.cursor_col = pcol + 2
                    self._touch(prow)
                    return
        if self.cursor_col >= self.columns or self.cursor_col + width > self.columns:
            self.wrapped[self.cursor_row] = True
            self._touch(self.cursor_row)
            self.cursor_col = 0
            self._linefeed()
        row = self.cursor_row
        col = self.cursor_col
        end_col = min(self.columns, col + width)
        self._sanitize_wide_boundary(row, col, end_col)
        attr = self._interned_active_attr()
        self.grid[row][col] = ch
        self.attrs[row][col] = attr
        if width == 2 and col + 1 < self.columns:
            self.grid[row][col + 1] = ""
            self.attrs[row][col + 1] = attr
        self._touch(row)
        self.cursor_col = col + width

    def _linefeed(self) -> None:
        if self.cursor_row >= self.scroll_bottom:
            self._scroll_up(self.scroll_top, self.scroll_bottom, 1)
            self.cursor_row = self.scroll_bottom
        else:
            self.cursor_row += 1

    def _handle_csi(self, params: str, final: str) -> None:
        private = params.startswith("?")
        clean = params[1:] if private else params
        parts = [p for p in clean.split(";") if p != ""]

        def value(index: int, default: int) -> int:
            try:
                return int(parts[index])
            except Exception:
                return default

        if final == "A":
            self.cursor_row = max(0, self.cursor_row - value(0, 1))
        elif final == "B":
            self.cursor_row = min(self.rows - 1, self.cursor_row + value(0, 1))
        elif final == "C":
            self.cursor_col = min(self.columns - 1, self.cursor_col + value(0, 1))
        elif final == "D":
            self.cursor_col = max(0, self.cursor_col - value(0, 1))
        elif final in {"G", "`"}:
            self.cursor_col = max(0, min(self.columns - 1, value(0, 1) - 1))
        elif final == "E":
            self.cursor_row = min(self.rows - 1, self.cursor_row + value(0, 1))
            self.cursor_col = 0
        elif final == "F":
            self.cursor_row = max(0, self.cursor_row - value(0, 1))
            self.cursor_col = 0
        elif final == "d":
            self.cursor_row = max(0, min(self.rows - 1, value(0, 1) - 1))
        elif final in {"H", "f"}:
            self.cursor_row = max(0, min(self.rows - 1, value(0, 1) - 1))
            self.cursor_col = max(0, min(self.columns - 1, value(1, 1) - 1))
        elif final == "J":
            mode = value(0, 0)
            if mode == 2:
                self.grid = [self._blank_text_row() for _ in range(self.rows)]
                self.attrs = [self._blank_attr_row() for _ in range(self.rows)]
                self.wrapped = [False for _ in range(self.rows)]
                self.cursor_row = 0
                self.cursor_col = 0
                self._touch_all()
            elif mode == 0:
                self._sanitize_wide_boundary(self.cursor_row, self.cursor_col, self.columns)
                for c in range(self.cursor_col, self.columns):
                    self.grid[self.cursor_row][c] = " "
                    self.attrs[self.cursor_row][c] = self._default_cell_attr
                for r in range(self.cursor_row + 1, self.rows):
                    self.grid[r] = self._blank_text_row()
                    self.attrs[r] = self._blank_attr_row()
                    self.wrapped[r] = False
                self._touch_span(self.cursor_row, self.rows - 1)
        elif final == "K":
            mode = value(0, 0)
            if mode == 2:
                self.grid[self.cursor_row] = self._blank_text_row()
                self.attrs[self.cursor_row] = self._blank_attr_row()
                self.wrapped[self.cursor_row] = False
                self._touch(self.cursor_row)
            elif mode == 1:
                end_col = min(self.columns, self.cursor_col + 1)
                self._sanitize_wide_boundary(self.cursor_row, 0, end_col)
                for c in range(0, end_col):
                    self.grid[self.cursor_row][c] = " "
                    self.attrs[self.cursor_row][c] = self._default_cell_attr
                self._touch(self.cursor_row)
            else:
                self._sanitize_wide_boundary(self.cursor_row, self.cursor_col, self.columns)
                for c in range(self.cursor_col, self.columns):
                    self.grid[self.cursor_row][c] = " "
                    self.attrs[self.cursor_row][c] = self._default_cell_attr
                self._touch(self.cursor_row)
        elif final == "m":
            self._handle_sgr([int(p) if p.isdigit() else 0 for p in parts] or [0])
        elif final == "@":
            self._insert_characters(value(0, 1))
        elif final == "P":
            self._delete_characters(value(0, 1))
        elif final == "X":
            self._erase_characters(value(0, 1))
        elif final == "L":
            self._insert_lines(value(0, 1))
        elif final == "M":
            self._delete_lines(value(0, 1))
        elif final == "r":
            top = max(0, min(self.rows - 1, value(0, 1) - 1))
            bottom = max(top, min(self.rows - 1, value(1, self.rows) - 1))
            self.scroll_top = top
            self.scroll_bottom = bottom
            self.cursor_row = 0
            self.cursor_col = 0
        elif final == "S":
            self._scroll_up(self.scroll_top, self.scroll_bottom, value(0, 1))
        elif final == "T":
            self._scroll_down(self.scroll_top, self.scroll_bottom, value(0, 1))
        elif final in {"h", "l"} and private:
            modes = [value(i, 0) for i in range(len(parts) or 1)]
            enabled = final == "h"
            if 1 in modes:
                self.application_cursor_keys = enabled
            if 25 in modes:
                self.cursor_visible = enabled
            if 2004 in modes:
                self.bracketed_paste_mode = enabled
            if any(mode in {47, 1047, 1049} for mode in modes):
                if enabled:
                    self._enter_alternate_screen()
                else:
                    self._exit_alternate_screen()
        elif final == "s" and not private and not clean:
            self._save_cursor()
        elif final == "u" and not private and not clean:
            self._restore_cursor()

    @staticmethod
    def _char_width(ch: str) -> int:
        if not ch:
            return 0
        if len(ch) == 1:
            if "\x20" <= ch <= "\x7e":
                return 1
            if ch in {"\u200d", "\ufe0e", "\ufe0f"} or unicodedata.combining(ch):
                return 0
            if unicodedata.east_asian_width(ch) in {"W", "F"}:
                return 2
            return 1
        if "\u200d" in ch or "\ufe0f" in ch:
            for c in ch:
                if unicodedata.east_asian_width(c) in {"W", "F"} or ord(c) >= 0x2600:
                    return 2
        lead = ch[0]
        if "\x20" <= lead <= "\x7e":
            return 1
        if unicodedata.east_asian_width(lead) in {"W", "F"}:
            return 2
        return 1

    def _prev_cell_pos(self) -> tuple[int, int] | None:
        if self.cursor_col > 0:
            col = self.cursor_col - 1
            if self.grid[self.cursor_row][col] == "" and col > 0:
                col -= 1
            if self.grid[self.cursor_row][col] not in {"", " "}:
                return (self.cursor_row, col)
            return None
        if self.cursor_row > 0:
            prev_row = self.cursor_row - 1
            col = self.columns - 1
            if self.grid[prev_row][col] == "" and col > 0:
                col -= 1
            if self.grid[prev_row][col] not in {"", " "}:
                return (prev_row, col)
        return None

    def _append_combining(self, ch: str) -> None:
        pos = self._prev_cell_pos()
        if pos is None:
            return
        row, col = pos
        base = self.grid[row][col]
        combined = base + ch
        if ch not in {"\u200d", "\ufe0e", "\ufe0f"} and "\u200d" not in base:
            combined = unicodedata.normalize("NFC", combined)
        self.grid[row][col] = combined
        self._touch(row)

    def _handle_sgr(self, params: list[int]) -> None:
        i = 0
        while i < len(params):
            p = params[i]
            if p == 0:
                self.current_attr = self._default_attr()
            elif p == 1:
                self.current_attr["bold"] = True
            elif p == 3:
                self.current_attr["italic"] = True
            elif p == 4:
                self.current_attr["underline"] = True
            elif p == 7:
                self.current_attr["inverse"] = True
            elif p == 22:
                self.current_attr["bold"] = False
            elif p == 23:
                self.current_attr["italic"] = False
            elif p == 24:
                self.current_attr["underline"] = False
            elif p == 27:
                self.current_attr["inverse"] = False
            elif 30 <= p <= 37:
                self.current_attr["fg"] = f"ansi_{_ANSI_COLOR_NAMES[p - 30]}"
            elif 90 <= p <= 97:
                self.current_attr["fg"] = f"ansi_bright_{_ANSI_COLOR_NAMES[p - 90]}"
            elif p == 39:
                self.current_attr["fg"] = "default"
            elif 40 <= p <= 47:
                self.current_attr["bg"] = f"ansi_{_ANSI_COLOR_NAMES[p - 40]}"
            elif 100 <= p <= 107:
                self.current_attr["bg"] = f"ansi_bright_{_ANSI_COLOR_NAMES[p - 100]}"
            elif p == 49:
                self.current_attr["bg"] = "default"
            elif p in {38, 48} and i + 2 < len(params):
                target = "fg" if p == 38 else "bg"
                mode = params[i + 1]
                if mode == 5 and i + 2 < len(params):
                    self.current_attr[target] = f"ansi256_{params[i + 2]}"
                    i += 2
                elif mode == 2 and i + 4 < len(params):
                    self.current_attr[target] = f"rgb({params[i + 2]},{params[i + 3]},{params[i + 4]})"
                    i += 4
            i += 1
        self._active_attr_dict = None

    def _insert_characters(self, count: int) -> None:
        count = max(1, min(count, self.columns - self.cursor_col))
        row = self.grid[self.cursor_row]
        attrs = self.attrs[self.cursor_row]
        if 0 <= self.cursor_col < self.columns and row[self.cursor_col] == "":
            row[self.cursor_col] = " "
            attrs[self.cursor_col] = self._default_cell_attr
            if self.cursor_col > 0:
                row[self.cursor_col - 1] = " "
                attrs[self.cursor_col - 1] = self._default_cell_attr
        for _ in range(count):
            row.insert(self.cursor_col, " ")
            attrs.insert(self.cursor_col, self._default_cell_attr)
            row.pop()
            attrs.pop()
        if self.columns > 0 and row[-1] not in {"", " "} and self._char_width(row[-1]) == 2:
            row[-1] = " "
            attrs[-1] = self._default_cell_attr
        self._touch(self.cursor_row)

    def _delete_characters(self, count: int) -> None:
        count = max(1, min(count, self.columns - self.cursor_col))
        self._sanitize_wide_boundary(self.cursor_row, self.cursor_col, self.cursor_col + count)
        row = self.grid[self.cursor_row]
        attrs = self.attrs[self.cursor_row]
        for _ in range(count):
            row.pop(self.cursor_col)
            attrs.pop(self.cursor_col)
            row.append(" ")
            attrs.append(self._default_cell_attr)
        self._touch(self.cursor_row)

    def _erase_characters(self, count: int) -> None:
        count = max(1, min(count, self.columns - self.cursor_col))
        self._sanitize_wide_boundary(self.cursor_row, self.cursor_col, self.cursor_col + count)
        for col in range(self.cursor_col, self.cursor_col + count):
            self.grid[self.cursor_row][col] = " "
            self.attrs[self.cursor_row][col] = self._default_cell_attr
        self._touch(self.cursor_row)

    def _save_cursor(self) -> None:
        self._saved_cursor = {
            "row": self.cursor_row,
            "column": self.cursor_col,
            "attr": self.current_attr.copy(),
            "link_id": self.current_link_id,
        }

    def _restore_cursor(self) -> None:
        if self._saved_cursor is None:
            return
        self.cursor_row = max(0, min(self.rows - 1, int(self._saved_cursor["row"])))
        self.cursor_col = max(0, min(self.columns - 1, int(self._saved_cursor["column"])))
        self.current_attr = dict(self._saved_cursor["attr"])
        self.current_link_id = self._saved_cursor["link_id"]
        self._active_attr_dict = None

    def _reverse_index(self) -> None:
        if self.cursor_row <= self.scroll_top:
            self._scroll_down(self.scroll_top, self.scroll_bottom, 1)
            self.cursor_row = self.scroll_top
        else:
            self.cursor_row -= 1

    def _insert_lines(self, count: int) -> None:
        if not (self.scroll_top <= self.cursor_row <= self.scroll_bottom):
            return
        count = max(1, min(count, self.scroll_bottom - self.cursor_row + 1))
        for _ in range(count):
            self._row_revision += 1
            self.grid.insert(self.cursor_row, self._blank_text_row())
            self.attrs.insert(self.cursor_row, self._blank_attr_row())
            self.wrapped.insert(self.cursor_row, False)
            self._row_revisions.insert(self.cursor_row, self._row_revision)
            del self.grid[self.scroll_bottom + 1]
            del self.attrs[self.scroll_bottom + 1]
            del self.wrapped[self.scroll_bottom + 1]
            del self._row_revisions[self.scroll_bottom + 1]
        self._dirty.update(range(max(0, self.cursor_row), min(self.rows - 1, self.scroll_bottom) + 1))

    def _delete_lines(self, count: int) -> None:
        if not (self.scroll_top <= self.cursor_row <= self.scroll_bottom):
            return
        count = max(1, min(count, self.scroll_bottom - self.cursor_row + 1))
        for _ in range(count):
            del self.grid[self.cursor_row]
            del self.attrs[self.cursor_row]
            del self.wrapped[self.cursor_row]
            del self._row_revisions[self.cursor_row]
            self._row_revision += 1
            self.grid.insert(self.scroll_bottom, self._blank_text_row())
            self.attrs.insert(self.scroll_bottom, self._blank_attr_row())
            self.wrapped.insert(self.scroll_bottom, False)
            self._row_revisions.insert(self.scroll_bottom, self._row_revision)
        self._dirty.update(range(max(0, self.cursor_row), min(self.rows - 1, self.scroll_bottom) + 1))

    def _scroll_up(self, top: int, bottom: int, count: int) -> None:
        top = max(0, min(self.rows - 1, top))
        bottom = max(top, min(self.rows - 1, bottom))
        for _ in range(max(1, count)):
            if top == 0 and not self.alternate_screen:
                self._append_scrollback(
                    self._capture_cell_row(0, strip_defaults=True),
                    _already_compact=True,
                )
            del self.grid[top]
            del self.attrs[top]
            del self.wrapped[top]
            del self._row_revisions[top]
            self._row_revision += 1
            self.grid.insert(bottom, self._blank_text_row())
            self.attrs.insert(bottom, self._blank_attr_row())
            self.wrapped.insert(bottom, False)
            self._row_revisions.insert(bottom, self._row_revision)
        self._dirty.update(range(top, bottom + 1))

    @staticmethod
    def _compact_scrollback_cell(cell: dict) -> dict:
        compact: dict[str, Any] = {"text": str(cell.get("text", ""))}
        width = cell.get("width", 1)
        if width not in (None, 1):
            compact["width"] = int(width)
        fg = cell.get("fg", "default")
        if fg not in (None, "default"):
            compact["fg"] = fg
        bg = cell.get("bg", "default")
        if bg not in (None, "default"):
            compact["bg"] = bg
        for bool_key in ("bold", "italic", "underline", "inverse"):
            if cell.get(bool_key) is True:
                compact[bool_key] = True
        underline_style = cell.get("underline_style")
        if underline_style not in (None, "none"):
            compact["underline_style"] = underline_style
        link = cell.get("link")
        if link is not None:
            compact["link"] = link
        link_id = cell.get("link_id")
        if link_id is not None:
            compact["link_id"] = link_id
        for extra_k, extra_v in cell.items():
            if (
                extra_k not in {
                    "text", "width", "fg", "bg", "bold", "italic",
                    "underline", "inverse", "underline_style", "link", "link_id",
                }
                and extra_v is not None
                and extra_v is not False
            ):
                compact[extra_k] = extra_v
        return compact

    @classmethod
    def _hydrate_scrollback_cell(cls, compact: dict) -> dict:
        text = str(compact.get("text", ""))
        raw_width = compact.get("width")
        if raw_width is None:
            width = 1 if (len(text) == 1 and "\x20" <= text <= "\x7e") else max(1, cls._char_width(text))
        else:
            width = max(1, int(raw_width))
        cell: dict[str, Any] = {
            "text": text,
            "width": width,
            "fg": compact.get("fg", "default"),
            "bg": compact.get("bg", "default"),
            "bold": bool(compact.get("bold", False)),
            "italic": bool(compact.get("italic", False)),
            "underline": bool(compact.get("underline", False)),
            "inverse": bool(compact.get("inverse", False)),
            "link_id": compact.get("link_id", None),
        }
        if "underline_style" in compact:
            cell["underline_style"] = compact["underline_style"]
        if "link" in compact:
            cell["link"] = compact["link"]
        for extra_k, extra_v in compact.items():
            if extra_k not in cell:
                cell[extra_k] = extra_v
        return cell

    def _capture_cell_row(self, index: int, *, strip_defaults: bool = False) -> list[dict]:
        row = self.grid[index]
        attr_row = self.attrs[index]
        default_attr = self._default_cell_attr
        cols = len(row)
        last = -1
        for idx, ch in enumerate(row):
            if ch not in {" ", ""}:
                last = idx
        cells: list[dict] = []
        for idx in range(last + 1):
            ch = row[idx]
            if ch == "":
                continue
            if idx + 1 < cols and row[idx + 1] == "":
                width = 2
            elif len(ch) == 1 and "\x20" <= ch <= "\x7e":
                width = 1
            else:
                width = max(1, self._char_width(ch))
            attr = attr_row[idx]
            if not strip_defaults:
                cells.append({
                    "text": ch,
                    "width": width,
                    **attr,
                })
            elif attr is default_attr:
                if width == 1:
                    cells.append({"text": ch})
                else:
                    cells.append({"text": ch, "width": width})
            else:
                cell: dict[str, Any] = {"text": ch}
                if width != 1:
                    cell["width"] = width
                fg = attr.get("fg", "default")
                if fg not in (None, "default"):
                    cell["fg"] = fg
                bg = attr.get("bg", "default")
                if bg not in (None, "default"):
                    cell["bg"] = bg
                if attr.get("bold") is True:
                    cell["bold"] = True
                if attr.get("italic") is True:
                    cell["italic"] = True
                if attr.get("underline") is True:
                    cell["underline"] = True
                if attr.get("inverse") is True:
                    cell["inverse"] = True
                underline_style = attr.get("underline_style")
                if underline_style not in (None, "none"):
                    cell["underline_style"] = underline_style
                link = attr.get("link")
                if link is not None:
                    cell["link"] = link
                link_id = attr.get("link_id")
                if link_id is not None:
                    cell["link_id"] = link_id
                cells.append(cell)
        return cells

    def _flush_scrollback_buffer(self) -> None:
        if not self._scrollback_write_buf:
            return
        if self._scrollback_fd is None or not self._scrollback_disk_complete:
            self._scrollback_write_buf = bytearray()
            return
        chunk = bytes(self._scrollback_write_buf)
        self._scrollback_write_buf.clear()
        try:
            view = memoryview(chunk)
            written = 0
            total = len(view)
            while written < total:
                count = os.write(self._scrollback_fd, view[written:])
                if count <= 0:
                    raise OSError("scrollback write made no progress")
                written += count
            self._scrollback_file_size += written
        except OSError:
            self._scrollback_write_buf = bytearray()
            self._scrollback_disk_complete = False
            self._scrollback_sparse_offsets.clear()
            self.close_scrollback()

    def _append_scrollback(self, row: list[dict], *, _already_compact: bool = False) -> None:
        compact_row = row if _already_compact else [self._compact_scrollback_cell(c) for c in row]
        row_index = self._scrollback_count
        self._scrollback.append(compact_row)
        self._scrollback_count += 1
        if self._scrollback_fd is None or not self._scrollback_disk_complete:
            return
        try:
            payload = json.dumps(
                compact_row,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
            offset = self._scrollback_file_size + len(self._scrollback_write_buf)
            if (
                not self._scrollback_sparse_offsets
                or offset - self._scrollback_sparse_offsets[-1][1]
                >= self._scrollback_index_stride_bytes
            ):
                self._scrollback_sparse_offsets.append((row_index, offset))
            self._scrollback_write_buf.extend(payload)
            if len(self._scrollback_write_buf) >= self.SCROLLBACK_WRITE_BUFFER_BYTES:
                self._flush_scrollback_buffer()
            if (
                self._scrollback_disk_complete
                and self._scrollback_file_size + len(self._scrollback_write_buf)
                > self._scrollback_budget_bytes
            ):
                self._flush_scrollback_buffer()
                if self._scrollback_disk_complete and self._scrollback_file_size > self._scrollback_budget_bytes:
                    self._compact_scrollback_spool(self._scrollback_file_size)
        except OSError:
            self._scrollback_write_buf.clear()
            self._scrollback_disk_complete = False
            self._scrollback_sparse_offsets.clear()
            self.close_scrollback()

    def _compact_scrollback_spool(self, file_size: int) -> None:
        if self._scrollback_write_buf:
            self._flush_scrollback_buffer()
            file_size = self._scrollback_file_size
        if (
            self._scrollback_fd is None
            or self._scrollback_path is None
            or not self._scrollback_sparse_offsets
        ):
            return
        target_offset = max(1, file_size - (self._scrollback_budget_bytes // 2))
        retained_index, retained_offset = next(
            (
                (index, offset)
                for index, offset in self._scrollback_sparse_offsets
                if offset >= target_offset
            ),
            self._scrollback_sparse_offsets[-1],
        )
        if retained_index <= self._scrollback_disk_start:
            return

        tmp = self._scrollback_path.with_name(
            self._scrollback_path.name + f".tmp.{os.getpid()}"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        output_fd = os.open(tmp, flags, 0o600)
        new_size = 0
        try:
            with open(self._scrollback_path, "rb") as source, os.fdopen(output_fd, "wb") as output:
                output_fd = -1
                source.seek(retained_offset)
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
                    new_size += len(chunk)
                output.flush()
            os.close(self._scrollback_fd)
            self._scrollback_fd = None
            tmp.replace(self._scrollback_path)
            _secure_private_file(self._scrollback_path)
            append_flags = os.O_WRONLY | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                append_flags |= os.O_NOFOLLOW
            self._scrollback_fd = os.open(self._scrollback_path, append_flags)
            self._scrollback_disk_start = retained_index
            self._scrollback_file_size = new_size
            shifted = [
                (index, offset - retained_offset)
                for index, offset in self._scrollback_sparse_offsets
                if offset >= retained_offset
            ]
            if not shifted or shifted[0] != (retained_index, 0):
                shifted.insert(0, (retained_index, 0))
            self._scrollback_sparse_offsets = shifted
        finally:
            if output_fd >= 0:
                os.close(output_fd)
            tmp.unlink(missing_ok=True)

    def _rebuild_scrollback_sparse_index(self) -> None:
        if self._scrollback_write_buf:
            self._flush_scrollback_buffer()
        if self._scrollback_path is None:
            self._scrollback_sparse_offsets = []
            return
        offsets: list[tuple[int, int]] = []
        row_index = self._scrollback_disk_start
        with open(self._scrollback_path, "rb") as handle:
            while True:
                offset = handle.tell()
                line = handle.readline()
                if not line:
                    break
                if (
                    not offsets
                    or offset - offsets[-1][1] >= self._scrollback_index_stride_bytes
                ):
                    offsets.append((row_index, offset))
                row_index += 1
        self._scrollback_sparse_offsets = offsets

    @property
    def scrollback_total(self) -> int:
        return self._scrollback_count

    @property
    def scrollback_retained_start(self) -> int:
        if (
            self._scrollback_disk_complete
            and self._scrollback_path is not None
            and self._scrollback_fd is not None
        ):
            return self._scrollback_disk_start
        return max(0, self._scrollback_count - len(self._scrollback))

    def scrollback_window_start(self, start: int) -> int:
        return max(
            self.scrollback_retained_start,
            min(int(start or 0), self._scrollback_count),
        )

    def scrollback_window(self, start: int, size: int) -> list[list[dict]]:
        total = self._scrollback_count
        start = self.scrollback_window_start(start)
        size = max(0, min(int(size or 0), total - start))
        if size == 0:
            return []
        mem_len = len(self._scrollback)
        mem_start = total - mem_len
        if mem_len > 0 and start >= mem_start:
            offset = start - mem_start
            return [
                [self._hydrate_scrollback_cell(c) for c in self._scrollback[index]]
                for index in range(offset, offset + size)
            ]
        if self._scrollback_write_buf:
            self._flush_scrollback_buffer()
        if (
            self._scrollback_disk_complete
            and self._scrollback_path is not None
            and self._scrollback_fd is not None
            and self._scrollback_sparse_offsets
        ):
            rows: list[list[dict]] = []
            checkpoint_index, checkpoint_offset = max(
                (
                    (index, offset)
                    for index, offset in self._scrollback_sparse_offsets
                    if index <= start
                ),
                key=lambda item: item[0],
            )
            with open(self._scrollback_path, "rb") as handle:
                handle.seek(checkpoint_offset)
                for _ in range(checkpoint_index, start):
                    if not handle.readline():
                        raise ValueError("scrollback row is missing")
                for _ in range(size):
                    line = handle.readline()
                    if not line:
                        raise ValueError("scrollback row is missing")
                    decoded = json.loads(line)
                    if not isinstance(decoded, list):
                        raise ValueError("scrollback row is not a list")
                    rows.append([self._hydrate_scrollback_cell(c) for c in decoded])
            return rows
        relative_start = start - self.scrollback_retained_start
        return [
            [self._hydrate_scrollback_cell(c) for c in self._scrollback[index]]
            for index in range(relative_start, relative_start + size)
        ]

    def close_scrollback(self, *, remove: bool = False, sync: bool = True) -> None:
        if remove:
            self._scrollback_write_buf = bytearray()
        elif self._scrollback_write_buf and self._scrollback_fd is not None and self._scrollback_disk_complete:
            chunk = bytes(self._scrollback_write_buf)
            self._scrollback_write_buf.clear()
            try:
                view = memoryview(chunk)
                written = 0
                total = len(view)
                while written < total:
                    count = os.write(self._scrollback_fd, view[written:])
                    if count <= 0:
                        break
                    written += count
                self._scrollback_file_size += written
            except OSError:
                pass
        descriptor = self._scrollback_fd
        self._scrollback_fd = None
        if descriptor is not None:
            if sync:
                try:
                    os.fsync(descriptor)
                except OSError:
                    pass
            try:
                os.close(descriptor)
            except OSError:
                pass
        if remove and self._scrollback_path is not None:
            try:
                self._scrollback_path.unlink(missing_ok=True)
            except OSError:
                pass

    def reopen_scrollback_for_append(self) -> None:
        """Reopen an existing disk-backed scrollback spool in append mode without truncating."""
        if self._scrollback_path is None or self._scrollback_fd is not None or not self._scrollback_disk_complete:
            return
        try:
            _secure_private_directory(self._scrollback_path.parent)
            _secure_private_file(self._scrollback_path)
            flags = os.O_WRONLY | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self._scrollback_path, flags)
            actual_size = int(os.fstat(fd).st_size)
            if actual_size != self._scrollback_file_size:
                os.close(fd)
                self._scrollback_disk_complete = False
                self._scrollback_sparse_offsets.clear()
                return
            self._scrollback_fd = fd
        except OSError:
            self._scrollback_disk_complete = False
            self._scrollback_sparse_offsets.clear()

    @staticmethod
    def _attr_key(attr: dict[str, Any]) -> tuple[Any, ...]:
        return (
            attr.get("fg", "default"),
            attr.get("bg", "default"),
            bool(attr.get("bold", False)),
            bool(attr.get("italic", False)),
            bool(attr.get("underline", False)),
            bool(attr.get("inverse", False)),
            attr.get("link_id", None),
        )

    @classmethod
    def _encode_plane(
        cls,
        grid: list[list[str]],
        attrs: list[list[dict[str, Any]]],
        wrapped: list[bool],
        columns: int,
    ) -> dict[str, Any]:
        default_attr = cls._default_attr()
        default_key = cls._attr_key(default_attr)
        palette: list[dict[str, Any]] = [default_attr]
        palette_index: dict[tuple[Any, ...], int] = {default_key: 0}

        encoded_grid: list[list[str]] = []
        encoded_attrs: list[list[list[int]]] = []
        for row_idx in range(len(grid)):
            text_row = grid[row_idx]
            attr_row = attrs[row_idx]
            last = -1
            for col in range(len(text_row)):
                if text_row[col] != " " or cls._attr_key(attr_row[col]) != default_key:
                    last = col
            trimmed_len = last + 1
            encoded_grid.append(text_row[:trimmed_len])
            runs: list[list[int]] = []
            for col in range(trimmed_len):
                attr = attr_row[col]
                key = cls._attr_key(attr)
                idx = palette_index.get(key)
                if idx is None:
                    idx = len(palette)
                    palette_index[key] = idx
                    palette.append({
                        "fg": attr.get("fg", "default"),
                        "bg": attr.get("bg", "default"),
                        "bold": bool(attr.get("bold", False)),
                        "italic": bool(attr.get("italic", False)),
                        "underline": bool(attr.get("underline", False)),
                        "inverse": bool(attr.get("inverse", False)),
                        "link_id": attr.get("link_id", None),
                    })
                if runs and runs[-1][0] == idx:
                    runs[-1][1] += 1
                else:
                    runs.append([idx, 1])
            encoded_attrs.append(runs)
        return {
            "columns": columns,
            "grid": encoded_grid,
            "attr_palette": palette,
            "attr_runs": encoded_attrs,
            "wrapped": [bool(flag) for flag in wrapped],
        }

    def _decode_plane(self, plane: dict[str, Any], rows: int, columns: int) -> tuple[list[list[str]], list[list[dict[str, Any]]], list[bool]]:
        raw_palette = plane.get("attr_palette")
        if not isinstance(raw_palette, list) or not raw_palette:
            raise ValueError("handover screen plane missing attr_palette")
        palette: list[dict[str, Any]] = []
        for item in raw_palette:
            if not isinstance(item, dict):
                raise ValueError("handover attr_palette item must be an object")
            key = self._attr_key(item)
            interned = self._attr_intern_cache.get(key)
            if interned is None:
                interned = {
                    "fg": key[0],
                    "bg": key[1],
                    "bold": key[2],
                    "italic": key[3],
                    "underline": key[4],
                    "inverse": key[5],
                    "link_id": key[6],
                }
                self._attr_intern_cache[key] = interned
            palette.append(interned)

        raw_grid = plane.get("grid")
        raw_runs = plane.get("attr_runs")
        raw_wrapped = plane.get("wrapped")
        if not isinstance(raw_grid, list) or not isinstance(raw_runs, list) or not isinstance(raw_wrapped, list):
            raise ValueError("handover screen plane malformed")

        grid: list[list[str]] = []
        attrs: list[list[dict[str, Any]]] = []
        wrapped: list[bool] = []
        for row_idx in range(rows):
            src_row = raw_grid[row_idx] if row_idx < len(raw_grid) and isinstance(raw_grid[row_idx], list) else []
            text_row = [str(ch) for ch in src_row[:columns]]
            if len(text_row) < columns:
                text_row.extend([" "] * (columns - len(text_row)))
            grid.append(text_row)

            attr_row: list[dict[str, Any]] = []
            src_runs = raw_runs[row_idx] if row_idx < len(raw_runs) and isinstance(raw_runs[row_idx], list) else []
            for run in src_runs:
                if not isinstance(run, list) or len(run) != 2:
                    raise ValueError("handover attr run malformed")
                pidx, count = int(run[0]), int(run[1])
                if pidx < 0 or pidx >= len(palette) or count < 0:
                    raise ValueError("handover attr run out of bounds")
                attr_row.extend([palette[pidx]] * count)
                if len(attr_row) >= columns:
                    break
            if len(attr_row) > columns:
                attr_row = attr_row[:columns]
            elif len(attr_row) < columns:
                attr_row.extend([self._default_cell_attr] * (columns - len(attr_row)))
            attrs.append(attr_row)
            wrapped.append(bool(raw_wrapped[row_idx]) if row_idx < len(raw_wrapped) else False)
        return grid, attrs, wrapped

    def export_handover_state(self) -> dict[str, Any]:
        utf8_buf, utf8_flag = self._utf8_decoder.getstate()
        primary_encoded: dict[str, Any] | None = None
        if isinstance(self._primary_state, dict):
            primary_encoded = {
                "plane": self._encode_plane(
                    self._primary_state["grid"],
                    self._primary_state["attrs"],
                    self._primary_state["wrapped"],
                    self.columns,
                ),
                "cursor_row": int(self._primary_state.get("cursor_row", 0)),
                "cursor_col": int(self._primary_state.get("cursor_col", 0)),
                "cursor_visible": bool(self._primary_state.get("cursor_visible", True)),
            }
        return {
            "rows": self.rows,
            "columns": self.columns,
            "plane": self._encode_plane(self.grid, self.attrs, self.wrapped, self.columns),
            "cursor_row": self.cursor_row,
            "cursor_col": self.cursor_col,
            "cursor_visible": self.cursor_visible,
            "application_cursor_keys": self.application_cursor_keys,
            "bracketed_paste_mode": self.bracketed_paste_mode,
            "parser_state": self._state,
            "csi": list(self._csi),
            "osc": list(self._osc),
            "utf8_buf_hex": bytes(utf8_buf).hex(),
            "utf8_flag": int(utf8_flag),
            "title": self.title,
            "alternate_screen": self.alternate_screen,
            "scroll_top": self.scroll_top,
            "scroll_bottom": self.scroll_bottom,
            "current_attr": dict(self.current_attr),
            "current_link_id": self.current_link_id,
            "saved_cursor": dict(self._saved_cursor) if isinstance(self._saved_cursor, dict) else None,
            "links": dict(self.links),
            "primary_state": primary_encoded,
            "row_revision": self._row_revision,
            "row_revisions": list(self._row_revisions),
            "scrollback_path": str(self._scrollback_path) if self._scrollback_path is not None else None,
            "scrollback_budget_bytes": self._scrollback_budget_bytes,
            "scrollback_count": self._scrollback_count,
            "scrollback_disk_start": self._scrollback_disk_start,
            "scrollback_file_size": self._scrollback_file_size,
            "scrollback_disk_complete": self._scrollback_disk_complete,
            "scrollback_sparse_offsets": [[int(i), int(o)] for i, o in self._scrollback_sparse_offsets],
            "scrollback_tail": list(self._scrollback),
        }

    @classmethod
    def from_handover_state(
        cls,
        state: dict[str, Any],
        *,
        dry_run: bool = False,
    ) -> "VTScreen":
        if not isinstance(state, dict):
            raise ValueError("handover screen state must be an object")
        rows = max(1, min(int(state.get("rows") or 30), 200))
        columns = max(1, min(int(state.get("columns") or 120), 500))
        raw_sb_path = state.get("scrollback_path")
        sb_path = Path(str(raw_sb_path)) if (raw_sb_path and not dry_run) else None
        sb_budget = int(state.get("scrollback_budget_bytes") or SCROLLBACK_DISK_BUDGET_BYTES)
        screen = cls(
            rows=rows,
            columns=columns,
            scrollback_path=sb_path,
            scrollback_budget_bytes=sb_budget,
            adopt_scrollback=True,
        )
        grid, attrs, wrapped = screen._decode_plane(state.get("plane") or {}, rows, columns)
        screen.grid = grid
        screen.attrs = attrs
        screen.wrapped = wrapped
        screen.cursor_row = max(0, min(rows - 1, int(state.get("cursor_row") or 0)))
        screen.cursor_col = max(0, min(columns - 1, int(state.get("cursor_col") or 0)))
        screen.cursor_visible = bool(state.get("cursor_visible", True))
        screen.application_cursor_keys = bool(state.get("application_cursor_keys", False))
        screen.bracketed_paste_mode = bool(state.get("bracketed_paste_mode", False))
        screen._state = str(state.get("parser_state") or "normal")
        screen._csi = [str(ch) for ch in (state.get("csi") or [])[:cls.MAX_CSI_CHARS]]
        screen._osc = [str(ch) for ch in (state.get("osc") or [])[:cls.MAX_OSC_CHARS]]
        utf8_buf = bytes.fromhex(str(state.get("utf8_buf_hex") or ""))
        utf8_flag = int(state.get("utf8_flag") or 0)
        screen._utf8_decoder.setstate((utf8_buf, utf8_flag))
        title = state.get("title")
        screen.title = str(title) if isinstance(title, str) else None
        screen.alternate_screen = bool(state.get("alternate_screen", False))
        screen.scroll_top = max(0, min(rows - 1, int(state.get("scroll_top") or 0)))
        screen.scroll_bottom = max(screen.scroll_top, min(rows - 1, int(state.get("scroll_bottom", rows - 1))))
        raw_cur_attr = state.get("current_attr")
        if isinstance(raw_cur_attr, dict):
            screen.current_attr = {
                "fg": raw_cur_attr.get("fg", "default"),
                "bg": raw_cur_attr.get("bg", "default"),
                "bold": bool(raw_cur_attr.get("bold", False)),
                "italic": bool(raw_cur_attr.get("italic", False)),
                "underline": bool(raw_cur_attr.get("underline", False)),
                "inverse": bool(raw_cur_attr.get("inverse", False)),
                "link_id": raw_cur_attr.get("link_id", None),
            }
        screen.current_link_id = state.get("current_link_id")
        screen._active_attr_dict = None
        screen._interned_active_attr()
        saved_cursor = state.get("saved_cursor")
        screen._saved_cursor = dict(saved_cursor) if isinstance(saved_cursor, dict) else None
        raw_links = state.get("links")
        if isinstance(raw_links, dict):
            screen.links = {str(k): str(v) for k, v in raw_links.items()}
        raw_primary = state.get("primary_state")
        if isinstance(raw_primary, dict):
            p_grid, p_attrs, p_wrapped = screen._decode_plane(raw_primary.get("plane") or {}, rows, columns)
            screen._primary_state = {
                "grid": p_grid,
                "attrs": p_attrs,
                "wrapped": p_wrapped,
                "cursor_row": max(0, min(rows - 1, int(raw_primary.get("cursor_row") or 0))),
                "cursor_col": max(0, min(columns - 1, int(raw_primary.get("cursor_col") or 0))),
                "cursor_visible": bool(raw_primary.get("cursor_visible", True)),
            }
        screen._row_revision = max(1, int(state.get("row_revision") or 1))
        raw_revs = state.get("row_revisions")
        if isinstance(raw_revs, list) and len(raw_revs) == rows:
            screen._row_revisions = [int(v) for v in raw_revs]
        else:
            screen._row_revisions = [screen._row_revision for _ in range(rows)]
        screen._dirty = set(range(rows))

        screen._scrollback_count = max(0, int(state.get("scrollback_count") or 0))
        screen._scrollback_disk_start = max(0, int(state.get("scrollback_disk_start") or 0))
        screen._scrollback_file_size = max(0, int(state.get("scrollback_file_size") or 0))
        screen._scrollback_disk_complete = bool(state.get("scrollback_disk_complete", False))
        raw_offsets = state.get("scrollback_sparse_offsets") or []
        screen._scrollback_sparse_offsets = [
            (int(pair[0]), int(pair[1]))
            for pair in raw_offsets
            if isinstance(pair, (list, tuple)) and len(pair) == 2
        ]
        raw_tail = state.get("scrollback_tail") or []
        for row_item in raw_tail:
            if isinstance(row_item, list):
                screen._scrollback.append(row_item)
        if not dry_run and sb_path is not None and screen._scrollback_disk_complete:
            screen.reopen_scrollback_for_append()
        elif dry_run:
            screen._scrollback_fd = None
        return screen

    def _scroll_down(self, top: int, bottom: int, count: int) -> None:
        top = max(0, min(self.rows - 1, top))
        bottom = max(top, min(self.rows - 1, bottom))
        for _ in range(max(1, count)):
            del self.grid[bottom]
            del self.attrs[bottom]
            del self.wrapped[bottom]
            del self._row_revisions[bottom]
            self._row_revision += 1
            self.grid.insert(top, self._blank_text_row())
            self.attrs.insert(top, self._blank_attr_row())
            self.wrapped.insert(top, False)
            self._row_revisions.insert(top, self._row_revision)
        self._dirty.update(range(top, bottom + 1))

    def _handle_osc(self, payload: str) -> None:
        if payload.startswith(("0;", "2;")):
            title = payload.split(";", 1)[1]
            if len(title) <= self.MAX_TITLE_CHARS:
                self.title = title
        elif payload.startswith("8;"):
            parts = payload.split(";", 2)
            uri = parts[2] if len(parts) >= 3 else ""
            if uri and len(uri) <= self.MAX_LINK_URI_CHARS:
                link_id = "link-" + hashlib.sha256(uri.encode("utf-8")).hexdigest()[:12]
                if link_id not in self.links and len(self.links) >= self.MAX_LINK_MAPPINGS:
                    self.links.pop(next(iter(self.links)))
                self.links[link_id] = uri
                self.current_link_id = link_id
            else:
                self.current_link_id = None
            self._active_attr_dict = None

    def _reset(self, *, preserve_modes: bool = False) -> None:
        self.grid = [self._blank_text_row() for _ in range(self.rows)]
        self.attrs = [self._blank_attr_row() for _ in range(self.rows)]
        self.wrapped = [False for _ in range(self.rows)]
        self.cursor_row = 0
        self.cursor_col = 0
        self.cursor_visible = True
        if not preserve_modes:
            self.application_cursor_keys = False
            self.bracketed_paste_mode = False
        self.scroll_top = 0
        self.scroll_bottom = self.rows - 1
        self.current_attr = self._default_attr()
        self.current_link_id = None
        self._active_attr_dict = self._default_cell_attr
        self._touch_all()

    def _enter_alternate_screen(self) -> None:
        if self.alternate_screen:
            return
        self._primary_state = {
            "grid": [row[:] for row in self.grid],
            "attrs": [row[:] for row in self.attrs],
            "wrapped": self.wrapped[:],
            "cursor_row": self.cursor_row,
            "cursor_col": self.cursor_col,
            "cursor_visible": self.cursor_visible,
        }
        self._reset(preserve_modes=True)
        self.alternate_screen = True

    def _exit_alternate_screen(self) -> None:
        if not self.alternate_screen:
            return
        if self._primary_state:
            self.grid = [row[:] for row in self._primary_state["grid"]]
            self.attrs = [row[:] for row in self._primary_state["attrs"]]
            self.wrapped = self._primary_state["wrapped"][:]
            self.cursor_row = self._primary_state["cursor_row"]
            self.cursor_col = self._primary_state["cursor_col"]
            self.cursor_visible = self._primary_state["cursor_visible"]
        self.alternate_screen = False
        self._primary_state = None
        self._touch_all()

    def resize(self, rows: int, columns: int) -> None:
        old_text = self.text_rows()
        self.rows = max(1, min(int(rows or self.rows), 200))
        self.columns = max(1, min(int(columns or self.columns), 500))
        self.grid = [self._blank_text_row() for _ in range(self.rows)]
        self.attrs = [self._blank_attr_row() for _ in range(self.rows)]
        self.wrapped = [False for _ in range(self.rows)]
        tail = old_text[-self.rows:]
        for idx, text in enumerate(tail):
            for col, ch in enumerate(text[:self.columns]):
                self.grid[idx][col] = ch
        self.cursor_row = min(self.cursor_row, self.rows - 1)
        self.cursor_col = min(self.cursor_col, self.columns - 1)
        self.scroll_top = 0
        self.scroll_bottom = self.rows - 1
        self._dirty = set(range(self.rows))
        self._row_revision += 1
        rev = self._row_revision
        self._row_revisions = [rev for _ in range(self.rows)]


@dataclass
class PTYBrokerSession:
    session_id: str
    provider: str
    native_id: str
    project: str
    argv: list[str]
    env: dict[str, str]
    rows: int = 30
    columns: int = 120
    generation: int = 1
    raw_log_path: Path | None = None
    pid: int = 0
    slave_tty: str = ""
    started_at: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)
    _adopted: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        scrollback_path = None
        if self.raw_log_path is not None:
            scrollback_path = self.raw_log_path.with_name(
                self.raw_log_path.name + ".scrollback.jsonl"
            )
        self.screen = VTScreen(
            rows=self.rows,
            columns=self.columns,
            scrollback_path=scrollback_path if not self._adopted else None,
            adopt_scrollback=self._adopted,
        )
        self.screen_backend = create_terminal_screen_backend(self.screen)
        self.master_fd = -1
        self.process: subprocess.Popen | None = None
        self._child_returncode: int | None = None
        self.process_group_id = 0
        self._closed = False
        self._quiesce_event = threading.Event()
        self._quiesce_pipe_r = -1
        self._quiesce_pipe_w = -1
        self._lock = threading.RLock()
        # A submitted paste is a two-step transaction: render the paste, then
        # send Enter. Keep other input out of that boundary while still letting
        # the reader thread update the virtual terminal between the two writes.
        self._input_transaction_lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        # Guards the master_fd check-close-null so the two close sites (the
        # read loop's finally and the terminate/signal path) cannot both close
        # the same descriptor. Without it, one thread could close the fd and,
        # before nulling it, another thread reads it as still-open and closes
        # it a second time — closing an unrelated descriptor if the number was
        # already reused by a new open. A dedicated lock, not self._lock, so a
        # close never contends with the RLock the read/write paths hold.
        self._fd_lock = threading.Lock()
        self._raw = bytearray()
        self._raw_offset = 0
        # Changes on every PTY input, before the child has time to repaint.
        # Folding this into the snapshot nonce closes the local-Enter race
        # where the rendered approval still looks current for a few ms.
        self._input_epoch = 0
        self._type_mode_epoch = ""
        self._type_mode_device_id = ""
        self._type_mode_last_sequence = 0
        self._type_mode_receipts: dict[int, tuple[str, dict]] = {}
        self._feed_marks: deque[tuple[int, float]] = deque(maxlen=4096)
        self._terminal_protocol_tail = b""
        self._focus_reporting_enabled = False
        self._reader_thread: threading.Thread | None = None
        self._reader_finished = threading.Event()
        self._capture_finalize_lock = threading.Lock()
        self._capture_finalized = False
        # Installed by the manager; invoked after each ingest so subscribers
        # learn about output at write time instead of polling raw_tail.
        self.on_output = None
        # Installed by the manager. A naturally-ended child must relinquish
        # every session id and TTY index just as an explicit terminate does.
        self.on_exit = None

    def start(self) -> None:
        master_fd, slave_fd = pty.openpty()
        self.master_fd = master_fd
        try:
            self.slave_tty = os.ttyname(slave_fd)
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", self.rows, self.columns, 0, 0))

            def _attach_controlling_tty() -> None:
                try:
                    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                except OSError:
                    pass

            self.process = subprocess.Popen(
                self.argv,
                cwd=self.project,
                env=self.env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                start_new_session=True,
                preexec_fn=_attach_controlling_tty,
                close_fds=True,
            )
            self.pid = int(self.process.pid)
            # start_new_session makes the child the leader of its own process
            # group. Keep that identity even after the leader exits so final
            # termination proof can also account for surviving descendants.
            self.process_group_id = self.pid
            os.set_blocking(self.master_fd, False)
            self._open_quiesce_pipe()
            self._reader_thread = threading.Thread(
                target=self._read_loop,
                name=f"pairling-pty-{self.session_id}",
                daemon=True,
            )
            self._reader_thread.start()
        except BaseException:
            self.terminate(signal.SIGTERM)
            raise
        finally:
            try:
                os.close(slave_fd)
            except OSError:
                pass

    def _open_quiesce_pipe(self) -> None:
        self._close_quiesce_pipe()
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        os.set_blocking(write_fd, False)
        self._quiesce_pipe_r = read_fd
        self._quiesce_pipe_w = write_fd

    def _close_quiesce_pipe(self) -> None:
        for attr in ("_quiesce_pipe_r", "_quiesce_pipe_w"):
            fd = getattr(self, attr, -1)
            setattr(self, attr, -1)
            if isinstance(fd, int) and fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _poll_child(self) -> int | None:
        if self.process is not None:
            code = self.process.poll()
            if code is not None:
                self._child_returncode = int(code)
            return code
        if self._child_returncode is not None:
            return self._child_returncode
        if self.pid <= 0:
            return -1
        try:
            waited_pid, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            try:
                os.kill(self.pid, 0)
                return None
            except ProcessLookupError:
                self._child_returncode = -1
                return -1
            except PermissionError:
                return None
            except OSError:
                return None
        if waited_pid == 0:
            return None
        if hasattr(os, "waitstatus_to_exitcode"):
            self._child_returncode = int(os.waitstatus_to_exitcode(status))
        else:
            self._child_returncode = 0
        return self._child_returncode

    def _wait_child(self, timeout: float) -> int | None:
        if self.process is not None:
            code = self.process.wait(timeout=timeout)
            self._child_returncode = int(code)
            return code
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            code = self._poll_child()
            if code is not None:
                return code
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(self.argv, timeout)
            time.sleep(0.01)

    def is_alive(self) -> bool:
        if self.process is None and not self._adopted:
            return False
        return self._poll_child() is None

    def ownership_liveness(self) -> str:
        state, _error = self._process_group_liveness()
        return state

    def _close_master_fd(self) -> None:
        """Close the PTY master exactly once, atomically. The read loop's
        finally and the terminate/signal path both end a session and both must
        release the master; this serializes the check-close-null so they never
        close the same descriptor twice (which, after fd-number reuse, would
        close an unrelated open file)."""
        with self._fd_lock:
            fd = self.master_fd
            if fd < 0:
                return
            self.master_fd = -1
        try:
            os.close(fd)
        except OSError:
            pass

    def close(self) -> None:
        self.terminate(signal.SIGTERM)

    def _process_group_liveness(self) -> tuple[str, str | None]:
        """Return alive, gone, or unknown for the child and its process group."""
        child_state = "unknown"
        if self.process is None and not self._adopted:
            child_state = "gone"
        else:
            try:
                child_state = "alive" if self._poll_child() is None else "gone"
            except Exception:
                child_state = "unknown"

        pgid = int(self.process_group_id or self.pid or 0)
        if pgid <= 0:
            return child_state, None
        try:
            os.killpg(pgid, 0)
            return "alive", None
        except ProcessLookupError:
            if child_state == "alive":
                return "unknown", "child is alive but its process group was not found"
            return "gone", None
        except PermissionError as exc:
            if child_state == "alive":
                return "alive", None
            return "unknown", f"{type(exc).__name__}: {exc}"
        except OSError as exc:
            if child_state == "alive":
                return "alive", None
            return "unknown", f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _signal_process_group(pgid: int, sig: int) -> tuple[bool, bool, str | None]:
        """Return sent, mutation-may-have-happened, and an error string."""
        try:
            os.killpg(pgid, sig)
            return True, True, None
        except ProcessLookupError:
            return False, False, None
        except PermissionError as exc:
            return False, False, f"{type(exc).__name__}: {exc}"
        except OSError as exc:
            # An interrupted or unusual kernel failure does not prove that the
            # group observed no signal. Reconcile before deciding finality.
            return False, True, f"{type(exc).__name__}: {exc}"

    def _finalize_capture(self) -> None:
        with self._capture_finalize_lock:
            if self._capture_finalized:
                return
            self._capture_finalized = True
        self.screen.close_scrollback(remove=True)
        dropped = truncate_capture_tail(
            self.raw_log_path,
            tail_bytes=CAPTURE_TAIL_BYTES,
        )
        if dropped:
            print(
                f"pairling pty broker pruned {dropped} bytes from "
                f"{getattr(self.raw_log_path, 'name', self.raw_log_path)}",
                file=sys.stderr,
                flush=True,
            )

    def _finalize_confirmed_termination(self) -> None:
        self._closed = True
        self._close_master_fd()
        with self._condition:
            self._condition.notify_all()
        if self._reader_thread is None:
            self._finalize_capture()
            self._reader_finished.set()
        else:
            # The read loop closes its log handle before it truncates the tail.
            # Waiting here keeps an explicit terminate response aligned with
            # that durable cleanup without ever truncating an open log.
            self._reader_finished.wait(timeout=1.0)

    def terminate(self, sig: int = signal.SIGTERM, wait_timeout: float = 2.0) -> dict:
        pgid = int(self.process_group_id or self.pid or 0)
        signal_name = signal.Signals(sig).name
        errors: list[str] = []
        mutation_may_have_happened = False
        signal_sent = False

        initial_state, initial_error = self._process_group_liveness()
        if initial_error:
            errors.append(initial_error)
        if initial_state != "gone" and pgid > 0:
            sent, mutation_possible, send_error = self._signal_process_group(pgid, sig)
            signal_sent = sent
            mutation_may_have_happened = mutation_possible
            if send_error:
                errors.append(send_error)

        if signal_sent and (self.process is not None or self._adopted):
            try:
                self._wait_child(timeout=wait_timeout if sig == signal.SIGTERM else 1.0)
            except subprocess.TimeoutExpired:
                pass
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

        state, state_error = self._process_group_liveness()
        if state_error:
            errors.append(state_error)

        # SIGTERM may reap the group immediately, or it may leave the leader or
        # a descendant alive. Escalate only while liveness is positively known.
        if sig == signal.SIGTERM and state == "alive" and pgid > 0:
            sent, mutation_possible, kill_error = self._signal_process_group(pgid, signal.SIGKILL)
            mutation_may_have_happened = mutation_may_have_happened or mutation_possible
            if kill_error:
                errors.append(kill_error)
            if sent and (self.process is not None or self._adopted):
                try:
                    self._wait_child(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                except Exception as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
            state, state_error = self._process_group_liveness()
            if state_error:
                errors.append(state_error)

        error = "; ".join(dict.fromkeys(errors)) or None
        if state == "gone":
            self._finalize_confirmed_termination()
            return {
                "ok": True,
                "applied": bool(mutation_may_have_happened),
                "termination_confirmed": True,
                "outcome_indeterminate": False,
                "mutation_may_have_happened": mutation_may_have_happened,
                "alive": False,
                "pid": self.pid,
                "process_group_id": pgid or None,
                "signal": signal_name,
                "error": error,
            }

        outcome_indeterminate = state == "unknown" or mutation_may_have_happened
        return {
            "ok": False,
            "applied": None if outcome_indeterminate else False,
            "termination_confirmed": False,
            "outcome_indeterminate": outcome_indeterminate,
            "mutation_may_have_happened": mutation_may_have_happened,
            "alive": True if state == "alive" else None,
            "pid": self.pid,
            "process_group_id": pgid or None,
            "signal": signal_name,
            "error": error or "process-group termination was not confirmed",
            "reason": "termination_outcome_unknown" if outcome_indeterminate else "termination_failed",
            "error_code": "termination_outcome_unknown" if outcome_indeterminate else "termination_failed",
            "status": 502,
        }

    def snapshot(self, public_session_id: str | None = None) -> dict:
        with self._lock:
            return self._snapshot_locked(public_session_id or self.session_id)

    def _snapshot_locked(self, public_session_id: str, *, generation: int | None = None) -> dict:
        gen = self.generation if generation is None else int(generation)
        pair_ctx = getattr(self, "_pair_render_context", None)
        if pair_ctx is not None and hasattr(self.screen, "snapshot_from_rows"):
            rows, pending_input, pending_computed = pair_ctx
            snapshot = self.screen.snapshot_from_rows(
                public_session_id,
                gen,
                rows,
                pending_input=pending_input,
                pending_computed=pending_computed,
            )
        else:
            snapshot = self.screen.snapshot(
                public_session_id,
                gen,
            )
        snapshot["nonce"] = hashlib.sha256(json.dumps({
            "screen_hash": snapshot.get("screen_hash"),
            "generation": snapshot.get("generation"),
            "input_epoch": self._input_epoch,
            "session_id": public_session_id,
        }, sort_keys=True).encode()).hexdigest()
        return snapshot

    def snapshot_v2(self):
        with self._lock:
            return self.screen_backend.snapshot()

    def snapshot_v2_bundle(
        self,
        window_start: int | None = None,
        window_size: int | None = None,
    ) -> tuple[Any, list[list[dict]] | None, int, int, int | None, int]:
        """Capture the screen, optional history, and input epoch atomically."""
        with self._lock:
            state = self.screen_backend.snapshot()
            rows = None
            actual_start = None
            if window_start is not None and window_size is not None:
                actual_start = self.screen.scrollback_window_start(int(window_start))
                rows = self.screen.scrollback_window(actual_start, int(window_size))
            return (
                state,
                rows,
                self.screen.scrollback_total,
                self.screen.scrollback_retained_start,
                actual_start,
                self._input_epoch,
            )

    def _snapshot_from_text_rows_locked(
        self,
        public_session_id: str,
        rows: list[str],
        *,
        generation: int | None = None,
        pending_input: dict | None = None,
        pending_computed: bool = False,
    ) -> dict:
        gen = self.generation if generation is None else int(generation)
        if hasattr(self.screen, "snapshot_from_rows"):
            snapshot = self.screen.snapshot_from_rows(
                public_session_id,
                gen,
                rows,
                pending_input=pending_input,
                pending_computed=pending_computed,
            )
        else:
            snapshot = self.screen.snapshot(public_session_id, gen)
        snapshot["nonce"] = hashlib.sha256(json.dumps({
            "screen_hash": snapshot.get("screen_hash"),
            "generation": snapshot.get("generation"),
            "input_epoch": self._input_epoch,
            "session_id": public_session_id,
        }, sort_keys=True).encode()).hexdigest()
        return snapshot

    def snapshot_pair(self, public_session_id: str | None = None) -> dict:
        """Capture v1 and v2 from one lock-held terminal generation."""
        public_session_id = public_session_id or self.session_id
        with self._lock:
            v2_state = self.screen_backend.snapshot()
            cached_fn = getattr(self.screen_backend, "cached_text_rows", None)
            text_rows = cached_fn() if callable(cached_fn) else None
            if text_rows is None:
                text_rows = self.screen.text_rows()
            pending_computed = (
                isinstance(getattr(v2_state, "pending_input_detection", None), dict)
                and v2_state.pending_input_detection.get("status") == "ran"
            )
            self._pair_render_context = (text_rows, v2_state.pending_input, pending_computed)
            try:
                v1 = self._snapshot_locked(
                    public_session_id,
                    generation=v2_state.generation,
                )
                v2 = terminal_surface_v2_payload_from_state(
                    public_session_id,
                    v2_state,
                    scrollback_total=self.screen.scrollback_total,
                    scrollback_retained_start=self.screen.scrollback_retained_start,
                    input_epoch=self._input_epoch,
                )
                # Keep the control proof in the broker's internal hash domain and
                # native generation, even when the public id happens to match it.
                if public_session_id == self.session_id and int(v2_state.generation) == int(self.generation):
                    internal_v1 = v1
                else:
                    internal_v1 = self._snapshot_locked(self.session_id)
            finally:
                self._pair_render_context = None
            control_proof = {
                "session_id": self.session_id,
                "screen_hash": internal_v1.get("screen_hash"),
                "nonce": internal_v1.get("nonce"),
                "generation": internal_v1.get("generation"),
            }
            return {"v1": v1, "v2": v2, "control_proof": control_proof}

    def dirty_delta_v2(self, since_generation: int):
        with self._lock:
            return self.screen_backend.dirty_delta(since_generation=since_generation)

    def dirty_delta_v2_bundle(self, since_generation: int) -> tuple[Any, int, int, int]:
        with self._lock:
            return (
                self.screen_backend.dirty_delta(since_generation=since_generation),
                self.screen.scrollback_total,
                self.screen.scrollback_retained_start,
                self._input_epoch,
            )

    def scrollback_slice(self, window_start: int, window_size: int) -> tuple[list[list[dict]], int]:
        with self._lock:
            return (
                self.screen.scrollback_window(window_start, window_size),
                self.screen.scrollback_total,
            )

    def scrollback_total(self) -> int:
        with self._lock:
            return self.screen.scrollback_total

    def _ingest_output(self, data: bytes) -> None:
        arrived_at = time.time()
        with self._condition:
            self._raw_offset += len(data)
            self._raw.extend(data)
            if len(self._raw) > 2_000_000:
                del self._raw[:1_000_000]
            # (end offset, arrival time) marks let raw_tail report when the
            # oldest unserved byte actually arrived, which is the honest start
            # of the delivery-latency clock.
            self._feed_marks.append((self._raw_offset, arrived_at))
            feed_bytes_fn = getattr(self.screen_backend, "feed_bytes", None)
            if callable(feed_bytes_fn):
                feed_bytes_fn(data, raw_offset=self._raw_offset)
            else:
                self.screen_backend.feed(data, raw_offset=self._raw_offset)
            self.generation = self.screen_backend.generation
            self.last_activity = time.time()
            offset_after = self._raw_offset
            self._condition.notify_all()
        hook = self.on_output
        if hook is not None:
            try:
                hook(self.session_id, offset_after, arrived_at, data)
            except TypeError:
                try: hook(self.session_id, offset_after, arrived_at)
                except Exception: pass  # allow-swallow: observer hook must not kill PTY reader
            except Exception: pass  # allow-swallow: observer hook must not kill PTY reader

    def _terminal_protocol_responses_for_output(self, data: bytes) -> bytes:
        """Model this headless terminal as focused when reporting is enabled."""
        sequences = (
            (_FOCUS_REPORTING_ENABLE, True),
            (_FOCUS_REPORTING_DISABLE, False),
        )
        combined = self._terminal_protocol_tail + bytes(data)
        responses = bytearray()
        position = 0
        while position < len(combined):
            matches = [
                (index, sequence, enabled)
                for sequence, enabled in sequences
                if (index := combined.find(sequence, position)) >= 0
            ]
            if not matches:
                break
            index, sequence, enabled = min(matches, key=lambda match: match[0])
            if enabled and not self._focus_reporting_enabled:
                responses.extend(_FOCUS_IN)
            self._focus_reporting_enabled = enabled
            position = index + len(sequence)

        tail = b""
        max_prefix = max(len(sequence) for sequence, _enabled in sequences) - 1
        for length in range(min(len(combined), max_prefix), 0, -1):
            candidate = combined[-length:]
            if any(sequence.startswith(candidate) for sequence, _enabled in sequences):
                tail = candidate
                break
        self._terminal_protocol_tail = tail
        return bytes(responses)

    def _write_terminal_protocol_responses(self, responses: bytes) -> None:
        if not responses:
            return
        try:
            with self._input_transaction_lock:
                with self._lock:
                    self._write_master_locked(responses, count_input=False)
        except PTYWriteError:
            # A focus transition racing process exit is ordinary EOF behavior.
            pass

    def raw_offset(self) -> int:
        with self._lock:
            return int(self._raw_offset)

    def raw_tail(self, since: int = 0) -> tuple[bytes, int, int, bool, int, float | None]:
        # Offsets are stream-absolute (total bytes ever produced), not
        # ring-relative: a ring trim must surface as an explicit gap for a
        # lagging consumer, never as a silent skip or a spurious reset.
        with self._lock:
            total = self._raw_offset
            earliest = total - len(self._raw)
            since_abs = max(0, int(since or 0))
            reset = since_abs > total
            if reset:
                start_abs = earliest
                gap = 0
            else:
                start_abs = max(since_abs, earliest)
                gap = start_abs - since_abs
            feed_at = None
            if start_abs < total:
                for end_offset, arrived_at in self._feed_marks:
                    if end_offset > start_abs:
                        feed_at = arrived_at
                        break
            return bytes(self._raw[start_abs - earliest:]), total, total, reset, gap, feed_at

    def _write_master_locked(self, data: bytes, *, count_input: bool) -> int:
        if self.master_fd < 0:
            raise PTYWriteError(
                "session is not started",
                bytes_written=0,
                total_bytes=len(data),
            )
        if count_input:
            self._input_epoch += 1
            backend = getattr(self, "screen_backend", None)
            note_input_epoch = getattr(backend, "note_input_epoch", None)
            if callable(note_input_epoch):
                self.generation = int(note_input_epoch(self._input_epoch))
        # The master fd is non-blocking; a type-mode burst (or a large paste)
        # can hit EAGAIN when the slave side is momentarily full. Scale the
        # bounded backpressure budget with payload size so large pastes drain
        # cleanly over kernel PTY buffers instead of timing out mid-write.
        view = memoryview(data)
        total_written = 0
        write_budget = max(1.0, min(10.0, 1.0 + len(data) / 32768.0))
        deadline = time.time() + write_budget
        while view:
            try:
                written = os.write(self.master_fd, view)
                if written <= 0:
                    raise OSError("PTY write returned zero bytes")
                total_written += written
                view = view[written:]
            except BlockingIOError as exc:
                if time.time() >= deadline:
                    raise PTYWriteError(
                        f"{type(exc).__name__}: {exc}",
                        bytes_written=total_written,
                        total_bytes=len(data),
                    ) from exc
                try:
                    with selectors.DefaultSelector() as sel:
                        sel.register(self.master_fd, selectors.EVENT_WRITE)
                        sel.select(0.02)
                except Exception as select_exc:
                    raise PTYWriteError(
                        f"{type(select_exc).__name__}: {select_exc}",
                        bytes_written=total_written,
                        total_bytes=len(data),
                    ) from select_exc
            except PTYWriteError:
                raise
            except Exception as exc:
                raise PTYWriteError(
                    f"{type(exc).__name__}: {exc}",
                    bytes_written=total_written,
                    total_bytes=len(data),
                ) from exc
        self.last_activity = time.time()
        return total_written

    def _write_locked(self, data: bytes) -> int:
        return self._write_master_locked(data, count_input=True)

    def write(self, data: bytes) -> None:
        # Serialize every PTY input with proofed controls. A local attached
        # terminal must not slip a key between a permission screen check and
        # Pairling's Enter/Escape write.
        with self._input_transaction_lock:
            with self._lock:
                self._write_locked(data)

    def _write_control_bytes(self, data: bytes, action: dict) -> dict:
        if action.get("require_screen_proof") is not True:
            return {
                "ok": False,
                "reason": "screen_proof_missing",
                "status": 409,
                "pty_written": False,
            }

        expected_hash = str(action.get("expected_screen_hash") or "")
        expected_nonce = str(action.get("expected_nonce") or "")
        raw_generation = action.get("expected_generation")
        if (
            not expected_hash
            or not expected_nonce
            or type(raw_generation) is not int
        ):
            return {
                "ok": False,
                "reason": "screen_proof_missing",
                "status": 409,
                "pty_written": False,
            }
        expected_generation = raw_generation

        with self._input_transaction_lock:
            with self._lock:
                current = self._snapshot_locked(self.session_id)
                if (
                    str(current.get("screen_hash") or "") != expected_hash
                    or str(current.get("nonce") or "") != expected_nonce
                    or int(current.get("generation") or 0) != expected_generation
                ):
                    return {
                        "ok": False,
                        "reason": "stale_screen",
                        "error_code": "stale_screen",
                        "status": 409,
                        "pty_written": False,
                        "screen_hash": current.get("screen_hash"),
                        "nonce": current.get("nonce"),
                        "generation": current.get("generation"),
                    }
                try:
                    bytes_written = self._write_locked(data)
                except PTYWriteError as exc:
                    return _pty_write_failure_result(exc)
                return {
                    "ok": True,
                    "pty_written": True,
                    "bytes_written": bytes_written,
                    "bytes_expected": len(data),
                    "write_outcome": "complete",
                    "screen_proof_verified": True,
                    "screen_hash": current.get("screen_hash"),
                    "nonce": current.get("nonce"),
                    "generation": current.get("generation"),
                }

    def interrupt(self) -> dict:
        """Interrupt one turn without terminating the owned provider session.

        OMP's TUI advertises Escape as its turn-cancel action; Ctrl+C exits the
        process. Other broker-backed terminal providers retain Ctrl+C.
        """
        data = b"\x1b" if self.provider == "omp" else b"\x03"
        with self._input_transaction_lock:
            with self._lock:
                try:
                    bytes_written = self._write_locked(data)
                except PTYWriteError as exc:
                    return _pty_write_failure_result(exc)
                return {
                    "ok": True,
                    "pty_written": True,
                    "bytes_written": bytes_written,
                    "bytes_expected": len(data),
                    "write_outcome": "complete",
                    "interrupt_key": (
                        "escape" if self.provider == "omp" else "ctrl_c"
                    ),
                }

    def control(self, action: dict) -> dict:
        kind = action.get("type")
        if kind == "input_mode_enter":
            epoch = str(action.get("input_epoch") or "").strip()
            device_id = str(action.get("device_id") or "").strip()
            proof = action.get("control_proof")
            if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", epoch):
                return {"ok": False, "reason": "bad_input_epoch"}
            if not device_id:
                return {"ok": False, "reason": "device_id_required"}
            if not isinstance(proof, dict):
                return {"ok": False, "reason": "screen_proof_missing"}
            proof_generation = proof.get("generation")
            if (
                str(proof.get("session_id") or "") != self.session_id
                or not str(proof.get("screen_hash") or "")
                or not str(proof.get("nonce") or "")
                or type(proof_generation) is not int
            ):
                return {"ok": False, "reason": "screen_proof_missing"}
            with self._input_transaction_lock:
                with self._lock:
                    current = self._snapshot_locked(self.session_id)
                    if (
                        str(current.get("screen_hash") or "") != proof["screen_hash"]
                        or str(current.get("nonce") or "") != proof["nonce"]
                        or int(current.get("generation") or 0) != proof_generation
                    ):
                        return {
                            "ok": False,
                            "reason": "stale_screen",
                            "status": 409,
                            "screen_hash": current.get("screen_hash"),
                            "nonce": current.get("nonce"),
                            "generation": current.get("generation"),
                        }
                    if epoch == self._type_mode_epoch and device_id != self._type_mode_device_id:
                        return {"ok": False, "reason": "type_mode_identity_changed"}
                    if epoch != self._type_mode_epoch:
                        self._type_mode_epoch = epoch
                        self._type_mode_device_id = device_id
                        self._type_mode_last_sequence = 0
                        self._type_mode_receipts.clear()
                    return {
                        "ok": True,
                        "input_epoch": self._type_mode_epoch,
                        "next_sequence": self._type_mode_last_sequence + 1,
                        "generation": int(self.generation),
                        "screen_proof_verified": True,
                    }
        if kind == "input_mode_status":
            device_id = str(action.get("device_id") or "").strip()
            with self._lock:
                if not self._type_mode_epoch:
                    return {"ok": False, "reason": "type_mode_not_active"}
                if not device_id or device_id != self._type_mode_device_id:
                    return {"ok": False, "reason": "type_mode_identity_changed"}
                return {
                    "ok": True,
                    "input_epoch": self._type_mode_epoch,
                    "next_sequence": self._type_mode_last_sequence + 1,
                    "generation": int(self.generation),
                }
        if kind == "input_mode_exit":
            epoch = str(action.get("input_epoch") or "").strip()
            device_id = str(action.get("device_id") or "").strip()
            with self._lock:
                if (
                    epoch != self._type_mode_epoch
                    or not device_id
                    or device_id != self._type_mode_device_id
                ):
                    return {"ok": False, "reason": "type_mode_identity_changed"}
                self._type_mode_epoch = ""
                self._type_mode_device_id = ""
                self._type_mode_last_sequence = 0
                self._type_mode_receipts.clear()
                return {"ok": True}
        if kind == "key":
            key = action.get("key")
            mapping = {
                "enter": b"\r",
                "escape": b"\x1b",
                "up": b"\x1b[A",
                "down": b"\x1b[B",
                "left": b"\x1b[D",
                "right": b"\x1b[C",
                "tab": b"\t",
                "shift_tab": b"\x1b[Z",
                "ctrl_c": b"\x03",
                "ctrl_d": b"\x04",
                "ctrl_u": b"\x15",
                "ctrl_z": b"\x1a",
                "ctrl_l": b"\x0c",
                "ctrl_r": b"\x12",
                "backspace": b"\x7f",
            }
            data = mapping.get(str(key))
            if data is None:
                return {"ok": False, "reason": "unsupported key"}
            return self._write_control_bytes(data, action)
        if kind == "choice":
            choice_id = str(action.get("choice_id") or "")
            if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", choice_id):
                return {"ok": False, "reason": "bad choice_id"}
            return self._write_control_bytes(choice_id.encode() + b"\r", action)
        if kind == "text":
            text = str(action.get("text") or "")
            if action.get("mode") != "submit" or "\n" in text:
                return {"ok": False, "reason": "unsupported text mode"}
            return self._write_control_bytes(text.encode() + b"\r", action)
        if kind == "input":
            # The exact displayed-screen proof is consumed once when the
            # broker creates the type-mode lease. Streamed bytes are then
            # authorized only by that device-bound lease plus the exact epoch
            # and monotonic idempotency sequence; frame generations are not
            # an independent or stale-window authority.
            try:
                data = base64.b64decode(str(action.get("b64") or ""), validate=True)
            except Exception:
                return {"ok": False, "reason": "bad_input_encoding"}
            if not data or len(data) > 1024:
                return {"ok": False, "reason": "input_size", "generation": int(self.generation)}
            input_epoch = str(action.get("input_epoch") or "").strip()
            device_id = str(action.get("device_id") or "").strip()
            input_sequence = action.get("input_sequence")
            expected_generation = action.get("expected_generation")
            if (
                not isinstance(expected_generation, int)
                or isinstance(expected_generation, bool)
            ):
                return {"ok": False, "reason": "bad_generation"}
            if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", input_epoch):
                return {"ok": False, "reason": "bad_input_epoch"}
            if (
                not isinstance(input_sequence, int)
                or isinstance(input_sequence, bool)
                or input_sequence < 1
            ):
                return {"ok": False, "reason": "bad_input_sequence"}
            input_hash = hashlib.sha256(data).hexdigest()
            # Decode first, then keep the generation decision and write inside
            # one lock. Output cannot replace the frame after validation but
            # before these bytes reach the PTY.
            with self._input_transaction_lock:
                with self._lock:
                    current = int(self.generation)
                    if (
                        input_epoch != self._type_mode_epoch
                        or not device_id
                        or device_id != self._type_mode_device_id
                    ):
                        return {
                            "ok": False,
                            "reason": "input_epoch_changed",
                            "generation": current,
                            "next_sequence": self._type_mode_last_sequence + 1,
                        }
                    cached = self._type_mode_receipts.get(input_sequence)
                    if cached is not None:
                        cached_hash, cached_result = cached
                        if cached_hash != input_hash:
                            return {
                                "ok": False,
                                "reason": "input_sequence_conflict",
                                "generation": current,
                                "next_sequence": self._type_mode_last_sequence + 1,
                            }
                        replay = dict(cached_result)
                        replay["deduped"] = True
                        return replay
                    if input_sequence <= self._type_mode_last_sequence:
                        return {
                            "ok": False,
                            "reason": "input_sequence_already_finished",
                            "generation": current,
                            "next_sequence": self._type_mode_last_sequence + 1,
                        }
                    if input_sequence != self._type_mode_last_sequence + 1:
                        return {
                            "ok": False,
                            "reason": "input_sequence_gap",
                            "generation": current,
                            "next_sequence": self._type_mode_last_sequence + 1,
                        }
                    if (
                        expected_generation < 0
                        or expected_generation > current
                        or current - expected_generation > TYPE_MODE_MAX_GENERATION_DRIFT
                    ):
                        return {
                            "ok": False,
                            "reason": "stale_generation",
                            "generation": current,
                            "input_epoch": input_epoch,
                            "input_sequence": input_sequence,
                            "next_sequence": self._type_mode_last_sequence + 1,
                        }
                    try:
                        bytes_written = self._write_locked(data)
                    except PTYWriteError as exc:
                        result = _pty_write_failure_result(exc)
                        result["generation"] = int(self.generation)
                        result["input_epoch"] = input_epoch
                        result["input_sequence"] = input_sequence
                        result["next_sequence"] = input_sequence + 1
                        self._type_mode_last_sequence = input_sequence
                        self._type_mode_receipts[input_sequence] = (input_hash, result)
                        return result
                    result = {
                        "ok": True,
                        "generation": int(self.generation),
                        "pty_written": True,
                        "bytes_written": bytes_written,
                        "bytes_expected": len(data),
                        "write_outcome": "complete",
                        "input_epoch": input_epoch,
                        "input_sequence": input_sequence,
                        "next_sequence": input_sequence + 1,
                    }
                    self._type_mode_last_sequence = input_sequence
                    self._type_mode_receipts[input_sequence] = (input_hash, result)
                    if len(self._type_mode_receipts) > 256:
                        cutoff = self._type_mode_last_sequence - 256
                        self._type_mode_receipts = {
                            sequence: receipt
                            for sequence, receipt in self._type_mode_receipts.items()
                            if sequence > cutoff
                        }
                    return result
        return {"ok": False, "reason": "unsupported action"}

    @staticmethod
    def _compact_render_text(value: str) -> str:
        return re.sub(r"\s+", "", value)

    def _pasted_text_is_rendered_locked(
        self,
        text: str,
        *,
        after_generation: int,
        before_rendered: str,
    ) -> bool:
        compact = self._compact_render_text(text)
        if not compact:
            return False
        needle = compact[-64:]
        if int(self.generation) <= after_generation:
            return False
        rows = self.screen.text_rows()
        if not rows:
            return False
        rendered = self._compact_render_text("\n".join(rows))
        cursor_row = getattr(self.screen, "cursor_row", None)
        cursor_col = getattr(self.screen, "cursor_col", None)
        columns = getattr(self.screen, "columns", None)
        cursor_valid = (
            isinstance(cursor_row, int)
            and not isinstance(cursor_row, bool)
            and isinstance(cursor_col, int)
            and not isinstance(cursor_col, bool)
            and isinstance(columns, int)
            and not isinstance(columns, bool)
            and 0 <= cursor_row < len(rows)
            and 0 <= cursor_col <= columns
            and columns > 0
        )
        composer = ""
        if cursor_valid:
            needle_rows = max(1, (len(needle) + columns - 1) // columns)
            composer_rows = max(8, needle_rows + 2)
            composer_start = max(0, cursor_row - composer_rows + 1)
            composer_lines = rows[composer_start:cursor_row]
            composer_lines.append(rows[cursor_row][:cursor_col])
            composer = self._compact_render_text("\n".join(composer_lines))
        if (
            composer.endswith(needle)
            and rendered.count(needle) > before_rendered.count(needle)
        ):
            return True
        # Full-screen TUI composers (Ink/BubbleTea/agy) often park or hide the
        # VT100 hardware cursor at (0, 0) or on a bottom status bar after
        # rendering a paste chip. Match newly rendered paste chips against the
        # full visible screen so cursor placement never masks them.
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        expected_char_lengths = {
            len(text),
            len(text.strip()),
            len(normalized),
            len(normalized.strip()),
            len(text.encode("utf-8")),
            len(normalized.encode("utf-8")),
        }
        for match in re.finditer(
            r"\[PastedContent(\d+)chars?\]",
            rendered,
        ):
            chip = match.group(0)
            if (
                int(match.group(1)) in expected_char_lengths
                and rendered.count(chip) > before_rendered.count(chip)
            ):
                return True
        raw_newlines = normalized.count("\n")
        trimmed_newlines = normalized.rstrip("\n").count("\n")
        stripped_newlines = normalized.strip("\n").count("\n")
        expected_line_counts = {
            count
            for count in (
                raw_newlines,
                trimmed_newlines,
                stripped_newlines,
            )
            if count >= 1
        }
        if not expected_line_counts:
            return False
        for match in re.finditer(
            r"\[Pastedtext#\d+\+(\d+)lines?\]",
            rendered,
        ):
            chip = match.group(0)
            if (
                int(match.group(1)) in expected_line_counts
                and rendered.count(chip) > before_rendered.count(chip)
            ):
                return True
        return False

    def _wait_for_pasted_text(
        self,
        text: str,
        *,
        after_generation: int,
        before_rendered: str,
    ) -> bool:
        timeout = _PASTE_RENDER_TIMEOUT_SECONDS
        if len(text) > 16_384:
            timeout = min(8.0, _PASTE_RENDER_TIMEOUT_SECONDS + len(text) / 32768.0)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if self._pasted_text_is_rendered_locked(
                    text,
                    after_generation=after_generation,
                    before_rendered=before_rendered,
                ):
                    return True
            time.sleep(0.02)
        return False

    def send_text(self, text: str) -> dict:
        text, err = sanitize_terminal_text_input(
            str(text or ""),
            allow_newline=True,
            max_chars=TERMINAL_TEXT_MAX_CHARS,
        )
        if err:
            return {"ok": False, "reason": err["code"], "message": err["message"], "status": err["status"]}
        is_slash = _is_direct_slash_invocation_text(text)
        if is_slash:
            data = text.encode() + b"\r"
            with self._input_transaction_lock:
                with self._lock:
                    try:
                        bytes_written = self._write_locked(data)
                    except PTYWriteError as exc:
                        return _pty_write_failure_result(exc)
                    raw_offset_after = getattr(self, "_raw_offset", None)
            result = {
                "ok": True,
                "pty_written": True,
                "bytes_written": bytes_written,
                "bytes_expected": len(data),
                "write_outcome": "complete",
                "outcome_indeterminate": False,
            }
            if isinstance(raw_offset_after, int):
                result["raw_offset_after"] = raw_offset_after
            return result

        paste = b"\x1b[200~" + text.encode() + b"\x1b[201~"
        expected = len(paste) + 1
        with self._input_transaction_lock:
            with self._lock:
                before_generation = int(self.generation)
                before_rendered = self._compact_render_text(
                    "\n".join(self.screen.text_rows())
                )
                try:
                    paste_written = self._write_locked(paste)
                except PTYWriteError as exc:
                    result = _pty_write_failure_result(exc)
                    result["bytes_expected"] = expected
                    return result
            if not self._wait_for_pasted_text(
                text,
                after_generation=before_generation,
                before_rendered=before_rendered,
            ):
                return {
                    "ok": False,
                    "reason": "paste_render_unconfirmed",
                    "error_code": "paste_render_unconfirmed",
                    "status": 409,
                    "pty_written": True,
                    "bytes_written": paste_written,
                    "bytes_expected": expected,
                    "write_outcome": "partial",
                    "outcome_indeterminate": True,
                    "paste_render_confirmed": False,
                    "submit_key_written": False,
                }
            with self._lock:
                if not self._pasted_text_is_rendered_locked(
                    text,
                    after_generation=before_generation,
                    before_rendered=before_rendered,
                ):
                    return {
                        "ok": False,
                        "reason": "paste_render_changed_before_submit",
                        "error_code": "paste_render_changed_before_submit",
                        "status": 409,
                        "pty_written": True,
                        "bytes_written": paste_written,
                        "bytes_expected": expected,
                        "write_outcome": "partial",
                        "outcome_indeterminate": True,
                        "paste_render_confirmed": False,
                        "submit_key_written": False,
                    }
                try:
                    submit_written = self._write_locked(b"\r")
                except PTYWriteError as exc:
                    combined = PTYWriteError(
                        str(exc),
                        bytes_written=paste_written + exc.bytes_written,
                        total_bytes=expected,
                    )
                    result = _pty_write_failure_result(combined)
                    result["paste_render_confirmed"] = True
                    result["submit_key_written"] = exc.bytes_written == 1
                    return result
                raw_offset_after = getattr(self, "_raw_offset", None)
        bytes_written = paste_written + submit_written
        result = {
            "ok": True,
            "pty_written": True,
            "bytes_written": bytes_written,
            "bytes_expected": expected,
            "write_outcome": "complete",
            "outcome_indeterminate": False,
            "paste_render_confirmed": True,
            "submit_key_written": True,
        }
        if isinstance(raw_offset_after, int):
            result["raw_offset_after"] = raw_offset_after
        return result

    def attach(self, conn: socket.socket, *, resume: bool = False) -> None:
        with self._lock:
            total = self._raw_offset
            earliest = total - len(self._raw)
            if resume:
                cursor = total
                initial = b""
            else:
                start_abs = max(earliest, total - 8192)
                initial = bytes(self._raw[start_abs - earliest:])
                cursor = total
        if initial:
            conn.sendall(initial)

        stop = threading.Event()

        def pump_output() -> None:
            nonlocal cursor
            while not stop.is_set() and not self._closed and not self._quiesce_event.is_set():
                with self._condition:
                    if self._raw_offset <= cursor and not self._closed and not self._quiesce_event.is_set():
                        self._condition.wait(timeout=0.25)
                    if self._quiesce_event.is_set():
                        stop.set()
                        try:
                            conn.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        return
                    total_now = self._raw_offset
                    earliest_now = total_now - len(self._raw)
                    start_now = max(cursor, earliest_now)
                    chunk = bytes(self._raw[start_now - earliest_now:]) if total_now > start_now else b""
                    cursor = total_now
                if chunk:
                    try:
                        conn.sendall(chunk)
                    except OSError:
                        stop.set()
                        return

        thread = threading.Thread(target=pump_output, daemon=True)
        thread.start()
        try:
            while not stop.is_set() and not self._quiesce_event.is_set():
                try:
                    conn.settimeout(0.25)
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                if self._quiesce_event.is_set():
                    break
                self.write(data)
        finally:
            stop.set()

    def _drain_master_nonblocking(self, *, max_chunks: int = 32) -> bool:
        """Drain buffered PTY bytes without blocking. Returns True if EOF/EIO reached."""
        if self.master_fd < 0:
            return True
        log_f = None
        eof_reached = False
        try:
            if self.raw_log_path is not None:
                _secure_private_directory(self.raw_log_path.parent)
                log_f = _open_capture_append(self.raw_log_path)
            for _ in range(max(1, int(max_chunks))):
                try:
                    data = os.read(self.master_fd, 8192)
                except BlockingIOError:
                    break
                except OSError:
                    eof_reached = True
                    break
                if not data:
                    eof_reached = True
                    break
                if log_f is not None:
                    log_f.write(data)
                    log_f.flush()
                terminal_responses = self._terminal_protocol_responses_for_output(data)
                self._ingest_output(data)
                self._write_terminal_protocol_responses(terminal_responses)
        finally:
            if log_f is not None:
                try:
                    log_f.close()
                except OSError:
                    pass
        return eof_reached

    def quiesce_for_handover(self, *, timeout: float = 5.0) -> None:
        """Stop the reader thread cleanly without closing master_fd or triggering exit teardown."""
        self._quiesce_event.set()
        if self._quiesce_pipe_w >= 0:
            try:
                os.write(self._quiesce_pipe_w, b"q")
            except OSError:
                pass
        with self._condition:
            self._condition.notify_all()
        thread = self._reader_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                raise RuntimeError(f"PTY reader thread did not quiesce for {self.session_id}")
        self._reader_thread = None
        self._drain_master_nonblocking(max_chunks=32)
        with self._lock:
            self.screen.close_scrollback(remove=False, sync=False)
        self._close_quiesce_pipe()

    def resume_after_aborted_handover(self) -> None:
        """Restart reader thread and scrollback handle if handover aborted before execve."""
        with self._lock:
            if self._closed or self.master_fd < 0:
                return
            self.screen.reopen_scrollback_for_append()
            self._quiesce_event.clear()
            self._open_quiesce_pipe()
            self._reader_thread = threading.Thread(
                target=self._read_loop,
                name=f"pairling-pty-{self.session_id}",
                daemon=True,
            )
            self._reader_thread.start()

    def export_handover_record(self, aliases: list[str]) -> tuple[dict[str, Any], bytes]:
        """Serialize session metadata + screen state and return (record, raw_bytes_slab)."""
        with self._lock:
            raw_slab = bytes(self._raw)
            record: dict[str, Any] = {
                "session_id": self.session_id,
                "aliases": list(aliases),
                "provider": self.provider,
                "native_id": self.native_id,
                "project": self.project,
                "argv": list(self.argv),
                "rows": self.rows,
                "columns": self.columns,
                "generation": int(self.generation),
                "pid": int(self.pid),
                "process_group_id": int(self.process_group_id or self.pid),
                "slave_tty": self.slave_tty,
                "master_fd": int(self.master_fd),
                "started_at": float(self.started_at),
                "last_activity": float(self.last_activity),
                "raw_log_path": str(self.raw_log_path) if self.raw_log_path is not None else None,
                "raw_offset": int(self._raw_offset),
                "raw_slab_len": len(raw_slab),
                "input_epoch": int(self._input_epoch),
                "type_mode_epoch": self._type_mode_epoch,
                "type_mode_device_id": self._type_mode_device_id,
                "type_mode_last_sequence": int(self._type_mode_last_sequence),
                "type_mode_receipts": {
                    str(seq): [str(key), payload]
                    for seq, (key, payload) in self._type_mode_receipts.items()
                },
                "feed_marks": [[int(off), float(ts)] for off, ts in self._feed_marks],
                "terminal_protocol_tail_hex": bytes(self._terminal_protocol_tail).hex(),
                "focus_reporting_enabled": bool(self._focus_reporting_enabled),
                "screen": self.screen.export_handover_state(),
            }
            return record, raw_slab

    @classmethod
    def from_handover(
        cls,
        record: dict[str, Any],
        raw_slab: bytes,
        *,
        dry_run: bool = False,
    ) -> "PTYBrokerSession":
        if not isinstance(record, dict):
            raise ValueError("handover session record must be an object")
        raw_log_val = record.get("raw_log_path")
        raw_log_path = Path(str(raw_log_val)) if raw_log_val else None
        session = cls(
            session_id=str(record["session_id"]),
            provider=str(record["provider"]),
            native_id=str(record["native_id"]),
            project=str(record["project"]),
            argv=[str(arg) for arg in (record.get("argv") or [])],
            env={},
            rows=int(record.get("rows") or 30),
            columns=int(record.get("columns") or 120),
            generation=int(record.get("generation") or 1),
            raw_log_path=raw_log_path,
            pid=int(record.get("pid") or 0),
            slave_tty=str(record.get("slave_tty") or ""),
            started_at=float(record.get("started_at") or time.time()),
            last_activity=float(record.get("last_activity") or time.time()),
            _adopted=True,
        )
        session.process_group_id = int(record.get("process_group_id") or session.pid)
        session.screen = VTScreen.from_handover_state(record.get("screen") or {}, dry_run=dry_run)
        session.screen_backend = create_terminal_screen_backend(session.screen)
        session._raw = bytearray(raw_slab)
        session._raw_offset = int(record.get("raw_offset") or len(raw_slab))
        session._input_epoch = int(record.get("input_epoch") or 0)
        session.screen_backend.generation = int(record.get("generation") or 1)
        session.screen_backend.raw_offset = session._raw_offset
        session.screen_backend._input_epoch = session._input_epoch
        session.generation = session.screen_backend.generation
        session._type_mode_epoch = str(record.get("type_mode_epoch") or "")
        session._type_mode_device_id = str(record.get("type_mode_device_id") or "")
        session._type_mode_last_sequence = int(record.get("type_mode_last_sequence") or 0)
        raw_receipts = record.get("type_mode_receipts") or {}
        if isinstance(raw_receipts, dict):
            for seq_str, pair in raw_receipts.items():
                if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[1], dict):
                    session._type_mode_receipts[int(seq_str)] = (str(pair[0]), pair[1])
        for mark in record.get("feed_marks") or []:
            if isinstance(mark, list) and len(mark) == 2:
                session._feed_marks.append((int(mark[0]), float(mark[1])))
        session._terminal_protocol_tail = bytes.fromhex(str(record.get("terminal_protocol_tail_hex") or ""))
        session._focus_reporting_enabled = bool(record.get("focus_reporting_enabled", False))
        master_fd = int(record.get("master_fd", -1))
        if not dry_run:
            if master_fd < 0:
                raise ValueError(f"adopted session {session.session_id} missing valid master_fd")
            os.set_inheritable(master_fd, False)
            os.set_blocking(master_fd, False)
            session.master_fd = master_fd
        else:
            session.master_fd = -1
        return session

    def start_adopted_reader(self) -> bool:
        """Check mid-handover exit, drain residual bytes, and start reader loop.

        Returns True if the session remains live, False if it exited during handover.
        """
        exited = self._poll_child() is not None
        eof_reached = self._drain_master_nonblocking(max_chunks=64)
        if exited and eof_reached:
            self._finalize_capture()
            self._reader_finished.set()
            self._close_master_fd()
            self._closed = True
            return False
        self._quiesce_event.clear()
        self._open_quiesce_pipe()
        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name=f"pairling-pty-{self.session_id}",
            daemon=True,
        )
        self._reader_thread.start()
        return True

    def _read_loop(self) -> None:
        log_f = None
        log_size = 0
        capture_tail_bytes = max(1, int(CAPTURE_TAIL_BYTES))
        live_capture_limit = capture_tail_bytes * 2
        quiesced = False
        try:
            if self.raw_log_path is not None:
                _secure_private_directory(self.raw_log_path.parent)
                log_f = _open_capture_append(self.raw_log_path)
                try:
                    log_size = os.fstat(log_f.fileno()).st_size
                except OSError:
                    log_f.close()
                    log_f = None
            with selectors.DefaultSelector() as sel:
                try:
                    sel.register(self.master_fd, selectors.EVENT_READ, data="master")
                except (OSError, ValueError):
                    self._closed = True
                registered_wake_r = self._quiesce_pipe_r
                if not self._closed and registered_wake_r >= 0:
                    try:
                        sel.register(registered_wake_r, selectors.EVENT_READ, data="wake")
                    except (OSError, ValueError):
                        registered_wake_r = -1
                while not self._closed and not self._quiesce_event.is_set():
                    if self._poll_child() is not None:
                        # Drain any remaining buffered bytes before concluding EOF.
                        try:
                            tail = os.read(self.master_fd, 8192)
                        except (BlockingIOError, OSError):
                            tail = b""
                        if tail:
                            if log_f:
                                log_f.write(tail)
                                log_f.flush()
                                log_size += len(tail)
                            self._ingest_output(tail)
                            continue
                        break
                    wake_r = self._quiesce_pipe_r
                    if registered_wake_r < 0 and wake_r >= 0:
                        try:
                            sel.register(wake_r, selectors.EVENT_READ, data="wake")
                            registered_wake_r = wake_r
                        except (OSError, ValueError):
                            pass
                    try:
                        events = sel.select(0.25)
                    except OSError:
                        break
                    ready_tags = {key.data for key, _ in events}
                    if self._quiesce_event.is_set() or "wake" in ready_tags:
                        quiesced = True
                        break
                    if "master" not in ready_tags:
                        continue
                    try:
                        data = os.read(self.master_fd, 8192)
                    except BlockingIOError:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    if log_f:
                        log_f.write(data)
                        log_f.flush()
                        log_size += len(data)
                        if log_size > live_capture_limit:
                            log_f = _bound_live_capture(
                                log_f,
                                self.raw_log_path,
                                tail_bytes=capture_tail_bytes,
                            )
                            if log_f is not None:
                                try:
                                    log_size = os.fstat(log_f.fileno()).st_size
                                except OSError:
                                    log_f.close()
                                    log_f = None
                    terminal_responses = self._terminal_protocol_responses_for_output(data)
                    self._ingest_output(data)
                    self._write_terminal_protocol_responses(terminal_responses)
            if self._quiesce_event.is_set():
                quiesced = True
        finally:
            if log_f:
                try:
                    log_f.flush()
                except OSError:
                    pass
                log_f.close()
            if not quiesced:
                # Tail retention must happen only after the append handle closes.
                # This one idempotent path covers both natural child exit and an
                # explicit confirmed terminate.
                self._finalize_capture()
                self._reader_finished.set()
                self._poll_child()
                self._close_quiesce_pipe()
                # Close the PTY master here, not only in the signal path. A child
                # that exits on its own (a finished agent, a `sleep` that returns)
                # ends this loop at EOF; without this close the /dev/ptmx master
                # leaked one descriptor per naturally-ended session, which is the
                # workload-triggered FD leak that drove the daemon to EMFILE on
                # 2026-07-06/07. The close is serialized with the signal path via
                # _close_master_fd so the two sites cannot double-close.
                self._close_master_fd()
                self._closed = True
                with self._condition:
                    self._condition.notify_all()
                hook = self.on_exit
                if hook is not None:
                    try:
                        hook(self)
                    except Exception:
                        pass


_LOGIN_PATH_CACHE_LOCK = threading.Lock()
_LOGIN_PATH_CACHE: dict[str, Any] = {"checked": False, "path": ""}
_SHELL_METACHARS = frozenset({"&", "|", ";", "<", ">", "$", "`", "(", ")", "{", "}", "*", "?", "\n"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CAPTURE_PRUNE_MIN_INTERVAL_SECONDS = 30.0
_DEFAULT_CAPTURE_DIR_BUDGET_BYTES = CAPTURE_DIR_BUDGET_BYTES


def _cached_spawn_search_path(base_env: dict[str, str]) -> str:
    """Resolve a PATH containing standard macOS and login-shell dirs once per process."""
    with _LOGIN_PATH_CACHE_LOCK:
        if not _LOGIN_PATH_CACHE["checked"]:
            login_path = ""
            try:
                proc = subprocess.run(
                    ["/bin/zsh", "-lc", 'printf "%s" "$PATH"'],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    login_path = proc.stdout.strip()
            except Exception:
                login_path = ""
            _LOGIN_PATH_CACHE["path"] = login_path
            _LOGIN_PATH_CACHE["checked"] = True
        cached_login_path = str(_LOGIN_PATH_CACHE["path"] or "")

    home = str(base_env.get("HOME") or Path.home())
    parts: list[str] = []
    seen: set[str] = set()
    for raw in (
        base_env.get("PATH", ""),
        cached_login_path,
        f"{home}/.local/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ):
        for entry in str(raw or "").split(":"):
            cleaned = entry.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                parts.append(cleaned)
    return ":".join(parts)


def _command_direct_binary(command: str) -> str | None:
    """Extract the target executable for a simple exec/env command without shell syntax."""
    if not command or any(ch in command for ch in _SHELL_METACHARS):
        return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "exec":
            idx += 1
            continue
        if tok in {"env", "/usr/bin/env"}:
            idx += 1
            while idx < len(tokens):
                arg = tokens[idx]
                if arg == "--":
                    idx += 1
                    break
                if arg == "-u":
                    idx += 2
                    continue
                if arg.startswith("-"):
                    idx += 1
                    continue
                if _ENV_ASSIGN_RE.match(arg):
                    idx += 1
                    continue
                break
            continue
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        return tok
    return None


def _spawn_shell_argv(provider: str, command: str, merged_env: dict[str, str]) -> list[str]:
    """Use fast non-interactive zsh (-fc) when the binary resolves without .zshrc."""
    if str(provider or "").strip().lower() != "omp":
        binary = _command_direct_binary(command)
        if binary:
            search_path = _cached_spawn_search_path(merged_env)
            if shutil.which(binary, path=search_path):
                merged_env["PATH"] = search_path
                return ["/bin/zsh", "-fc", command]
    return ["/bin/zsh", "-ic", command]


class PTYBrokerManager:
    def __init__(
        self,
        socket_path: Path,
        log_dir: Path,
        token: str | None = None,
        *,
        runtime_root: Path | None = None,
        script_path: Path | None = None,
        source_revision: str | None = None,
        started_at: float | None = None,
        python_sha256: str | None = None,
        plist_sha256: str | None = None,
        exec_generation: int = 0,
    ) -> None:
        self.socket_path = socket_path
        self.log_dir = log_dir
        self.token = token or secrets.token_hex(32)
        self.script_path = Path(script_path or __file__).resolve(strict=False)
        self.runtime_root = (
            Path(runtime_root).resolve(strict=False)
            if runtime_root is not None
            else self.script_path.parent.parent
        )
        self.source_revision = source_revision if source_revision is not None else _read_broker_source_revision(self.runtime_root)
        self.started_at = float(started_at or time.time())
        try:
            script_stat = self.script_path.stat()
        except OSError:
            script_stat = None
        self.script_mtime = script_stat.st_mtime if script_stat is not None else None
        self.script_sha256 = _file_sha256(self.script_path)
        self.payload_sha256 = ptybroker_payload_sha256(self.runtime_root)
        self.python_sha256 = (
            python_sha256
            if python_sha256 is not None
            else ptybroker_python_sha256(sys.executable)
        )
        raw_plist_sha = (
            plist_sha256
            if plist_sha256 is not None
            else (os.environ.get(PTYBROKER_CONFIG_SHA256_ENV) or "").strip() or None
        )
        self.plist_sha256 = raw_plist_sha
        self.exec_generation = max(0, int(exec_generation or 0))
        self._sessions: dict[str, PTYBrokerSession] = {}
        self._reserved_session_ids: set[str] = set()
        self._active_capture_paths: set[str] = set()
        self._by_tty: dict[str, str] = {}
        self._lock = threading.RLock()
        self._reexec_in_progress = False
        self._server_started = False
        self._listen_socket: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._accept_stop_event = threading.Event()
        self._accept_wakeup_r = -1
        self._accept_wakeup_w = -1
        self._output_lock = threading.Lock()
        self._output_cond = threading.Condition(self._output_lock)
        self._output_subscribers: list[dict] = []
        self._client_semaphore = threading.BoundedSemaphore(MAX_ACTIVE_CLIENT_CONNECTIONS)
        self._last_capture_prune_at: float = 0.0
        self._capture_prune_in_flight: bool = False

    def _schedule_capture_prune(self) -> None:
        if CAPTURE_DIR_BUDGET_BYTES != _DEFAULT_CAPTURE_DIR_BUDGET_BYTES:
            with self._lock:
                excluded = tuple(self._active_capture_paths)
            prune_capture_dir(
                self.log_dir,
                budget_bytes=CAPTURE_DIR_BUDGET_BYTES,
                excluded_paths=excluded,
            )
            return
        now = time.monotonic()
        with self._lock:
            if (
                self._capture_prune_in_flight
                or (now - self._last_capture_prune_at) < _CAPTURE_PRUNE_MIN_INTERVAL_SECONDS
            ):
                return
            self._capture_prune_in_flight = True
            self._last_capture_prune_at = now

        def _worker() -> None:
            try:
                with self._lock:
                    excluded = tuple(self._active_capture_paths)
                prune_capture_dir(
                    self.log_dir,
                    budget_bytes=CAPTURE_DIR_BUDGET_BYTES,
                    excluded_paths=excluded,
                )
            except OSError:
                pass
            finally:
                with self._lock:
                    self._capture_prune_in_flight = False

        threading.Thread(target=_worker, name="pairling-pty-capture-prune", daemon=True).start()

    # ----- output push: subscribers learn about PTY output at write time ---

    def notify_output(self, session_id: str, raw_offset: int, feed_at: float, chunk: bytes = b"") -> None:
        inline_chunk = chunk if (isinstance(chunk, bytes) and len(chunk) <= 16384) else b""
        with self._output_cond:
            for entry in self._output_subscribers:
                queue = entry["queue"]
                if len(queue) >= 4096:
                    queue.popleft()
                    entry["dropped"] += 1
                queue.append((session_id, raw_offset, feed_at, inline_chunk))
            self._output_cond.notify_all()

    def broadcast_reexec_notice(self) -> None:
        with self._output_cond:
            for entry in self._output_subscribers:
                entry["reexec"] = True
            self._output_cond.notify_all()

    def _serve_output_subscriber(self, conn: socket.socket) -> None:
        entry = {"queue": deque(), "dropped": 0, "reexec": False}
        with self._output_cond:
            self._output_subscribers.append(entry)
        try:
            conn.settimeout(OUTPUT_SUBSCRIBER_WRITE_TIMEOUT_SECONDS)
            _write_rpc_frame(conn, {"ok": True, "subscribed": True})
            while True:
                with self._output_cond:
                    if not entry["queue"] and not entry["dropped"] and not entry["reexec"]:
                        self._output_cond.wait(timeout=20.0)
                    reexec = bool(entry["reexec"])
                    items = list(entry["queue"])
                    entry["queue"].clear()
                    dropped, entry["dropped"] = entry["dropped"], 0
                if reexec:
                    try:
                        _write_rpc_frame(conn, {"event": "broker_reexec"})
                    except OSError:
                        pass
                    return
                if dropped:
                    _write_rpc_frame(conn, {"event": "output_gap", "dropped": dropped})
                if not items:
                    _write_rpc_frame(conn, {"event": "heartbeat"})
                    continue
                # Coalesce bursts per session, retaining contiguous inline bytes up to 16 KiB.
                latest: dict[str, tuple[int, float, int | None, bytearray | None]] = {}
                for sid, off, ts, chunk in items:
                    known = latest.get(sid)
                    if known is None:
                        ok_inline = bool(chunk) and off >= len(chunk)
                        latest[sid] = (off, ts, off - len(chunk), bytearray(chunk)) if ok_inline else (off, ts, None, None)
                    elif off > known[0]:
                        prev_off, prev_ts, start_off, acc = known
                        min_ts = min(ts, prev_ts)
                        if acc is not None and start_off is not None and chunk and off - len(chunk) == prev_off and len(acc) + len(chunk) <= 16384:
                            acc.extend(chunk)
                            latest[sid] = (off, min_ts, start_off, acc)
                        else:
                            latest[sid] = (off, min_ts, None, None)
                for sid, (off, ts, start_off, acc) in latest.items():
                    frame: dict[str, object] = {"event": "output", "session_id": sid, "raw_offset": off, "feed_at": ts}
                    if start_off is not None and acc:
                        frame["start_offset"] = start_off
                        frame["chunk_b64"] = base64.b64encode(bytes(acc)).decode("ascii")
                    _write_rpc_frame(conn, frame)
        except OSError:
            pass
        finally:
            with self._output_cond:
                self._output_subscribers = [e for e in self._output_subscribers if e is not entry]
            try:
                conn.close()
            except OSError:
                pass

    def _open_accept_wakeup_pipe(self) -> None:
        self._close_accept_wakeup_pipe()
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        os.set_blocking(write_fd, False)
        self._accept_wakeup_r = read_fd
        self._accept_wakeup_w = write_fd

    def _close_accept_wakeup_pipe(self) -> None:
        for attr in ("_accept_wakeup_r", "_accept_wakeup_w"):
            fd = getattr(self, attr, -1)
            setattr(self, attr, -1)
            if isinstance(fd, int) and fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def start_attach_server(self, *, adopt_listen_fd: int | None = None) -> None:
        with self._lock:
            if self._server_started: return
            _secure_private_directory(self.socket_path.parent)
            _secure_private_directory(self.log_dir)
            if adopt_listen_fd is not None and adopt_listen_fd >= 0:
                os.set_inheritable(adopt_listen_fd, False)
                server = socket.socket(fileno=adopt_listen_fd)
                try:
                    bound = server.getsockname()
                    if isinstance(bound, str) and bound and os.path.realpath(bound) != os.path.realpath(str(self.socket_path)):
                        raise ValueError(f"adopted listen socket path mismatch: {bound!r} != {str(self.socket_path)!r}")
                except OSError: pass
                server.setblocking(False)
            else:
                try: self.socket_path.unlink()
                except FileNotFoundError: pass
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(str(self.socket_path))
                os.chmod(self.socket_path, 0o600)
                server.listen(128)
                server.setblocking(False)
            self._listen_socket = server
            self._accept_stop_event.clear()
            self._open_accept_wakeup_pipe()
            thread = threading.Thread(target=self._serve_attach_socket, name="pairling-pty-attach", daemon=True)
            self._accept_thread = thread
            thread.start()
            self._server_started = True

    def _pause_accept_loop(self, *, timeout: float = 5.0) -> None:
        self._accept_stop_event.set()
        if self._accept_wakeup_w >= 0:
            try:
                os.write(self._accept_wakeup_w, b"q")
            except OSError:
                pass
        thread = self._accept_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                raise RuntimeError("PTY broker accept loop did not pause for handover")
        self._accept_thread = None
        self._close_accept_wakeup_pipe()

    def _resume_accept_loop(self) -> None:
        with self._lock:
            if self._listen_socket is None or (self._accept_thread is not None and self._accept_thread.is_alive()):
                return
            self._accept_stop_event.clear()
            self._open_accept_wakeup_pipe()
            thread = threading.Thread(target=self._serve_attach_socket, name="pairling-pty-attach", daemon=True)
            self._accept_thread = thread
            thread.start()

    def shutdown_attach_server(self) -> None:
        try: self._pause_accept_loop(timeout=2.0)
        except (RuntimeError, OSError): pass
        with self._lock:
            sock, self._listen_socket, self._server_started = self._listen_socket, None, False
        if sock is not None:
            try: sock.close()
            except OSError: pass
        try:
            st = self.socket_path.lstat()
            if stat.S_ISSOCK(st.st_mode) and int(st.st_uid) == os.getuid(): self.socket_path.unlink()
        except OSError: pass

    def spawn(self, *, session_id: str, provider: str, native_id: str, project: str, command: str,
              rows: int = 30, columns: int = 120, env: dict[str, str] | None = None) -> PTYBrokerSession:
        self.start_attach_server()
        raw_log = self.log_dir / f"broker-{provider}-{native_id}.log"
        capture_identity = _capture_path_identity(raw_log)
        with self._lock:
            if self._reexec_in_progress:
                raise RuntimeError("broker_reexec_in_progress: retry spawn after handover completes")
            if not session_id:
                raise ValueError("broker session id is required")
            existing = self._sessions.get(session_id)
            if existing is not None and existing.ownership_liveness() == "gone":
                self._evict_session_locked(existing)
            if session_id in self._sessions or session_id in self._reserved_session_ids:
                raise ValueError(f"broker session id already exists: {session_id}")
            if capture_identity in self._active_capture_paths:
                raise ValueError(f"broker capture identity already exists: {raw_log.name}")
            self._reserved_session_ids.add(session_id)
            self._active_capture_paths.add(capture_identity)

        session: PTYBrokerSession | None = None
        try:
            safe_command = command
            merged_env = dict(os.environ)
            if env:
                merged_env.update(env)
            argv = _spawn_shell_argv(provider, safe_command, merged_env)
            session = PTYBrokerSession(
                session_id=session_id,
                provider=provider,
                native_id=native_id,
                project=project,
                argv=argv,
                env=merged_env,
                rows=rows,
                columns=columns,
                raw_log_path=raw_log,
            )
            session.on_output = self.notify_output
            session.on_exit = self._session_exited
            session.start()
            self._schedule_capture_prune()
            with self._lock:
                self._reserved_session_ids.discard(session_id)
                if session_id in self._sessions:
                    raise RuntimeError(f"broker session ownership changed during spawn: {session_id}")
                # A short-lived command may finish before start() returns and
                # before the exit callback can find it in the manager. Do not
                # publish a dead owner in that race.
                if session.ownership_liveness() != "gone":
                    self._sessions[session_id] = session
                    if session.slave_tty:
                        self._by_tty[session.slave_tty] = session_id
            return session
        except BaseException:
            with self._lock:
                self._reserved_session_ids.discard(session_id)
                if session is None:
                    self._active_capture_paths.discard(capture_identity)
            if session is not None:
                session.terminate(sig=signal.SIGTERM)
                with self._lock:
                    if session._reader_finished.is_set():
                        self._active_capture_paths.discard(capture_identity)
            raise

    def descriptor(self, session: PTYBrokerSession) -> dict:
        liveness = session.ownership_liveness()
        return {
            "session_id": session.session_id,
            "provider": session.provider,
            "native_id": session.native_id,
            "project": session.project,
            "slave_tty": session.slave_tty,
            "pid": session.pid,
            "raw_log_path": str(session.raw_log_path) if session.raw_log_path else None,
            "generation": session.generation,
            "started_at": session.started_at,
            "alive": True if liveness == "alive" else (False if liveness == "gone" else None),
            "liveness": liveness,
        }

    def _evict_session_locked(self, session: PTYBrokerSession) -> None:
        for sid, existing in list(self._sessions.items()):
            if existing is session:
                self._sessions.pop(sid, None)
        for tty, sid in list(self._by_tty.items()):
            if self._sessions.get(sid) is None:
                self._by_tty.pop(tty, None)
        if session._reader_finished.is_set() and session.raw_log_path is not None:
            self._active_capture_paths.discard(
                _capture_path_identity(session.raw_log_path)
            )

    def _session_exited(self, session: PTYBrokerSession) -> None:
        with self._lock:
            if session.ownership_liveness() == "gone":
                self._evict_session_locked(session)

    def get(self, session_id: str) -> PTYBrokerSession | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and session.ownership_liveness() == "gone":
                self._evict_session_locked(session)
                return None
            return session

    def get_by_tty(self, tty_path: str) -> PTYBrokerSession | None:
        with self._lock:
            sid = self._by_tty.get(tty_path)
            session = self._sessions.get(sid or "")
            if session is not None and session.ownership_liveness() == "gone":
                self._evict_session_locked(session)
                return None
            if session is None and sid is not None:
                self._by_tty.pop(tty_path, None)
            return session

    def register_alias(self, alias_session_id: str, session: PTYBrokerSession | str) -> None:
        if isinstance(session, str):
            resolved = self.get(session)
            if resolved is None:
                return
            session = resolved
        with self._lock:
            if not alias_session_id:
                raise ValueError("broker alias session id is required")
            existing = self._sessions.get(alias_session_id)
            if existing is not None and existing.ownership_liveness() == "gone":
                self._evict_session_locked(existing)
                existing = None
            if existing is not None and existing is not session:
                raise ValueError(f"broker alias session id already exists: {alias_session_id}")
            if alias_session_id in self._reserved_session_ids:
                raise ValueError(f"broker alias session id is being spawned: {alias_session_id}")
            self._sessions[alias_session_id] = session

    def list_sessions(self) -> list[dict]:
        out: list[dict] = []
        with self._lock:
            seen: set[int] = set()
            stale: list[PTYBrokerSession] = []
            for session in list(self._sessions.values()):
                ident = id(session)
                if ident in seen:
                    continue
                seen.add(ident)
                if session.ownership_liveness() != "gone":
                    out.append(self.descriptor(session))
                else:
                    stale.append(session)
            for session in stale:
                self._evict_session_locked(session)
        return out

    def live_sessions(self) -> list[dict]:
        return [
            {
                "broker_id": item["session_id"],
                "provider": item["provider"],
                "native_id": item["native_id"],
                "slave_tty": item["slave_tty"],
                "pid": item["pid"],
            }
            for item in self.list_sessions()
        ]

    def status(self) -> dict:
        with self._lock:
            live_sessions = self.list_sessions()
            inflight_spawn_count = len(self._reserved_session_ids)
            live_session_count = len(live_sessions)
        try: open_fds = len(os.listdir("/dev/fd"))
        except OSError: open_fds = -1
        try: fd_soft_limit = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
        except (OSError, ValueError): fd_soft_limit = 0
        return {
            "schema_version": 1, "protocol_version": BROKER_PROTOCOL_VERSION, "code_version": BROKER_CODE_VERSION,
            "pid": os.getpid(), "started_at": self.started_at, "socket_path": str(self.socket_path),
            "runtime_root": str(self.runtime_root), "script_path": str(self.script_path),
            "script_mtime": self.script_mtime, "script_sha256": self.script_sha256,
            "payload_sha256": self.payload_sha256, "python_sha256": self.python_sha256,
            "plist_sha256": self.plist_sha256, "source_revision": self.source_revision,
            "exec_generation": self.exec_generation, "supports_hot_reexec": True,
            "live_session_count": live_session_count, "inflight_spawn_count": inflight_spawn_count,
            "restart_blocker_count": live_session_count + inflight_spawn_count,
            "fds": {"open": open_fds, "soft_limit": fd_soft_limit},
        }

    def snapshot(self, session_id: str, public_session_id: str | None = None) -> dict | None:
        session = self.get(session_id)
        if not session:
            return None
        return session.snapshot(public_session_id=public_session_id or session_id)

    def snapshot_v2(
        self,
        session_id: str,
        public_session_id: str | None = None,
        window_start: int | None = None,
        window_size: int | None = None,
    ) -> dict | None:
        session = self.get(session_id)
        if not session:
            return None
        (
            state,
            history_rows,
            history_total,
            history_retained_start,
            actual_start,
            input_epoch,
        ) = session.snapshot_v2_bundle(
            window_start=window_start,
            window_size=window_size,
        )
        if window_start is not None and window_size is not None:
            assert actual_start is not None
            bounded_rows = list(history_rows or [])
            while True:
                surface = terminal_surface_v2_payload_from_state(
                    public_session_id or session_id,
                    state,
                    scrollback_rows=bounded_rows,
                    scrollback_total=history_total,
                    scrollback_retained_start=history_retained_start,
                    window_start=actual_start,
                    input_epoch=input_epoch,
                )
                encoded = json.dumps(
                    {"ok": True, "surface": surface},
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
                if len(encoded) <= _RPC_MAX_FRAME_BYTES or not bounded_rows:
                    return surface
                # Preserve the rows nearest the live surface. Reporting the
                # adjusted absolute start lets the next request continue
                # directly above this page without a gap.
                drop_count = max(1, len(bounded_rows) // 2)
                bounded_rows = bounded_rows[drop_count:]
                actual_start += drop_count
        return terminal_surface_v2_payload_from_state(
            public_session_id or session_id,
            state,
            scrollback_total=history_total,
            scrollback_retained_start=history_retained_start,
            input_epoch=input_epoch,
        )

    def snapshot_pair(
        self,
        session_id: str,
        public_session_id: str | None = None,
    ) -> dict | None:
        session = self.get(session_id)
        if not session:
            return None
        return session.snapshot_pair(public_session_id=public_session_id or session_id)

    def delta_v2(self, session_id: str, since_generation: int, public_session_id: str | None = None) -> dict | None:
        """A TerminalSurfaceV2Delta wire payload: only the rows changed after
        since_generation, on the exact contract the phone's applying(delta:)
        already implements. None when nothing changed."""
        session = self.get(session_id)
        if not session:
            return None
        state, history_total, history_retained_start, input_epoch = session.dirty_delta_v2_bundle(
            int(since_generation or 0)
        )
        if state is None:
            return None
        snapshot = terminal_surface_v2_payload_from_state(
            public_session_id or session_id,
            state,
            scrollback_total=history_total,
            scrollback_retained_start=history_retained_start,
            input_epoch=input_epoch,
        )
        dirty = set(state.dirty_row_indexes)
        # Dirty indexes are visible-row positions; the payload rows list is
        # in visible order, so filter by position and keep each row's own
        # index value for the phone's merge-by-index.
        dirty_rows = [
            row for offset, row in enumerate(snapshot["rows"])
            if offset in dirty
        ]
        return {
            "schema_version": snapshot["schema_version"],
            "event": "delta",
            "session_id": snapshot["session_id"],
            "generation": snapshot["generation"],
            "base_generation": int(since_generation or 0),
            "raw_offset": snapshot["raw_offset"],
            "screen_hash": snapshot["screen_hash"],
            "nonce": snapshot["nonce"],
            "dirty_rows": dirty_rows,
            "source": snapshot.get("source"),
            "backend": snapshot.get("backend"),
            "capabilities": snapshot.get("capabilities"),
            "degraded_reason": snapshot.get("degraded_reason"),
            "dimensions": snapshot.get("dimensions"),
            "cursor": snapshot.get("cursor"),
            "scrollback": snapshot.get("scrollback"),
            "links": snapshot.get("links"),
            "alternate_screen": snapshot.get("alternate_screen"),
            "title": snapshot.get("title"),
            "pending_input": snapshot.get("pending_input"),
            "pending_input_state": snapshot.get("pending_input_state"),
            "pending_input_detection": snapshot.get("pending_input_detection"),
            "event_limits": snapshot.get("event_limits"),
        }

    def control(self, session_id: str, action: dict) -> dict:
        session = self.get(session_id)
        if not session:
            return {"ok": False, "reason": "broker session not found", "status": 404}
        return session.control(action)

    def interrupt(self, session_id: str) -> dict:
        session = self.get(session_id)
        if not session:
            return {"ok": False, "reason": "broker session not found", "status": 404}
        return session.interrupt()

    def terminate(self, session_id: str, sig: int = signal.SIGTERM) -> dict:
        session = self.get(session_id)
        if not session:
            return {"ok": False, "reason": "broker session not found", "status": 404}
        result = session.terminate(sig=sig)
        if result.get("termination_confirmed") is True:
            with self._lock:
                self._evict_session_locked(session)
        return result

    def send_text(self, session_id: str, text: str) -> dict:
        session = self.get(session_id)
        if not session:
            return {"ok": False, "reason": "broker session not found", "status": 404}
        return session.send_text(text)

    def raw_offset(self, session_id: str) -> int | None:
        session = self.get(session_id)
        if not session:
            return None
        return session.raw_offset()

    def raw_tail(self, session_id: str, since: int = 0) -> tuple[bytes, int, int, bool, int, float | None] | None:
        session = self.get(session_id)
        if not session:
            return None
        return session.raw_tail(since=since)

    def _peer_uid_ok(self, conn: socket.socket) -> bool:
        try:
            if hasattr(os, "getpeereid"):
                uid, _gid = os.getpeereid(conn.fileno())
                return int(uid) == os.getuid()
            if hasattr(socket, "SO_PEERCRED"):
                data = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _pid, uid, _gid = struct.unpack("3i", data)
                return int(uid) == os.getuid()
        except Exception:
            return False
        return True

    def _validate_token(self, value: object) -> bool:
        return isinstance(value, str) and secrets.compare_digest(value, self.token)

    def _serve_attach_socket(self) -> None:
        server = self._listen_socket
        if server is None:
            return
        with selectors.DefaultSelector() as sel:
            sel.register(server, selectors.EVENT_READ, data="server")
            registered_wake_r = self._accept_wakeup_r
            if registered_wake_r >= 0:
                try:
                    sel.register(registered_wake_r, selectors.EVENT_READ, data="wake")
                except (OSError, ValueError):
                    registered_wake_r = -1
            while not self._accept_stop_event.is_set():
                wake_r = self._accept_wakeup_r
                if registered_wake_r < 0 and wake_r >= 0:
                    try:
                        sel.register(wake_r, selectors.EVENT_READ, data="wake")
                        registered_wake_r = wake_r
                    except (OSError, ValueError):
                        pass
                try:
                    events = sel.select(0.25)
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN):
                        continue
                    if self._accept_stop_event.is_set():
                        return
                    raise
                ready_tags = {key.data for key, _ in events}
                if self._accept_stop_event.is_set() or "wake" in ready_tags:
                    return
                if "server" not in ready_tags:
                    continue
                try:
                    conn, _ = server.accept()
                    conn.setblocking(True)
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK, errno.ECONNABORTED, errno.EMFILE, errno.ENFILE):
                        time.sleep(0.02)
                        continue
                    if self._accept_stop_event.is_set():
                        return
                    raise
                if not self._client_semaphore.acquire(blocking=False):
                    try: conn.close()
                    except OSError: pass
                    continue
                try:
                    threading.Thread(target=self._handle_socket_client_bounded, args=(conn,), daemon=True).start()
                except Exception:
                    self._client_semaphore.release()
                    try: conn.close()
                    except OSError: pass

    def _collect_live_sessions_with_aliases(self) -> list[tuple[PTYBrokerSession, list[str]]]:
        with self._lock:
            by_ident: dict[int, PTYBrokerSession] = {}
            aliases_map: dict[int, list[str]] = {}
            for key, session in list(self._sessions.items()):
                if session.ownership_liveness() == "gone":
                    self._evict_session_locked(session)
                    continue
                ident = id(session)
                by_ident[ident] = session
                aliases_map.setdefault(ident, [])
                if key != session.session_id and key not in aliases_map[ident]:
                    aliases_map[ident].append(key)
            pairs = [(by_ident[ident], sorted(aliases_map[ident])) for ident in by_ident]
            pairs.sort(key=lambda item: item[0].session_id)
            return pairs

    def _build_handover_envelope(
        self,
        session_pairs: list[tuple[PTYBrokerSession, list[str]]],
        *,
        listen_fd: int,
        reexec_rpc_fd: int,
    ) -> tuple[dict[str, Any], list[bytes]]:
        records: list[dict[str, Any]] = []
        slabs: list[bytes] = []
        for session, aliases in session_pairs:
            record, raw_slab = session.export_handover_record(aliases)
            records.append(record)
            slabs.append(raw_slab)
        header: dict[str, Any] = {
            "schema_version": HANDOVER_SCHEMA_VERSION,
            "created_at": time.time(),
            "socket_path": str(self.socket_path),
            "listen_fd": int(listen_fd),
            "reexec_rpc_fd": int(reexec_rpc_fd),
            "exec_generation": self.exec_generation + 1,
            "started_at": self.started_at,
            "sessions": records,
        }
        return header, slabs

    def adopt_handover(
        self,
        header: dict[str, Any],
        raw_slabs: list[bytes],
        *,
        dry_run: bool = False,
    ) -> int:
        """Restore sessions from a validated handover envelope. Returns session count."""
        sessions_data = header.get("sessions") or []
        if len(sessions_data) != len(raw_slabs):
            raise ValueError("handover session count does not match raw slab count")
        restored: list[tuple[PTYBrokerSession, list[str]]] = []
        for record, slab in zip(sessions_data, raw_slabs):
            session = PTYBrokerSession.from_handover(record, slab, dry_run=dry_run)
            aliases = [str(a) for a in (record.get("aliases") or []) if str(a)]
            restored.append((session, aliases))
        if dry_run:
            return len(restored)

        live_count = 0
        with self._lock:
            self.exec_generation = max(1, int(header.get("exec_generation") or 1))
            for session, aliases in restored:
                session.on_output = self.notify_output
                session.on_exit = self._session_exited
                if session.raw_log_path is not None:
                    self._active_capture_paths.add(_capture_path_identity(session.raw_log_path))
                if not session.start_adopted_reader():
                    if session.raw_log_path is not None:
                        self._active_capture_paths.discard(_capture_path_identity(session.raw_log_path))
                    continue
                self._sessions[session.session_id] = session
                for alias in aliases:
                    self._sessions[alias] = session
                if session.slave_tty:
                    self._by_tty[session.slave_tty] = session.session_id
                live_count += 1
        return live_count

    @staticmethod
    def _validate_reexec_target(
        python_bin: str,
        script_path: str,
        *,
        expected_payload_sha256: str | None = None,
        expected_python_sha256: str | None = None,
    ) -> tuple[Path, Path]:
        py = Path(python_bin)
        script = Path(script_path)
        if not py.is_absolute() or not script.is_absolute():
            raise ValueError("reexec target paths must be absolute")
        py_meta = py.lstat()
        if stat.S_ISLNK(py_meta.st_mode) or not stat.S_ISREG(py_meta.st_mode):
            raise ValueError("reexec python_bin must be a real regular file")
        if py_meta.st_uid not in {0, os.geteuid()} or (py_meta.st_mode & 0o022):
            raise ValueError("reexec python_bin ownership or permissions are unsafe")
        if not os.access(py, os.X_OK):
            raise ValueError("reexec python_bin is not executable")

        script_meta = script.lstat()
        if stat.S_ISLNK(script_meta.st_mode) or not stat.S_ISREG(script_meta.st_mode):
            raise ValueError("reexec script_path must be a real regular file")
        if script_meta.st_uid not in {0, os.geteuid()} or (script_meta.st_mode & 0o022):
            raise ValueError("reexec script_path ownership or permissions are unsafe")
        if script.name != "pty_broker_service.py":
            raise ValueError("reexec script_path must be pty_broker_service.py")

        target_runtime_root = script.parent.parent
        actual_payload_sha = ptybroker_payload_sha256(target_runtime_root)
        if not actual_payload_sha:
            raise ValueError("reexec target payload digest could not be verified")
        if expected_payload_sha256 and not secrets.compare_digest(actual_payload_sha, expected_payload_sha256):
            raise ValueError("reexec target payload_sha256 does not match expected digest")

        actual_python_sha = ptybroker_python_sha256(py)
        if not actual_python_sha:
            raise ValueError("reexec target python digest could not be verified")
        if expected_python_sha256 and not secrets.compare_digest(actual_python_sha, expected_python_sha256):
            raise ValueError("reexec target python_sha256 does not match expected digest")

        return py, script

    def _handle_reexec_rpc(self, request: dict[str, Any], conn: socket.socket) -> dict[str, Any]:
        python_bin_raw = str(request.get("python_bin") or "").strip()
        script_path_raw = str(request.get("script_path") or "").strip()
        expected_payload_sha = str(request.get("expected_payload_sha256") or "").strip() or None
        expected_python_sha = str(request.get("expected_python_sha256") or "").strip() or None
        env_overrides = request.get("env") if isinstance(request.get("env"), dict) else None
        plist_sha = str(request.get("plist_sha256") or "").strip() or None

        try:
            py_path, script_path = self._validate_reexec_target(
                python_bin_raw,
                script_path_raw,
                expected_payload_sha256=expected_payload_sha,
                expected_python_sha256=expected_python_sha,
            )
        except Exception as exc:
            return {
                "ok": False,
                "error": {"code": "reexec_target_invalid", "message": f"{type(exc).__name__}: {exc}"},
            }

        overrides: dict[str, str] = {}
        if env_overrides:
            for k, v in env_overrides.items():
                overrides[str(k)] = str(v)
        if plist_sha:
            overrides[PTYBROKER_CONFIG_SHA256_ENV] = plist_sha
        new_env = _sanitize_handover_env(dict(os.environ), overrides)

        # Phase 1: Live-snapshot preflight dry-run BEFORE quiescing I/O.
        # Validates that the new binary + deserializer succeeds on the actual
        # current live state AND warms macOS XProtect / APFS page cache.
        preflight_pairs = self._collect_live_sessions_with_aliases()
        preflight_header, preflight_slabs = self._build_handover_envelope(
            preflight_pairs,
            listen_fd=-1,
            reexec_rpc_fd=-1,
        )
        preflight_fd = -1
        try:
            preflight_fd = write_handover_envelope(
                self.socket_path.parent,
                preflight_header,
                preflight_slabs,
            )
            os.set_inheritable(preflight_fd, True)
            preflight_proc = subprocess.run(
                [str(py_path), str(script_path), "--preflight-adopt-fd", str(preflight_fd)],
                env=new_env,
                pass_fds=(preflight_fd,),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except Exception as exc:
            return {
                "ok": False,
                "error": {"code": "reexec_preflight_failed", "message": f"{type(exc).__name__}: {exc}"},
            }
        finally:
            if preflight_fd >= 0:
                try:
                    os.close(preflight_fd)
                except OSError:
                    pass

        if preflight_proc.returncode != 0:
            detail = (preflight_proc.stderr or preflight_proc.stdout or "").strip()[-400:]
            return {
                "ok": False,
                "error": {
                    "code": "reexec_preflight_failed",
                    "message": f"target broker preflight exited {preflight_proc.returncode}: {detail}",
                },
            }

        # Phase 2: Gate new spawns and wait briefly for any in-flight spawn to settle.
        with self._lock:
            if self._reexec_in_progress:
                return {
                    "ok": False,
                    "error": {"code": "reexec_already_in_progress", "message": "broker handover already active"},
                }
            self._reexec_in_progress = True

        acquired_tx_locks: list[PTYBrokerSession] = []
        quiesced_sessions: list[PTYBrokerSession] = []
        accept_paused = False
        handover_fd = -1
        try:
            deadline = time.monotonic() + 3.0
            while True:
                with self._lock:
                    if not self._reserved_session_ids:
                        break
                if time.monotonic() >= deadline:
                    return {
                        "ok": False,
                        "error": {
                            "code": "reexec_busy_inflight_spawn",
                            "message": "broker has an in-flight spawn; retry handover",
                        },
                    }
                time.sleep(0.02)

            if self._listen_socket is None:
                return {
                    "ok": False,
                    "error": {"code": "reexec_no_listen_socket", "message": "broker has no active listening socket"},
                }

            # Pause accept loop without closing the listening socket so clients
            # queue cleanly in the kernel listen backlog during execve.
            self._pause_accept_loop(timeout=5.0)
            accept_paused = True

            # Inform framed subscribers so they enter quiet reconnect rather than crash-storming.
            self.broadcast_reexec_notice()

            # Acquire per-session input transaction locks in deterministic order
            # (never nested under manager._lock) so no two-step paste is split.
            session_pairs = self._collect_live_sessions_with_aliases()
            for session, _aliases in session_pairs:
                session._input_transaction_lock.acquire()
                acquired_tx_locks.append(session)

            # Quiesce every live session reader deterministically (<1 ms wakeup pipe)
            # and perform a bounded final drain of buffered kernel PTY bytes.
            for session, _aliases in session_pairs:
                session.quiesce_for_handover(timeout=5.0)
                quiesced_sessions.append(session)

            listen_fd = self._listen_socket.fileno()
            reexec_rpc_fd = conn.fileno()
            header, slabs = self._build_handover_envelope(
                session_pairs,
                listen_fd=listen_fd,
                reexec_rpc_fd=reexec_rpc_fd,
            )
            handover_fd = write_handover_envelope(
                self.socket_path.parent,
                header,
                slabs,
            )

            keep_fds = {listen_fd, handover_fd, reexec_rpc_fd}
            for session, _aliases in session_pairs:
                if session.master_fd >= 0:
                    keep_fds.add(session.master_fd)

            _force_cloexec_except(keep_fds)
            try:
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            except (OSError, ValueError):
                pass
            try:
                os.chdir(str(self.socket_path.parent))
            except OSError:
                os.chdir("/")

            os.execve(
                str(py_path),
                [str(py_path), str(script_path), "--adopt-handover-fd", str(handover_fd)],
                new_env,
            )
        except Exception as exc:
            if handover_fd >= 0:
                try:
                    os.close(handover_fd)
                except OSError:
                    pass
            for session in quiesced_sessions:
                try:
                    session.resume_after_aborted_handover()
                except Exception:
                    pass
            for session in reversed(acquired_tx_locks):
                try:
                    session._input_transaction_lock.release()
                except RuntimeError:
                    pass
            if accept_paused:
                try:
                    self._resume_accept_loop()
                except Exception:
                    pass
            with self._lock:
                self._reexec_in_progress = False
            return {
                "ok": False,
                "error": {"code": "reexec_failed", "message": f"{type(exc).__name__}: {exc}"},
            }
        # Unreachable after successful os.execve
        return {"ok": False, "error": {"code": "reexec_unreachable", "message": "execve returned unexpectedly"}}

    def _handle_socket_client_bounded(self, conn: socket.socket) -> None:
        try: self._handle_socket_client(conn)
        finally: self._client_semaphore.release()

    def _handle_socket_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(30.0)
            first = conn.recv(1, socket.MSG_PEEK)
            conn.settimeout(None)
        except OSError:
            conn.close()
            return
        if first == b"{":
            self._handle_attach_client(conn)
        else:
            self._handle_rpc_client(conn)

    def _handle_rpc_client(self, conn: socket.socket) -> None:
        with conn:
            if not self._peer_uid_ok(conn):
                try:
                    _write_rpc_frame(conn, {"ok": False, "error": {"code": "unauthorized_peer", "message": "same-uid broker peer required"}})
                except OSError:
                    pass
                return
            while True:
                try:
                    conn.settimeout(60.0)
                    request = _read_rpc_frame(conn)
                    conn.settimeout(None)
                except (EOFError, ConnectionResetError, BrokenPipeError, socket.timeout, TimeoutError):
                    return
                except Exception as exc:
                    try:
                        _write_rpc_frame(conn, {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)[:300]}})
                    except OSError:
                        pass
                    return
                if not self._validate_token(request.get("token")):
                    try:
                        _write_rpc_frame(conn, {"ok": False, "error": {"code": "unauthorized", "message": "pty broker token required"}})
                    except OSError:
                        pass
                    return
                op = str(request.get("op") or "")
                if op == "subscribe_output":
                    # Long-lived push connection; the serve loop owns it now.
                    self._serve_output_subscriber(conn)
                    return
                if op == "reexec":
                    # On success os.execve replaces the process image and the
                    # new broker writes the synchronous ok reply on this socket.
                    response = self._handle_reexec_rpc(request, conn)
                    try:
                        _write_rpc_frame(conn, response)
                    except OSError:
                        pass
                    return
                try:
                    response = self._dispatch_rpc(request)
                except Exception as exc:
                    response = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)[:300]}}
                try:
                    _write_rpc_frame(conn, response)
                except ValueError:
                    # Never silently close when a future payload exceeds the
                    # bounded contract. Return a small typed error instead.
                    try:
                        _write_rpc_frame(conn, {
                            "ok": False,
                            "error": {
                                "code": "rpc_response_too_large",
                                "message": "broker response exceeds bounded transport limit",
                            },
                        })
                    except OSError:
                        return
                except OSError:
                    # Read-only clients use a short deadline so a slow broker
                    # cannot stall the session viewer. The request can finish
                    # after that client has closed; this is a normal disconnect,
                    # not an unhandled broker-thread failure.
                    return

    def _dispatch_rpc(self, request: dict[str, Any]) -> dict[str, Any]:
        op = str(request.get("op") or "")
        if op == "spawn":
            session = self.spawn(
                session_id=str(request.get("session_id") or ""),
                provider=str(request.get("provider") or ""),
                native_id=str(request.get("native_id") or ""),
                project=str(request.get("project") or ""),
                command=str(request.get("command") or ""),
                rows=int(request.get("rows") or 30),
                columns=int(request.get("columns") or 120),
                env=request.get("env") if isinstance(request.get("env"), dict) else None,
            )
            return {"ok": True, "session": self.descriptor(session)}
        if op == "get":
            session = self.get(str(request.get("session_id") or ""))
            return {"ok": True, "session": self.descriptor(session) if session else None}
        if op == "get_by_tty":
            session = self.get_by_tty(str(request.get("tty") or ""))
            return {"ok": True, "session": self.descriptor(session) if session else None}
        if op == "register_alias":
            self.register_alias(str(request.get("alias") or ""), str(request.get("session_id") or ""))
            return {"ok": True}
        if op == "snapshot":
            return {"ok": True, "snapshot": self.snapshot(
                str(request.get("session_id") or ""),
                public_session_id=str(request.get("public_session_id") or "") or None,
            )}
        if op == "snapshot_v2":
            raw_window_start = request.get("window_start")
            raw_window_size = request.get("window_size")
            return {"ok": True, "surface": self.snapshot_v2(
                str(request.get("session_id") or ""),
                public_session_id=str(request.get("public_session_id") or "") or None,
                window_start=int(raw_window_start) if raw_window_start is not None else None,
                window_size=int(raw_window_size) if raw_window_size is not None else None,
            )}
        if op == "snapshot_pair":
            return {"ok": True, "pair": self.snapshot_pair(
                str(request.get("session_id") or ""),
                public_session_id=str(request.get("public_session_id") or "") or None,
            )}
        if op == "delta_v2":
            sid = str(request.get("session_id") or "")
            pub = str(request.get("public_session_id") or "") or None
            delta = self.delta_v2(sid, int(request.get("since_generation") or 0), public_session_id=pub)
            return {"ok": True, "delta": delta, "found": delta is not None or self.get(sid) is not None}
        if op == "raw_offset":
            return {"ok": True, "raw_offset": self.raw_offset(str(request.get("session_id") or ""))}
        if op == "raw_tail":
            tail = self.raw_tail(str(request.get("session_id") or ""), since=int(request.get("since") or 0))
            if tail is None:
                return {"ok": True, "tail": None}
            data, next_offset, total, reset, gap_bytes, feed_at = tail
            return {
                "ok": True,
                "tail": {"b64": base64.b64encode(data).decode("ascii"), "next_offset": next_offset, "total": total, "reset": reset, "gap_bytes": gap_bytes, "feed_at": feed_at},
            }
        if op == "control":
            return {"ok": True, "result": self.control(str(request.get("session_id") or ""), request.get("action") if isinstance(request.get("action"), dict) else {})}
        if op == "interrupt":
            return {"ok": True, "result": self.interrupt(str(request.get("session_id") or ""))}
        if op == "send_text":
            return {"ok": True, "result": self.send_text(str(request.get("session_id") or ""), str(request.get("text") or ""))}
        if op == "terminate":
            return {"ok": True, "result": self.terminate(str(request.get("session_id") or ""), sig=int(request.get("sig") or signal.SIGTERM))}
        if op == "list_sessions":
            return {"ok": True, "sessions": self.list_sessions()}
        if op == "status":
            return {"ok": True, "status": self.status()}
        return {"ok": False, "error": {"code": "unknown_op", "message": f"unknown broker op: {op}"}}

    def _handle_attach_client(self, conn: socket.socket) -> None:
        with conn:
            if not self._peer_uid_ok(conn):
                conn.sendall(b"pairling attach: same-uid broker peer required\n")
                return
            conn.settimeout(ATTACH_HANDSHAKE_TIMEOUT_SECONDS)
            line = b""
            try:
                while not line.endswith(b"\n") and len(line) < 4096:
                    chunk = conn.recv(1)
                    if not chunk: return
                    line += chunk
            except (TimeoutError, socket.timeout, OSError):
                return
            try: hello = json.loads(line.decode("utf-8"))
            except Exception:
                conn.sendall(b"pairling attach: bad hello\n")
                return
            if str(hello.get("op") or "attach") != "attach":
                conn.sendall(b"pairling attach: bad operation\n")
                return
            if not self._validate_token(hello.get("token")):
                conn.sendall(b"pairling attach: broker token required; update Pairling runtime and retry\n")
                return
            session_id = str(hello.get("session_id") or "").strip()
            session = self.get(session_id)
            if not session:
                conn.sendall(f"pairling attach: no broker session {shlex.quote(session_id)}\n".encode())
                return
            conn.settimeout(None)
            session.attach(conn, resume=bool(hello.get("resume")))
