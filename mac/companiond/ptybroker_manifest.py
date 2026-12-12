#!/usr/bin/env python3
"""Zero-churn content-addressed identity and verification for the PTY broker.

Kept intentionally separate from runtime_manifest.py so companiond endpoint,
provider-asset, and release metadata changes never dirty the PTY broker's
payload digest.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import sys
import threading
from pathlib import Path
from typing import Any


BROKER_PROTOCOL_VERSION = 2
BROKER_CODE_VERSION = "pty-broker-v2"
PTYBROKER_CONFIG_SHA256_ENV = "PAIRLING_PTYBROKER_CONFIG_SHA256"

# Exact local companiond modules imported/executed inside pty_broker_service.py.
PTY_BROKER_PAYLOAD_RELATIVE_PATHS = (
    "companiond/pty_broker_service.py",
    "companiond/pty_broker.py",
    "companiond/ptybroker_manifest.py",
    "companiond/terminal_screen_backend.py",
    "companiond/terminal_text_sanitizer.py",
    "companiond/fd_watchdog.py",
)

_PYTHON_HASH_CACHE_LOCK = threading.Lock()
_PYTHON_HASH_CACHE: dict[tuple[str, int, int], str] = {}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ptybroker_payload_sha256(runtime_root: str | Path) -> str | None:
    """Compute a deterministic SHA-256 over the exact PTY broker Python payload."""
    root = Path(runtime_root).resolve(strict=False)
    digest = hashlib.sha256()
    try:
        for relative in PTY_BROKER_PAYLOAD_RELATIVE_PATHS:
            file_path = root / relative
            meta = file_path.lstat()
            if stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode):
                return None
            value = sha256_file(file_path)
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            digest.update(value.encode("ascii"))
            digest.update(b"\n")
    except OSError:
        return None
    return digest.hexdigest()


def _vendored_python_root_for(python_bin: Path) -> Path | None:
    """Return the vendored python root directory if python_bin lives inside one."""
    resolved = python_bin.resolve(strict=False)
    if resolved.parent.name != "bin":
        return None
    candidate = resolved.parent.parent
    if (candidate / "PAIRLING-BUILD.json").is_file():
        return candidate
    if candidate.parent.name == "store" and candidate.name.startswith("python-"):
        return candidate
    if candidate.name == "python" and (candidate.parent / "manifest.json").is_file():
        return candidate
    return None


def ptybroker_python_tree_sha256(python_root: str | Path) -> str | None:
    """Hash an entire vendored CPython directory deterministically (files, symlinks, modes)."""
    root = Path(python_root).resolve(strict=False)
    try:
        root_meta = root.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(root_meta.st_mode) or not stat.S_ISDIR(root_meta.st_mode):
        return None

    cache_key = (str(root), int(root_meta.st_ino), int(root_meta.st_ctime_ns))
    with _PYTHON_HASH_CACHE_LOCK:
        cached = _PYTHON_HASH_CACHE.get(cache_key)
    if cached is not None:
        return cached

    digest = hashlib.sha256()
    try:
        entries: list[tuple[str, Path, os.stat_result]] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            current_dir = Path(dirpath)
            rel_dir = "" if current_dir == root else current_dir.relative_to(root).as_posix()
            for name in dirnames:
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if name == "__pycache__":
                    return None
                child = current_dir / name
                meta = child.lstat()
                if stat.S_ISLNK(meta.st_mode):
                    entries.append((rel, child, meta))
                else:
                    digest.update(f"D\0{rel}\0{stat.S_IMODE(meta.st_mode):04o}\n".encode("utf-8"))
            for name in filenames:
                if name.endswith(".pyc"):
                    return None
                rel = f"{rel_dir}/{name}" if rel_dir else name
                child = current_dir / name
                meta = child.lstat()
                entries.append((rel, child, meta))
        entries.sort(key=lambda item: item[0])
        for rel, path, meta in entries:
            mode_str = f"{stat.S_IMODE(meta.st_mode):04o}"
            if stat.S_ISLNK(meta.st_mode):
                target = os.readlink(path)
                digest.update(f"L\0{rel}\0{target}\n".encode("utf-8"))
            elif stat.S_ISREG(meta.st_mode):
                file_hash = sha256_file(path)
                digest.update(f"F\0{rel}\0{mode_str}\0{file_hash}\n".encode("utf-8"))
            else:
                return None
    except OSError:
        return None

    result = digest.hexdigest()
    with _PYTHON_HASH_CACHE_LOCK:
        if len(_PYTHON_HASH_CACHE) >= 16:
            _PYTHON_HASH_CACHE.clear()
        _PYTHON_HASH_CACHE[cache_key] = result
    return result


def ptybroker_python_sha256(python_bin: str | Path | None = None) -> str | None:
    """Compute a deterministic digest for the Python interpreter running ptybroker."""
    raw = python_bin if python_bin is not None else sys.executable
    if not raw:
        return None
    path = Path(raw).resolve(strict=False)
    vendored_root = _vendored_python_root_for(path)
    if vendored_root is not None:
        return ptybroker_python_tree_sha256(vendored_root)
    try:
        meta = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode):
        return None
    cache_key = (str(path), int(meta.st_ino), int(meta.st_ctime_ns))
    with _PYTHON_HASH_CACHE_LOCK:
        cached = _PYTHON_HASH_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        binary_hash = sha256_file(path)
    except OSError:
        return None
    digest = hashlib.sha256()
    digest.update(f"binary\0{path}\0{binary_hash}\n".encode("utf-8"))
    result = digest.hexdigest()
    with _PYTHON_HASH_CACHE_LOCK:
        if len(_PYTHON_HASH_CACHE) >= 16:
            _PYTHON_HASH_CACHE.clear()
        _PYTHON_HASH_CACHE[cache_key] = result
    return result


def ptybroker_plist_sha256(plist_payload: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 of the ptybroker LaunchAgent plist excluding self-hash env."""
    normalized: dict[str, Any] = {}
    for key in sorted(plist_payload):
        value = plist_payload[key]
        if key == "EnvironmentVariables" and isinstance(value, dict):
            normalized[key] = {
                str(env_k): str(env_v)
                for env_k, env_v in sorted(value.items())
                if str(env_k) != PTYBROKER_CONFIG_SHA256_ENV
            }
        else:
            normalized[key] = value
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def ptybroker_plist_sha256_from_file(plist_path: str | Path | None) -> str | None:
    if not plist_path:
        return None
    path = Path(plist_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None
        payload = plistlib.loads(path.read_bytes())
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    return ptybroker_plist_sha256(payload)


def ptybroker_store_root_for(app_support_root: str | Path, payload_sha256: str) -> Path:
    return Path(app_support_root) / "runtime" / "store" / f"ptybroker-{payload_sha256[:16]}"


def python_store_root_for(app_support_root: str | Path, python_sha256: str) -> Path:
    return Path(app_support_root) / "runtime" / "store" / f"python-{python_sha256[:16]}"


def desired_ptybroker_identity(
    release_root: str | Path,
    *,
    app_support_root: str | Path | None = None,
    python_bin: str | Path | None = None,
    plist_path: str | Path | None = None,
    source_revision: str | None = None,
) -> dict[str, Any]:
    """Compute the exact desired PTY broker identity for a verified release.

    When the content-addressed store holds the matching broker payload under
    `<app_support>/runtime/store/ptybroker-<sha[:16]>`, desired runtime_root and
    script_path point at that store entry so unrelated companiond releases never
    mark an unchanged broker stale.
    """
    resolved_release = Path(release_root).resolve(strict=False)
    payload_sha = ptybroker_payload_sha256(resolved_release)

    inferred_app_support: Path | None = None
    if app_support_root is not None:
        inferred_app_support = Path(app_support_root).expanduser()
    elif resolved_release.parent.name in {"releases", "store"} and resolved_release.parent.parent.name == "runtime":
        inferred_app_support = resolved_release.parent.parent.parent

    desired_root = resolved_release
    if payload_sha and inferred_app_support is not None:
        store_candidate = ptybroker_store_root_for(inferred_app_support, payload_sha)
        if store_candidate.is_dir() and not store_candidate.is_symlink():
            if ptybroker_payload_sha256(store_candidate) == payload_sha:
                desired_root = store_candidate.resolve(strict=False)

    effective_python = python_bin
    if effective_python is None:
        release_py = resolved_release / "python" / "bin" / "python3"
        if release_py.is_file():
            effective_python = release_py
        elif inferred_app_support is not None:
            store_py = inferred_app_support / "runtime" / "ptybroker-python-current" / "bin" / "python3"
            if store_py.is_file():
                effective_python = store_py
    if effective_python is None and plist_path is not None:
        try:
            plist_file = Path(plist_path)
            if not plist_file.is_symlink() and plist_file.is_file():
                loaded_plist = plistlib.loads(plist_file.read_bytes())
                prog_args = loaded_plist.get("ProgramArguments") if isinstance(loaded_plist, dict) else None
                if isinstance(prog_args, list) and prog_args and isinstance(prog_args[0], str):
                    candidate_py = Path(prog_args[0])
                    if candidate_py.is_file():
                        effective_python = candidate_py
        except Exception:
            pass
    python_sha = ptybroker_python_sha256(effective_python) if effective_python is not None else None
    plist_sha = ptybroker_plist_sha256_from_file(plist_path) if plist_path is not None else None

    identity: dict[str, Any] = {
        "runtime_root": str(desired_root),
        "script_path": str(desired_root / "companiond" / "pty_broker_service.py"),
        "source_revision": source_revision,
        "protocol_version": BROKER_PROTOCOL_VERSION,
        "code_version": BROKER_CODE_VERSION,
        "payload_sha256": payload_sha,
    }
    if python_sha is not None:
        identity["python_sha256"] = python_sha
    if plist_sha is not None:
        identity["plist_sha256"] = plist_sha
    return identity


def classify_ptybroker_identity(
    live: object,
    desired: dict[str, Any],
) -> tuple[str, list[str]]:
    """Classify whether a live broker matches desired content-addressed identity.

    Freshness is evaluated strictly on content-addressed payload/runtime path,
    Python runtime digest, protocol/code version, and optional plist config
    digest—not on monolithic repo source_revision.
    """
    if not isinstance(live, dict):
        return "incompatible", ["status_not_object"]
    reasons: list[str] = []

    live_root = live.get("runtime_root")
    if live_root:
        if os.path.realpath(str(live_root)) != os.path.realpath(str(desired.get("runtime_root") or "")):
            reasons.append("runtime_root_mismatch")
    else:
        reasons.append("runtime_root_missing")

    live_script = live.get("script_path")
    if live_script:
        if os.path.realpath(str(live_script)) != os.path.realpath(str(desired.get("script_path") or "")):
            reasons.append("script_path_mismatch")
    else:
        reasons.append("script_path_missing")

    raw_live_protocol = live.get("protocol_version")
    if type(raw_live_protocol) is int:
        live_protocol = raw_live_protocol
    else:
        live_protocol = 0
        reasons.append(
            "protocol_version_missing"
            if raw_live_protocol is None
            else "protocol_version_invalid"
        )
    raw_desired_protocol = desired.get("protocol_version")
    desired_protocol = raw_desired_protocol if type(raw_desired_protocol) is int else 0
    if live_protocol != desired_protocol:
        if "protocol_version_missing" not in reasons and "protocol_version_invalid" not in reasons:
            reasons.append("protocol_version_mismatch")
        if live_protocol > desired_protocol > 0:
            reasons.append("protocol_version_unsupported")

    live_code_version = str(live.get("code_version") or "")
    desired_code_version = str(desired.get("code_version") or "")
    if desired_code_version and live_code_version != desired_code_version:
        reasons.append("code_version_missing" if not live_code_version else "code_version_mismatch")

    desired_payload_sha256 = str(desired.get("payload_sha256") or "")
    live_payload_sha256 = str(live.get("payload_sha256") or "")
    if not desired_payload_sha256:
        reasons.append("desired_payload_sha256_missing")
    elif not live_payload_sha256:
        reasons.append("payload_sha256_missing")
    elif live_payload_sha256 != desired_payload_sha256:
        reasons.append("payload_sha256_mismatch")

    desired_python_sha256 = str(desired.get("python_sha256") or "")
    if desired_python_sha256:
        live_python_sha256 = str(live.get("python_sha256") or "")
        if not live_python_sha256:
            reasons.append("python_sha256_missing")
        elif live_python_sha256 != desired_python_sha256:
            reasons.append("python_sha256_mismatch")

    desired_plist_sha256 = str(desired.get("plist_sha256") or "")
    if desired_plist_sha256:
        live_plist_sha256 = str(live.get("plist_sha256") or "")
        if not live_plist_sha256:
            reasons.append("plist_sha256_missing")
        elif live_plist_sha256 != desired_plist_sha256:
            reasons.append("plist_sha256_mismatch")

    pid = live.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        reasons.append("pid_missing")

    live_session_count = live.get("live_session_count")
    if (
        not isinstance(live_session_count, int)
        or isinstance(live_session_count, bool)
        or live_session_count < 0
    ):
        reasons.append("live_session_count_missing")

    restart_blocker_count = live.get("restart_blocker_count")
    if (
        not isinstance(restart_blocker_count, int)
        or isinstance(restart_blocker_count, bool)
        or restart_blocker_count < 0
    ):
        reasons.append("restart_blocker_count_missing")
    elif (
        isinstance(live_session_count, int)
        and not isinstance(live_session_count, bool)
        and restart_blocker_count < live_session_count
    ):
        reasons.append("restart_blocker_count_invalid")

    fatal_reasons = {
        "status_not_object",
        "runtime_root_missing",
        "script_path_missing",
        "protocol_version_missing",
        "protocol_version_invalid",
        "protocol_version_mismatch",
        "protocol_version_unsupported",
        "code_version_missing",
        "payload_sha256_missing",
        "desired_payload_sha256_missing",
        "pid_missing",
        "live_session_count_missing",
        "restart_blocker_count_missing",
        "restart_blocker_count_invalid",
    }
    if fatal_reasons.intersection(reasons):
        return "incompatible", reasons
    return ("stale_deferred", reasons) if reasons else ("current", reasons)
