"""Allowlisted Mac File Provider HTTP backend for Pairling iOS Files integration.

Exposes:
1. The PairDrop vault (`root="pairdrop"`), read and write.
2. Explicitly allowlisted Mac project folders (`root="project:<id>"`), read-only
   by default with per-folder opt-in write.

Security invariants:
- Never expose sensitive home or system paths (`~/.ssh`, `~/.config`, `~/.gnupg`,
  `~/.aws`, `~/.kube`, `~/Library/Keychains`, `~/.pairling`, `/etc`, `/System`,
  `/private/etc`).
- Resolve every root and target canonically via `os.path.realpath` and verify
  containment with `os.path.commonpath`.
- Reject path traversal (`..`), NUL bytes, absolute relative-paths, and EVERY
  symlink segment inside a root so symlinks pointing to `~/.ssh` or `/etc` can
  never be read or written.
- Reject writes on any project root unless `writable=True` was explicitly saved.
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PAIRDROP_ROOT_ID = "pairdrop"
MAX_FILEPROVIDER_READ_BYTES = 64 * 1024 * 1024
MAX_FILEPROVIDER_WRITE_BYTES = 32 * 1024 * 1024
_ROOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

# Absolute and home-relative directories that are ALWAYS forbidden even if
# explicitly requested or reached through a symlink.
_FORBIDDEN_HOME_SUBPATHS = (
    ".ssh",
    ".config",
    ".gnupg",
    ".aws",
    ".kube",
    ".pairling",
    "Library/Keychains",
    "Library/Application Support/Pairling",
)
_FORBIDDEN_ABSOLUTE_PREFIXES = (
    "/etc",
    "/private/etc",
    "/System",
    "/Library/Keychains",
    "/var/db",
    "/private/var/db",
)


class FileProviderError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AllowlistedRoot:
    id: str
    name: str
    path: Path
    writable: bool
    kind: str  # "pairdrop" or "project"


def _is_path_within(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False


def is_forbidden_path(candidate: Path, *, home_dir: Path | None = None) -> bool:
    """Return True if `candidate` (either raw or symlink-resolved) overlaps a
    sensitive directory such as `~/.ssh`, `~/.config`, or `/etc`."""
    home = (home_dir or Path.home()).expanduser()
    home_raw = os.path.abspath(str(home))
    home_real = os.path.realpath(home_raw)

    raw_abs = os.path.abspath(os.path.expanduser(str(candidate)))
    real_abs = os.path.realpath(raw_abs)

    forbidden_targets: list[str] = []
    for prefix in _FORBIDDEN_ABSOLUTE_PREFIXES:
        forbidden_targets.append(os.path.abspath(prefix))
        forbidden_targets.append(os.path.realpath(prefix))
    for rel in _FORBIDDEN_HOME_SUBPATHS:
        raw_sub = os.path.abspath(os.path.join(home_raw, rel))
        real_sub = os.path.realpath(os.path.join(home_real, rel))
        forbidden_targets.append(raw_sub)
        forbidden_targets.append(real_sub)

    for target in forbidden_targets:
        if _is_path_within(raw_abs, target) or _is_path_within(real_abs, target):
            return True
        # Also block registering an ancestor of ~/.ssh or /etc (e.g., / or ~ itself)
        # so the user cannot accidentally expose all of $HOME or /.
        if raw_abs in ("/", home_raw) or real_abs in ("/", home_real):
            return True
    return False


def validate_relative_path(raw_rel: str) -> list[str]:
    """Validate and split a relative path inside a root. Raises FileProviderError
    on traversal, NUL bytes, backslashes, or leading slashes."""
    if raw_rel is None or raw_rel == "":
        return []
    if "\x00" in raw_rel or "\\" in raw_rel:
        raise FileProviderError(403, "path_forbidden", "Invalid path characters.")
    if raw_rel.startswith("/"):
        raise FileProviderError(403, "path_forbidden", "Absolute paths are forbidden.")
    parts = [part for part in raw_rel.split("/") if part != ""]
    for part in parts:
        if part in (".", ".."):
            raise FileProviderError(403, "path_forbidden", "Path traversal is forbidden.")
    return parts


class FileProviderRegistry:
    """Persists explicitly allowlisted Mac project roots and enforces path safety."""

    def __init__(
        self,
        config_path: Path,
        pairdrop_dir: Path,
        *,
        home_dir: Path | None = None,
    ):
        self.config_path = config_path
        self.pairdrop_dir = pairdrop_dir
        self.home_dir = home_dir or Path.home()

    def _load_project_roots(self) -> list[AllowlistedRoot]:
        if not self.config_path.exists():
            return []
        try:
            raw = json.loads(self.config_path.read_text("utf-8"))
        except Exception:
            return []
        entries = raw.get("roots") if isinstance(raw, dict) else []
        if not isinstance(entries, list):
            return []
        result: list[AllowlistedRoot] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            rid = str(entry.get("id") or "").strip()
            name = str(entry.get("name") or "").strip()
            raw_path = str(entry.get("path") or "").strip()
            writable = bool(entry.get("writable", False))
            if not rid or rid == PAIRDROP_ROOT_ID or not _ROOT_ID_RE.match(rid):
                continue
            if not raw_path:
                continue
            resolved = Path(os.path.realpath(os.path.expanduser(raw_path)))
            if is_forbidden_path(resolved, home_dir=self.home_dir):
                continue
            if not resolved.exists() or not resolved.is_dir():
                continue
            result.append(
                AllowlistedRoot(
                    id=rid,
                    name=name or resolved.name,
                    path=resolved,
                    writable=writable,
                    kind="project",
                )
            )
        return result

    def list_roots(self) -> list[AllowlistedRoot]:
        self.pairdrop_dir.mkdir(parents=True, exist_ok=True)
        roots = [
            AllowlistedRoot(
                id=PAIRDROP_ROOT_ID,
                name="PairDrop Vault",
                path=Path(os.path.realpath(str(self.pairdrop_dir))),
                writable=True,
                kind="pairdrop",
            )
        ]
        roots.extend(self._load_project_roots())
        return roots

    def register_project_root(
        self,
        *,
        path_str: str,
        name: str | None = None,
        writable: bool = False,
        root_id: str | None = None,
    ) -> AllowlistedRoot:
        raw_trimmed = str(path_str or "").strip()
        if not raw_trimmed or "\x00" in raw_trimmed:
            raise FileProviderError(400, "invalid_path", "Folder path is required.")
        candidate = Path(os.path.expanduser(raw_trimmed))
        if is_forbidden_path(candidate, home_dir=self.home_dir):
            raise FileProviderError(
                403,
                "path_forbidden",
                "This folder cannot be exposed through Pairling File Provider.",
            )
        resolved = Path(os.path.realpath(str(candidate)))
        if is_forbidden_path(resolved, home_dir=self.home_dir):
            raise FileProviderError(
                403,
                "path_forbidden",
                "This folder resolves into a protected directory.",
            )
        if not resolved.exists() or not resolved.is_dir():
            raise FileProviderError(404, "not_found", "Allowlisted folder does not exist.")

        rid = (root_id or "").strip()
        if not rid:
            digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]
            rid = f"proj-{digest}"
        if rid == PAIRDROP_ROOT_ID or not _ROOT_ID_RE.match(rid):
            raise FileProviderError(400, "invalid_root_id", "Invalid project root identifier.")

        existing = [r for r in self._load_project_roots() if r.id != rid and r.path != resolved]
        entry = AllowlistedRoot(
            id=rid,
            name=(name or "").strip() or resolved.name,
            path=resolved,
            writable=bool(writable),
            kind="project",
        )
        existing.append(entry)
        self._write_project_roots(existing)
        return entry

    def remove_project_root(self, *, root_id: str) -> str:
        rid = str(root_id or "").strip()
        if not rid:
            raise FileProviderError(400, "invalid_root_id", "Project root identifier is required.")
        if rid == PAIRDROP_ROOT_ID:
            raise FileProviderError(403, "pairdrop_protected", "PairDrop Vault cannot be removed.")
        existing = self._load_project_roots()
        remaining = [r for r in existing if r.id != rid]
        if len(remaining) == len(existing):
            raise FileProviderError(404, "unknown_root", "Allowlisted folder not found.")
        self._write_project_roots(remaining)
        return rid

    def _write_project_roots(self, roots: list[AllowlistedRoot]) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "updated_at": time.time(),
            "roots": [
                {
                    "id": r.id,
                    "name": r.name,
                    "path": str(r.path),
                    "writable": r.writable,
                }
                for r in roots
            ],
        }
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.config_path)

    def get_root(self, root_id: str) -> AllowlistedRoot:
        for root in self.list_roots():
            if root.id == root_id:
                return root
        raise FileProviderError(404, "root_not_found", f"Unknown File Provider root: {root_id}")

    def resolve_safe_target(
        self,
        root_id: str,
        raw_relative_path: str,
        *,
        for_write: bool = False,
    ) -> tuple[AllowlistedRoot, Path, str]:
        root = self.get_root(root_id)
        if for_write and not root.writable:
            raise FileProviderError(
                403,
                "root_read_only",
                f"Root '{root.name}' is read-only. Enable write access on the Mac first.",
            )

        parts = validate_relative_path(raw_relative_path)
        root_real = os.path.realpath(str(root.path))
        if root.kind != "pairdrop" and is_forbidden_path(Path(root_real), home_dir=self.home_dir):
            raise FileProviderError(403, "path_forbidden", "Root path is forbidden.")

        current = Path(root_real)
        for idx, segment in enumerate(parts):
            current = current / segment
            # Reject symlinks at EVERY segment (even if the final file doesn't exist yet for writes).
            if os.path.lexists(str(current)) and os.path.islink(str(current)):
                raise FileProviderError(
                    403,
                    "symlink_forbidden",
                    "Symbolic links cannot be accessed through Pairling File Provider.",
                )
            # For existing intermediate segments, confirm canonical path stays inside root_real.
            if os.path.exists(str(current)):
                seg_real = os.path.realpath(str(current))
                if not _is_path_within(seg_real, root_real):
                    raise FileProviderError(403, "path_forbidden", "Resolved path escapes root.")
                if root.kind != "pairdrop" and is_forbidden_path(Path(seg_real), home_dir=self.home_dir):
                    raise FileProviderError(403, "path_forbidden", "Target path is forbidden.")
            elif idx < len(parts) - 1 and not for_write:
                raise FileProviderError(404, "not_found", "Parent directory not found.")

        final_real = os.path.realpath(str(current))
        if not _is_path_within(final_real, root_real):
            raise FileProviderError(403, "path_forbidden", "Target escapes allowlisted root.")
        if root.kind != "pairdrop" and is_forbidden_path(Path(final_real), home_dir=self.home_dir):
            raise FileProviderError(403, "path_forbidden", "Target path is forbidden.")

        normalized_rel = "/".join(parts)
        return root, current, normalized_rel

    def describe_item(self, root: AllowlistedRoot, target: Path, rel_path: str) -> dict[str, Any]:
        st = os.lstat(str(target))
        is_dir = os.path.isdir(str(target))
        etag = hashlib.sha256(
            f"{root.id}:{rel_path}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8")
        ).hexdigest()[:24]
        mime = None if is_dir else (mimetypes.guess_type(target.name)[0] or "application/octet-stream")
        return {
            "root_id": root.id,
            "relative_path": rel_path,
            "name": root.name if rel_path == "" else target.name,
            "is_dir": is_dir,
            "size": 0 if is_dir else int(st.st_size),
            "mtime": float(st.st_mtime),
            "etag": etag,
            "writable": root.writable,
            "content_type": mime,
        }

    def list_directory(self, root_id: str, raw_relative_path: str = "") -> list[dict[str, Any]]:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=False)
        if not target.exists() or not target.is_dir():
            raise FileProviderError(404, "not_found", "Directory not found.")
        items: list[dict[str, Any]] = []
        root_real = os.path.realpath(str(root.path))
        with os.scandir(str(target)) as it:
            for entry in sorted(it, key=lambda e: e.name.lower()):
                # Never expose symlinks or hidden sensitive directories.
                if entry.is_symlink():
                    continue
                entry_path = Path(entry.path)
                entry_real = os.path.realpath(str(entry_path))
                if not _is_path_within(entry_real, root_real):
                    continue
                if root.kind != "pairdrop" and is_forbidden_path(Path(entry_real), home_dir=self.home_dir):
                    continue
                child_rel = f"{rel}/{entry.name}" if rel else entry.name
                items.append(self.describe_item(root, entry_path, child_rel))
        return items

    def read_file(self, root_id: str, raw_relative_path: str) -> tuple[bytes, dict[str, Any]]:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=False)
        if not target.exists() or not target.is_file():
            raise FileProviderError(404, "not_found", "File not found.")
        st = os.lstat(str(target))
        if st.st_size > MAX_FILEPROVIDER_READ_BYTES:
            raise FileProviderError(413, "file_too_large", "File exceeds File Provider read limit.")
        data = target.read_bytes()
        return data, self.describe_item(root, target, rel)

    def write_file(self, root_id: str, raw_relative_path: str, data: bytes) -> dict[str, Any]:
        if len(data) > MAX_FILEPROVIDER_WRITE_BYTES:
            raise FileProviderError(413, "file_too_large", "File exceeds File Provider write limit.")
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=True)
        if not rel:
            raise FileProviderError(400, "invalid_path", "Target file path is required.")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".{target.name}.pairling-fp.tmp"
        tmp.write_bytes(data)
        os.replace(tmp, target)
        return self.describe_item(root, target, rel)


# ---- HTTP Handler Integration (delegated from companiond/pairlingd.py) ----

def _registry_for_handler(handler) -> FileProviderRegistry:
    from runtime_paths import app_support_root, pairdrop_root
    return FileProviderRegistry(
        config_path=app_support_root() / "fileprovider_roots.json",
        pairdrop_dir=pairdrop_root(),
    )


def _send_fp_error(handler, exc: FileProviderError):
    handler._send_json(
        exc.status,
        {"ok": False, "error": {"code": exc.code, "message": exc.message}},
    )


def handle_get_roots(handler):
    try:
        reg = _registry_for_handler(handler)
        roots = [
            {
                "id": r.id,
                "name": r.name,
                "path": str(r.path),
                "writable": r.writable,
                "kind": r.kind,
            }
            for r in reg.list_roots()
        ]
        handler._send_json(200, {"ok": True, "roots": roots})
    except FileProviderError as exc:
        _send_fp_error(handler, exc)


def handle_get_list(handler, query: dict[str, list[str]]):
    try:
        reg = _registry_for_handler(handler)
        root_id = (query.get("root") or [""])[0].strip()
        rel_path = (query.get("path") or [""])[0]
        items = reg.list_directory(root_id, rel_path)
        handler._send_json(200, {"ok": True, "items": items})
    except FileProviderError as exc:
        _send_fp_error(handler, exc)


def handle_get_item(handler, query: dict[str, list[str]]):
    try:
        reg = _registry_for_handler(handler)
        root_id = (query.get("root") or [""])[0].strip()
        rel_path = (query.get("path") or [""])[0]
        root, target, rel = reg.resolve_safe_target(root_id, rel_path, for_write=False)
        if not target.exists():
            raise FileProviderError(404, "not_found", "Item not found.")
        handler._send_json(200, {"ok": True, "item": reg.describe_item(root, target, rel)})
    except FileProviderError as exc:
        _send_fp_error(handler, exc)


def handle_get_read(handler, query: dict[str, list[str]]):
    try:
        reg = _registry_for_handler(handler)
        root_id = (query.get("root") or [""])[0].strip()
        rel_path = (query.get("path") or [""])[0]
        data, meta = reg.read_file(root_id, rel_path)
        handler.send_response(200)
        handler.send_header("Content-Type", meta.get("content_type") or "application/octet-stream")
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("ETag", f'"{meta["etag"]}"')
        handler.end_headers()
        handler.wfile.write(data)
    except FileProviderError as exc:
        _send_fp_error(handler, exc)


def handle_post_roots(handler):
    try:
        body = handler._read_json_body()
        if not isinstance(body, dict):
            raise FileProviderError(400, "invalid_body", "JSON object required.")
        reg = _registry_for_handler(handler)
        action = str(body.get("action") or "upsert").strip().lower()
        if action == "remove":
            removed_id = reg.remove_project_root(root_id=str(body.get("id") or ""))
            handler._send_json(200, {"ok": True, "removed": True, "id": removed_id})
            return
        created = reg.register_project_root(
            path_str=str(body.get("path") or ""),
            name=body.get("name"),
            writable=bool(body.get("writable", False)),
            root_id=body.get("id"),
        )
        handler._send_json(
            200,
            {
                "ok": True,
                "root": {
                    "id": created.id,
                    "name": created.name,
                    "path": str(created.path),
                    "writable": created.writable,
                    "kind": created.kind,
                },
            },
        )
    except FileProviderError as exc:
        _send_fp_error(handler, exc)


def handle_post_write(handler, query: dict[str, list[str]]):
    try:
        root_id = (query.get("root") or [""])[0].strip()
        rel_path = (query.get("path") or [""])[0]
        length = int(handler.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_FILEPROVIDER_WRITE_BYTES:
            raise FileProviderError(413, "file_too_large", "Write payload exceeds limit.")
        data = handler.rfile.read(length) if length > 0 else b""
        reg = _registry_for_handler(handler)
        meta = reg.write_file(root_id, rel_path, data)
        handler._send_json(200, {"ok": True, "item": meta})
    except FileProviderError as exc:
        _send_fp_error(handler, exc)
