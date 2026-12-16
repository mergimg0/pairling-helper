"""Allowlisted Mac File Provider HTTP backend for Pairling iOS Files integration."""
from __future__ import annotations

import hashlib, io, json, mimetypes, os, re, secrets, shutil, stat, sys, threading, time, urllib.parse
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict
import safe_filesystem

PAIRDROP_ROOT_ID = "pairdrop"
MAX_FILEPROVIDER_READ_BYTES = 64 * 1024 * 1024
MAX_FILEPROVIDER_WRITE_BYTES = 32 * 1024 * 1024
FILEPROVIDER_STREAM_CHUNK_BYTES = 512 * 1024
_SENDFILE_CHUNK_BYTES = 4 * 1024 * 1024
_ROOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_CASE_INSENSITIVE_FS = sys.platform == "darwin"

_FORBIDDEN_HOME_SUBPATHS = (
    ".ssh", ".config", ".gnupg", ".aws", ".kube", ".pairling",
    ".claude", ".codex", ".omp", ".gemini", ".agents", ".docker", ".npmrc", ".netrc",
    "Library/Keychains", "Library/Application Support/Pairling",
    "Library/LaunchAgents", "Library/LaunchDaemons", "Library/Preferences", "Library/Cookies",
    ".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile",
)
_FORBIDDEN_ABSOLUTE_PREFIXES = (
    "/etc", "/private/etc", "/System", "/Library/Keychains",
    "/Library/LaunchAgents", "/Library/LaunchDaemons", "/var/db", "/private/var/db",
)
_FORBIDDEN_EXACT_PATHS = ("/", "/Users", "/home")
_REMOTE_AUTH_HEADERS = (
    "Authorization", "X-Pairling-Gateway", "X-Pairling-Connect-Gateway",
    "X-Pairling-Connect-Client", "X-Pairling-Forwarded-For", "Pairling-Proof",
)

FileProviderItemDict = TypedDict("FileProviderItemDict", {
    "root_id": str, "relative_path": str, "name": str, "is_dir": bool,
    "size": int, "mtime": float, "etag": str, "writable": bool, "content_type": str | None,
})
FileProviderRootDict = TypedDict("FileProviderRootDict", {
    "id": str, "name": str, "path": str, "writable": bool, "kind": str,
})
FileProviderDeleteDict = TypedDict("FileProviderDeleteDict", {
    "deleted": bool, "root_id": str, "relative_path": str,
})

class FileProviderError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

@dataclass(frozen=True, slots=True)
class AllowlistedRoot:
    id: str
    name: str
    path: Path
    writable: bool
    kind: str  # "pairdrop" or "project"

def _matches_forbidden_set(path: str, exact: frozenset[str], targets: tuple[tuple[str, str], ...]) -> bool:
    if path in exact:
        return True
    path_slash = "/" if path == "/" else path + "/"
    return any(path == t or path.startswith(t_slash) or t.startswith(path_slash) for t, t_slash in targets)

@dataclass(frozen=True, slots=True)
class _ForbiddenPathMatcher:
    exact: frozenset[str]
    targets: tuple[tuple[str, str], ...]
    exact_ci: frozenset[str]
    targets_ci: tuple[tuple[str, str], ...]

    def matches_canonical(self, real_abs: str) -> bool:
        return _matches_forbidden_set(real_abs, self.exact, self.targets) or (
            bool(self.targets_ci) and _matches_forbidden_set(real_abs.lower(), self.exact_ci, self.targets_ci)
        )

    def matches_paths(self, raw_abs: str, real_abs: str) -> bool:
        return self.matches_canonical(real_abs) if raw_abs == real_abs else (
            self.matches_canonical(raw_abs) or self.matches_canonical(real_abs)
        )

_FORBIDDEN_CACHE_LOCK = threading.Lock()
_FORBIDDEN_MATCHER_CACHE: dict[tuple[str, int | None, int | None, str], _ForbiddenPathMatcher] = {}

def _is_path_within(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False

def _dir_mtime_ns(path: str) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None
def _collect_home_targets(home_raw: str, home_real: str) -> set[str]:
    return {p for rel in _FORBIDDEN_HOME_SUBPATHS for p in (os.path.abspath(os.path.join(home_raw, rel)), os.path.realpath(os.path.join(home_real, rel)))}
def _get_forbidden_matcher(home_dir: Path | None = None) -> _ForbiddenPathMatcher:
    home_raw = os.path.abspath(str((home_dir or Path.home()).expanduser()))
    user_home_raw = os.path.abspath(str(Path.home().expanduser()))
    cache_key = (home_raw, _dir_mtime_ns(home_raw), _dir_mtime_ns(os.path.join(home_raw, "Library")), user_home_raw)
    with _FORBIDDEN_CACHE_LOCK:
        cached = _FORBIDDEN_MATCHER_CACHE.get(cache_key)
        if cached is not None:
            return cached
    home_real = os.path.realpath(home_raw)
    exact_set = set(_FORBIDDEN_EXACT_PATHS) | {home_raw, home_real}
    raw_targets = {
        p for prefix in _FORBIDDEN_ABSOLUTE_PREFIXES for p in (os.path.abspath(prefix), os.path.realpath(prefix))
    } | _collect_home_targets(home_raw, home_real)
    if home_raw != user_home_raw:
        user_home_real = os.path.realpath(user_home_raw)
        user_targets = _collect_home_targets(user_home_raw, user_home_real)
        if not any(_is_path_within(home_raw, t) or _is_path_within(home_real, t) for t in user_targets):
            exact_set.update((user_home_raw, user_home_real))
            raw_targets.update(user_targets)
    targets = tuple((t, "/" if t == "/" else t + "/") for t in sorted(raw_targets))
    exact_ci = frozenset(p.lower() for p in exact_set) if _CASE_INSENSITIVE_FS else frozenset()
    targets_ci = tuple((t, "/" if t == "/" else t + "/") for t in sorted({p.lower() for p in raw_targets})) if _CASE_INSENSITIVE_FS else ()
    matcher = _ForbiddenPathMatcher(frozenset(exact_set), targets, exact_ci, targets_ci)
    with _FORBIDDEN_CACHE_LOCK:
        if len(_FORBIDDEN_MATCHER_CACHE) >= 64:
            _FORBIDDEN_MATCHER_CACHE.clear()
        _FORBIDDEN_MATCHER_CACHE[cache_key] = matcher
    return matcher

def is_forbidden_path(candidate: Path, *, home_dir: Path | None = None) -> bool:
    """Return True if `candidate` (raw or resolved) overlaps or contains a sensitive path."""
    raw_abs = os.path.abspath(os.path.expanduser(str(candidate)))
    return _get_forbidden_matcher(home_dir).matches_paths(raw_abs, os.path.realpath(raw_abs))

def validate_relative_path(raw_rel: str) -> list[str]:
    if not raw_rel:
        return []
    if "\x00" in raw_rel or "\\" in raw_rel or raw_rel.startswith("/"):
        raise FileProviderError(403, "path_forbidden", "Invalid or absolute path is forbidden.")
    parts = [part for part in raw_rel.split("/") if part != ""]
    if any(part in (".", "..") for part in parts):
        raise FileProviderError(403, "path_forbidden", "Path traversal is forbidden.")
    return parts

def _map_unsafe_fs_error(exc: Exception) -> FileProviderError:
    msg = str(exc)
    return FileProviderError(403, "symlink_forbidden" if "symlink" in msg.lower() else "path_forbidden", msg or "Unsafe path.")

def _write_all_fd(fd: int, data: bytes | memoryview) -> None:
    view, offset = memoryview(data), 0
    while offset < len(view):
        chunk = view[offset : min(len(view), offset + FILEPROVIDER_STREAM_CHUNK_BYTES)]
        written = 0
        while written < len(chunk):
            n = os.write(fd, chunk[written:])
            if n <= 0:
                raise OSError("short write to file descriptor")
            written += n
        offset += len(chunk)

def _assert_writable_regular_target(parent_fd: int, target_name: str) -> None:
    try:
        st = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise FileProviderError(403, "symlink_forbidden", "Symbolic links cannot be overwritten.")
    if stat.S_ISDIR(st.st_mode):
        raise FileProviderError(409, "path_conflict", "A directory already exists at that path.")
    if not stat.S_ISREG(st.st_mode):
        raise FileProviderError(403, "path_forbidden", "Target is not a regular file.")

def _atomic_write_in_dir_fd(parent_fd: int, target_name: str, writer_fn: Callable[[int], None], *, mode: int = 0o600) -> os.stat_result:
    if not target_name or target_name in (".", "..") or "/" in target_name or "\x00" in target_name:
        raise FileProviderError(400, "invalid_path", "Invalid target file name.")
    _assert_writable_regular_target(parent_fd, target_name)
    tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    tmp_name = f".pairling-fp.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    tmp_fd, replaced = os.open(tmp_name, tmp_flags, mode, dir_fd=parent_fd), False
    try:
        os.fchmod(tmp_fd, mode)
        writer_fn(tmp_fd)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        _assert_writable_regular_target(parent_fd, target_name)
        os.replace(tmp_name, target_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        os.fsync(parent_fd)
        return os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
    except Exception:
        if tmp_fd >= 0:
            with suppress(OSError):
                os.close(tmp_fd)
        if not replaced:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
        raise

def _open_or_create_parent_fd(parent: Path, *, root_real: str, create_mode: int) -> int:
    try:
        return safe_filesystem.open_directory_fd(parent, root=root_real)
    except FileNotFoundError:
        try:
            return safe_filesystem.ensure_directory_fd(parent, root=root_real, mode=create_mode)
        except (safe_filesystem.UnsafeFilesystemPath, NotADirectoryError, PermissionError) as exc:
            raise _map_unsafe_fs_error(exc) from exc
    except (safe_filesystem.UnsafeFilesystemPath, NotADirectoryError, PermissionError) as exc:
        raise _map_unsafe_fs_error(exc) from exc

class FileProviderRegistry:
    """Persists explicitly allowlisted Mac project roots and enforces path safety."""

    def __init__(self, config_path: Path, pairdrop_dir: Path, *, home_dir: Path | None = None):
        self.config_path, self.pairdrop_dir, self.home_dir = config_path, pairdrop_dir, home_dir or Path.home()

    def _validate_project_entry(self, *, path_str: str, name: object, writable: bool, root_id: object) -> AllowlistedRoot:
        raw_trimmed = str(path_str or "").strip()
        if not raw_trimmed or "\x00" in raw_trimmed:
            raise FileProviderError(400, "invalid_path", "Folder path is required.")
        candidate = Path(os.path.expanduser(raw_trimmed))
        if is_forbidden_path(candidate, home_dir=self.home_dir):
            raise FileProviderError(403, "path_forbidden", "This folder cannot be exposed through Pairling File Provider.")
        resolved = Path(os.path.realpath(str(candidate)))
        if is_forbidden_path(resolved, home_dir=self.home_dir):
            raise FileProviderError(403, "path_forbidden", "This folder resolves into a protected directory.")
        if not resolved.exists() or not resolved.is_dir():
            raise FileProviderError(404, "not_found", "Allowlisted folder does not exist.")
        rid = str(root_id or "").strip() or f"proj-{hashlib.sha256(str(resolved).encode('utf-8')).hexdigest()[:12]}"
        if rid == PAIRDROP_ROOT_ID or not _ROOT_ID_RE.match(rid):
            raise FileProviderError(400, "invalid_root_id", "Invalid project root identifier.")
        return AllowlistedRoot(rid, str(name or "").strip() or resolved.name, resolved, bool(writable), "project")

    def _load_project_roots(self) -> list[AllowlistedRoot]:
        if not self.config_path.exists():
            return []
        try:
            raw = json.loads(self.config_path.read_text("utf-8"))
        except (OSError, ValueError):
            return []
        entries = raw.get("roots") if isinstance(raw, dict) else []
        if not isinstance(entries, list):
            return []
        result: list[AllowlistedRoot] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            rid, raw_path = str(entry.get("id") or "").strip(), str(entry.get("path") or "").strip()
            if not rid or rid == PAIRDROP_ROOT_ID or not _ROOT_ID_RE.match(rid) or not raw_path:
                continue
            resolved = Path(os.path.realpath(os.path.expanduser(raw_path)))
            if is_forbidden_path(resolved, home_dir=self.home_dir) or not resolved.exists() or not resolved.is_dir():
                continue
            result.append(AllowlistedRoot(rid, str(entry.get("name") or "").strip() or resolved.name, resolved, bool(entry.get("writable", False)), "project"))
        return result
    def list_roots(self) -> list[AllowlistedRoot]:
        self.pairdrop_dir.mkdir(parents=True, exist_ok=True)
        return [AllowlistedRoot(PAIRDROP_ROOT_ID, "PairDrop Vault", Path(os.path.realpath(str(self.pairdrop_dir))), True, "pairdrop"), *self._load_project_roots()]
    def register_project_root(self, *, path_str: str, name: str | None = None, writable: bool = False, root_id: str | None = None) -> AllowlistedRoot:
        entry = self._validate_project_entry(path_str=path_str, name=name, writable=writable, root_id=root_id)
        existing = [r for r in self._load_project_roots() if r.id != entry.id and r.path != entry.path]
        existing.append(entry)
        self._write_project_roots(existing)
        return entry
    def replace_project_roots(self, entries: Sequence[object]) -> list[AllowlistedRoot]:
        validated: list[AllowlistedRoot] = []
        seen_ids, seen_paths = set(), set()
        for raw_entry in entries:
            if not isinstance(raw_entry, dict):
                raise FileProviderError(400, "invalid_root", "Each root entry must be a JSON object.")
            entry = self._validate_project_entry(
                path_str=str(raw_entry.get("path") or ""), name=raw_entry.get("name"),
                writable=bool(raw_entry.get("writable", False)), root_id=raw_entry.get("id"),
            )
            if entry.id not in seen_ids and entry.path not in seen_paths:
                seen_ids.add(entry.id)
                seen_paths.add(entry.path)
                validated.append(entry)
        self._write_project_roots(validated)
        return self.list_roots()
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

    def _write_project_roots(self, roots: Sequence[AllowlistedRoot]) -> None:
        parent = self.config_path.parent
        if os.path.islink(str(parent)):
            raise FileProviderError(403, "symlink_forbidden", "Config directory cannot be a symlink.")
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent_real = os.path.realpath(str(parent))
        encoded = json.dumps({
            "schema_version": 1, "updated_at": time.time(),
            "roots": [{"id": r.id, "name": r.name, "path": str(r.path), "writable": r.writable} for r in roots],
        }, indent=2).encode("utf-8")
        try:
            parent_fd = safe_filesystem.open_directory_fd(parent_real, root=parent_real)
        except (safe_filesystem.UnsafeFilesystemPath, NotADirectoryError, PermissionError) as exc:
            raise _map_unsafe_fs_error(exc) from exc
        try:
            _atomic_write_in_dir_fd(parent_fd, self.config_path.name, lambda fd: _write_all_fd(fd, encoded), mode=0o600)
        finally:
            os.close(parent_fd)

    def get_root(self, root_id: str) -> AllowlistedRoot:
        for root in self.list_roots():
            if root.id == root_id:
                return root
        raise FileProviderError(404, "root_not_found", f"Unknown File Provider root: {root_id}")

    def resolve_safe_target(self, root_id: str, raw_relative_path: str, *, for_write: bool = False) -> tuple[AllowlistedRoot, Path, str]:
        root = self.get_root(root_id)
        if for_write and not root.writable:
            raise FileProviderError(403, "root_read_only", f"Root '{root.name}' is read-only. Enable write access on the Mac first.")
        parts = validate_relative_path(raw_relative_path)
        root_real = os.path.realpath(str(root.path))
        forbidden = None if root.kind == "pairdrop" else _get_forbidden_matcher(self.home_dir)
        if forbidden is not None and forbidden.matches_canonical(root_real):
            raise FileProviderError(403, "path_forbidden", "Root path is forbidden.")
        current = Path(root_real)
        for idx, segment in enumerate(parts):
            current = current / segment
            if os.path.lexists(str(current)) and os.path.islink(str(current)):
                raise FileProviderError(403, "symlink_forbidden", "Symbolic links cannot be accessed through Pairling File Provider.")
            if os.path.exists(str(current)):
                seg_real = os.path.realpath(str(current))
                if not _is_path_within(seg_real, root_real) or (forbidden is not None and forbidden.matches_canonical(seg_real)):
                    raise FileProviderError(403, "path_forbidden", "Target path is forbidden.")
            elif idx < len(parts) - 1 and not for_write:
                raise FileProviderError(404, "not_found", "Parent directory not found.")
        final_real = os.path.realpath(str(current))
        if not _is_path_within(final_real, root_real) or (forbidden is not None and forbidden.matches_canonical(final_real)):
            raise FileProviderError(403, "path_forbidden", "Target path is forbidden.")
        return root, current, "/".join(parts)

    def _describe_item_from_stat(self, root: AllowlistedRoot, name: str, rel_path: str, st: os.stat_result) -> FileProviderItemDict:
        is_dir = stat.S_ISDIR(st.st_mode)
        etag = hashlib.sha256(f"{root.id}:{rel_path}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8")).hexdigest()[:24]
        mime = None if is_dir else (mimetypes.guess_type(name)[0] or "application/octet-stream")
        return {
            "root_id": root.id, "relative_path": rel_path, "name": root.name if rel_path == "" else name,
            "is_dir": is_dir, "size": 0 if is_dir else int(st.st_size), "mtime": float(st.st_mtime),
            "etag": etag, "writable": root.writable, "content_type": mime,
        }

    def describe_item(self, root: AllowlistedRoot, target: Path, rel_path: str) -> FileProviderItemDict:
        return self._describe_item_from_stat(root, target.name, rel_path, os.lstat(str(target)))

    def list_directory(self, root_id: str, raw_relative_path: str = "") -> list[FileProviderItemDict]:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=False)
        root_real, target_real = os.path.realpath(str(root.path)), os.path.realpath(str(target))
        try:
            dir_fd = safe_filesystem.open_directory_fd(target_real, root=root_real)
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise FileProviderError(404, "not_found", "Directory not found.") from exc
        except (safe_filesystem.UnsafeFilesystemPath, PermissionError) as exc:
            raise _map_unsafe_fs_error(exc) from exc
        forbidden = None if root.kind == "pairdrop" else _get_forbidden_matcher(self.home_dir)
        root_slash = "/" if root_real == "/" else root_real + "/"
        target_prefix = "/" if target_real == "/" else target_real + "/"
        rel_prefix = f"{rel}/" if rel else ""
        entries: list[tuple[str, os.stat_result]] = []
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    entry_real = target_prefix + entry.name
                    if (entry_real != root_real and not entry_real.startswith(root_slash)) or (
                        forbidden is not None and forbidden.matches_canonical(entry_real)
                    ):
                        continue
                    entries.append((entry.name, st))
        finally:
            os.close(dir_fd)
        entries.sort(key=lambda pair: pair[0].lower())
        return [self._describe_item_from_stat(root, name, rel_prefix + name, st) for name, st in entries]

    @contextmanager
    def open_file_for_read(self, root_id: str, raw_relative_path: str) -> Iterator[tuple[io.FileIO, FileProviderItemDict]]:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=False)
        try:
            fd = safe_filesystem.open_regular_file_fd(target, root=os.path.realpath(str(root.path)))
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError) as exc:
            raise FileProviderError(404, "not_found", "File not found.") from exc
        except (safe_filesystem.UnsafeFilesystemPath, PermissionError) as exc:
            raise _map_unsafe_fs_error(exc) from exc
        try:
            st = os.fstat(fd)
            if st.st_size > MAX_FILEPROVIDER_READ_BYTES:
                raise FileProviderError(413, "file_too_large", "File exceeds File Provider read limit.")
            meta, handle = self._describe_item_from_stat(root, target.name, rel, st), os.fdopen(fd, "rb", buffering=0)
        except Exception:
            os.close(fd)
            raise
        try:
            yield handle, meta
        finally:
            handle.close()

    def read_file(self, root_id: str, raw_relative_path: str) -> tuple[bytes, FileProviderItemDict]:
        with self.open_file_for_read(root_id, raw_relative_path) as (fh, meta):
            data = fh.read(MAX_FILEPROVIDER_READ_BYTES + 1)
        if len(data) > MAX_FILEPROVIDER_READ_BYTES:
            raise FileProviderError(413, "file_too_large", "File exceeds File Provider read limit.")
        return data, meta

    def _write_with_fn(self, root_id: str, raw_relative_path: str, writer_fn: Callable[[int], None]) -> FileProviderItemDict:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=True)
        if not rel:
            raise FileProviderError(400, "invalid_path", "Target file path is required.")
        parent_fd = _open_or_create_parent_fd(target.parent, root_real=os.path.realpath(str(root.path)), create_mode=0o700 if root.kind == "pairdrop" else 0o755)
        try:
            st = _atomic_write_in_dir_fd(parent_fd, target.name, writer_fn, mode=0o600)
        finally:
            os.close(parent_fd)
        return self._describe_item_from_stat(root, target.name, rel, st)

    def write_file(self, root_id: str, raw_relative_path: str, data: bytes) -> FileProviderItemDict:
        if len(data) > MAX_FILEPROVIDER_WRITE_BYTES:
            raise FileProviderError(413, "file_too_large", "File exceeds File Provider write limit.")
        return self._write_with_fn(root_id, raw_relative_path, lambda fd: _write_all_fd(fd, data))

    def write_file_stream(self, root_id: str, raw_relative_path: str, stream: Any, *, expected_length: int) -> FileProviderItemDict:
        if expected_length < 0 or expected_length > MAX_FILEPROVIDER_WRITE_BYTES:
            raise FileProviderError(413, "file_too_large", "File exceeds File Provider write limit.")
        def _pump(fd: int) -> None:
            remaining = expected_length
            while remaining > 0:
                chunk = stream.read(min(FILEPROVIDER_STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    raise FileProviderError(400, "truncated_body", f"Write body ended after {expected_length - remaining} of {expected_length} bytes.")
                _write_all_fd(fd, chunk)
                remaining -= len(chunk)
        return self._write_with_fn(root_id, raw_relative_path, _pump)

    def create_directory(self, root_id: str, raw_relative_path: str) -> FileProviderItemDict:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=True)
        if not rel:
            raise FileProviderError(400, "invalid_path", "Directory path is required.")
        if os.path.lexists(str(target)) and not os.path.isdir(str(target)):
            raise FileProviderError(409, "path_conflict", "A file already exists at that path.")
        dir_fd = _open_or_create_parent_fd(target, root_real=os.path.realpath(str(root.path)), create_mode=0o700 if root.kind == "pairdrop" else 0o755)
        try:
            st = os.fstat(dir_fd)
        finally:
            os.close(dir_fd)
        return self._describe_item_from_stat(root, target.name, rel, st)

    def delete_item(self, root_id: str, raw_relative_path: str) -> FileProviderDeleteDict:
        root, target, rel = self.resolve_safe_target(root_id, raw_relative_path, for_write=True)
        if not rel:
            raise FileProviderError(403, "root_protected", "Cannot delete a File Provider root directory.")
        if not os.path.lexists(str(target)):
            raise FileProviderError(404, "not_found", "Item not found.")
        if os.path.islink(str(target)):
            raise FileProviderError(403, "symlink_forbidden", "Symbolic links cannot be deleted through File Provider.")
        if target.is_dir():
            root_real = os.path.realpath(str(root.path))
            for dirpath, dirnames, filenames in os.walk(str(target), followlinks=False):
                for name in (*dirnames, *filenames):
                    child = os.path.join(dirpath, name)
                    if os.path.islink(child):
                        raise FileProviderError(403, "symlink_forbidden", "Directory contains a symbolic link.")
                    if not _is_path_within(os.path.realpath(child), root_real):
                        raise FileProviderError(403, "path_forbidden", "Nested item escapes root.")
            shutil.rmtree(str(target))
        else:
            os.unlink(str(target))
        return {"deleted": True, "root_id": root.id, "relative_path": rel}

    def rename_item(self, root_id: str, raw_from_path: str, raw_to_path: str, *, overwrite: bool = False) -> FileProviderItemDict:
        root, src, src_rel = self.resolve_safe_target(root_id, raw_from_path, for_write=True)
        _, dst, dst_rel = self.resolve_safe_target(root_id, raw_to_path, for_write=True)
        if not src_rel or not dst_rel:
            raise FileProviderError(400, "invalid_path", "Source and destination paths are required.")
        if not os.path.lexists(str(src)):
            raise FileProviderError(404, "not_found", "Source item not found.")
        if src == dst:
            return self.describe_item(root, src, src_rel)
        if os.path.lexists(str(dst)):
            if os.path.islink(str(dst)):
                raise FileProviderError(403, "symlink_forbidden", "Cannot overwrite a symbolic link.")
            if not overwrite:
                raise FileProviderError(409, "already_exists", "Destination path already exists.")
        root_real, create_mode = os.path.realpath(str(root.path)), 0o700 if root.kind == "pairdrop" else 0o755
        src_fd = _open_or_create_parent_fd(src.parent, root_real=root_real, create_mode=create_mode)
        dst_fd = -1
        try:
            dst_fd = _open_or_create_parent_fd(dst.parent, root_real=root_real, create_mode=create_mode)
            os.replace(src.name, dst.name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
            os.fsync(dst_fd)
            st = os.stat(dst.name, dir_fd=dst_fd, follow_symlinks=False)
        finally:
            os.close(src_fd)
            if dst_fd >= 0:
                os.close(dst_fd)
        return self._describe_item_from_stat(root, dst.name, dst_rel, st)

# ---- HTTP Handler Integration (delegated from companiond/pairlingd.py) ----
def _registry_for_handler(handler: Any) -> FileProviderRegistry:
    from runtime_paths import app_support_root, pairdrop_root
    return FileProviderRegistry(config_path=app_support_root() / "fileprovider_roots.json", pairdrop_dir=pairdrop_root())
def _is_local_control_request(handler: Any) -> bool:
    server = getattr(handler, "server", None)
    if server is not None:
        return bool(getattr(server, "pairling_local_control", False))
    if getattr(handler, "pairling_auth", None) is not None:
        return False
    headers = getattr(handler, "headers", None)
    if headers is not None and any(headers.get(name) for name in _REMOTE_AUTH_HEADERS):
        return False
    return urllib.parse.urlsplit(str(getattr(handler, "path", "") or "")).path == "/local/fileprovider/roots"

def _send_fp_error(handler: Any, exc: FileProviderError) -> None:
    handler._send_json({"ok": False, "error": {"code": exc.code, "message": exc.message}}, status=exc.status)
def _run_fp(handler: Any, fn: Callable[[], None]) -> None:
    try:
        fn()
    except FileProviderError as exc:
        _send_fp_error(handler, exc)
def _serialize_root(root: AllowlistedRoot) -> FileProviderRootDict:
    return {"id": root.id, "name": root.name, "path": str(root.path), "writable": root.writable, "kind": root.kind}
def _read_json_dict(handler: Any) -> Mapping[str, object]:
    try:
        body = handler._read_json_object()
    except ValueError as exc:
        raise FileProviderError(400, "invalid_body", str(exc) or "JSON object required.") from exc
    if not isinstance(body, dict):
        raise FileProviderError(400, "invalid_body", "JSON object required.")
    return body
def _extract_root_and_path(handler: Any, query: Mapping[str, list[str]]) -> tuple[str, str]:
    root_id, rel_path = (query.get("root") or [""])[0].strip(), (query.get("path") or [""])[0]
    if not root_id or not rel_path:
        try:
            body = handler._read_json_object()
        except ValueError:
            body = {}
        if isinstance(body, dict):
            root_id, rel_path = root_id or str(body.get("root") or "").strip(), rel_path or str(body.get("path") or "")
    return root_id, rel_path
def _stream_file_to_handler(handler: Any, fh: io.FileIO, length: int) -> int:
    if length <= 0:
        return 0
    wfile, out_sock, sent_total = handler.wfile, getattr(handler, "connection", None), 0
    if hasattr(os, "sendfile") and out_sock is not None and hasattr(out_sock, "fileno") and hasattr(fh, "fileno") and hasattr(wfile, "flush"):
        try:
            in_fd, out_fd = fh.fileno(), int(out_sock.fileno())
            wfile.flush()
            while sent_total < length:
                sent = os.sendfile(out_fd, in_fd, sent_total, min(_SENDFILE_CHUNK_BYTES, length - sent_total))
                if sent == 0:
                    break
                sent_total += sent
            return sent_total
        except (BrokenPipeError, ConnectionResetError):
            raise
        except (AttributeError, io.UnsupportedOperation, OSError):
            if sent_total > 0:
                fh.seek(sent_total)
    remaining = length - sent_total
    while remaining > 0:
        chunk = fh.read(min(FILEPROVIDER_STREAM_CHUNK_BYTES, remaining))
        if not chunk:
            break
        wfile.write(chunk)
        n = len(chunk)
        del chunk
        sent_total += n
        remaining -= n
    return sent_total
def handle_get_roots(handler: Any) -> None:
    _run_fp(handler, lambda: handler._send_json({"ok": True, "roots": [_serialize_root(r) for r in _registry_for_handler(handler).list_roots()]}, status=200))
def handle_get_list(handler: Any, query: Mapping[str, list[str]]) -> None:
    _run_fp(handler, lambda: handler._send_json({"ok": True, "items": _registry_for_handler(handler).list_directory((query.get("root") or [""])[0].strip(), (query.get("path") or [""])[0])}, status=200))
def handle_get_item(handler: Any, query: Mapping[str, list[str]]) -> None:
    def _do() -> None:
        reg = _registry_for_handler(handler)
        root, target, rel = reg.resolve_safe_target((query.get("root") or [""])[0].strip(), (query.get("path") or [""])[0], for_write=False)
        if not target.exists():
            raise FileProviderError(404, "not_found", "Item not found.")
        handler._send_json({"ok": True, "item": reg.describe_item(root, target, rel)}, status=200)
    _run_fp(handler, _do)
def handle_get_read(handler: Any, query: Mapping[str, list[str]]) -> None:
    def _do() -> None:
        with _registry_for_handler(handler).open_file_for_read((query.get("root") or [""])[0].strip(), (query.get("path") or [""])[0]) as (fh, meta):
            byte_size = int(meta["size"])
            handler.send_response(200)
            handler.send_header("Content-Type", meta.get("content_type") or "application/octet-stream")
            handler.send_header("Content-Length", str(byte_size))
            handler.send_header("ETag", f'"{meta["etag"]}"')
            handler.end_headers()
            if getattr(handler, "command", "GET") == "HEAD" or byte_size <= 0:
                return
            try:
                if _stream_file_to_handler(handler, fh, byte_size) != byte_size:
                    handler.close_connection = True
            except (BrokenPipeError, ConnectionResetError):
                handler.close_connection = True
    _run_fp(handler, _do)
def handle_post_roots(handler: Any) -> None:
    def _do() -> None:
        if not _is_local_control_request(handler):
            raise FileProviderError(403, "local_control_required", "File Provider roots can only be modified from the local Mac control socket.")
        body, reg = _read_json_dict(handler), _registry_for_handler(handler)
        if "roots" in body:
            raw_roots = body.get("roots")
            if not isinstance(raw_roots, list):
                raise FileProviderError(400, "invalid_body", "roots must be a JSON array.")
            handler._send_json({"ok": True, "roots": [_serialize_root(r) for r in reg.replace_project_roots(raw_roots)]}, status=200)
            return
        if str(body.get("action") or "upsert").strip().lower() == "remove":
            handler._send_json({"ok": True, "removed": True, "id": reg.remove_project_root(root_id=str(body.get("id") or ""))}, status=200)
            return
        created = reg.register_project_root(
            path_str=str(body.get("path") or ""), name=str(body["name"]) if body.get("name") is not None else None,
            writable=bool(body.get("writable", False)), root_id=str(body["id"]) if body.get("id") is not None else None,
        )
        handler._send_json({"ok": True, "root": _serialize_root(created)}, status=200)
    _run_fp(handler, _do)
def handle_post_write(handler: Any, query: Mapping[str, list[str]]) -> None:
    def _do() -> None:
        root_id, rel_path = (query.get("root") or [""])[0].strip(), (query.get("path") or [""])[0]
        raw_cl = handler.headers.get("Content-Length") if getattr(handler, "headers", None) is not None else None
        try:
            length = int(raw_cl or "0")
        except ValueError:
            raise FileProviderError(400, "invalid_content_length", "Invalid Content-Length header.")
        if length < 0 or length > MAX_FILEPROVIDER_WRITE_BYTES:
            raise FileProviderError(413, "file_too_large", "Write payload exceeds limit.")
        reg, read_body_fn = _registry_for_handler(handler), getattr(handler, "_read_body", None)
        if callable(read_body_fn):
            try:
                data = read_body_fn()
            except FileProviderError:
                raise
            except ValueError as exc:
                raise FileProviderError(400, "invalid_body", str(exc) or "Invalid request body.") from exc
            except Exception as exc:
                status, code = getattr(exc, "status", None), getattr(exc, "code", None)
                if isinstance(status, int) and isinstance(code, str):
                    raise FileProviderError(status, code, str(getattr(exc, "message", str(exc)))) from exc
                raise
            if hasattr(handler, "_cached_body"):
                handler._cached_body = None
            meta = reg.write_file(root_id, rel_path, data)
            del data
        else:
            meta = reg.write_file_stream(root_id, rel_path, handler.rfile, expected_length=length)
        handler._send_json({"ok": True, "item": meta}, status=200)
    _run_fp(handler, _do)
def handle_post_mkdir(handler: Any, query: Mapping[str, list[str]]) -> None:
    _run_fp(handler, lambda: handler._send_json({"ok": True, "item": _registry_for_handler(handler).create_directory(*_extract_root_and_path(handler, query))}, status=200))
def handle_post_delete(handler: Any, query: Mapping[str, list[str]]) -> None:
    _run_fp(handler, lambda: handler._send_json({"ok": True, **_registry_for_handler(handler).delete_item(*_extract_root_and_path(handler, query))}, status=200))
def handle_post_rename(handler: Any) -> None:
    def _do() -> None:
        body = _read_json_dict(handler)
        meta = _registry_for_handler(handler).rename_item(
            str(body.get("root") or "").strip(), str(body.get("from_path") or body.get("path") or ""),
            str(body.get("to_path") or body.get("new_path") or ""), overwrite=bool(body.get("overwrite", False)),
        )
        handler._send_json({"ok": True, "item": meta}, status=200)
    _run_fp(handler, _do)
