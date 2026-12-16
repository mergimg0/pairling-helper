"""Bounded, symlink-safe filesystem scanning and LRU markdown signature collection."""

from __future__ import annotations

import errno
import os
import stat
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import cast

MD_TREE_DIR_CACHE_LOCK = threading.Lock()
MD_TREE_DIR_CACHE_MAX = 4096
MD_TREE_DIR_CACHE: OrderedDict[
    tuple[str, int, int, int], tuple[tuple[str, ...], tuple[str, ...]],
] = OrderedDict()


def path_is_relative_to(path: Path, root: Path) -> bool:
    try:
        _ = path.relative_to(root)
        return True
    except ValueError:
        return False


def _o_flag(name: str) -> int:
    raw = cast(object, getattr(os, name, 0))
    return raw if isinstance(raw, int) else 0


def _append_dir_match(
    dir_path: Path,
    dir_name: str,
    dir_stat: os.stat_result,
    *,
    directory_name: str | None,
    depth: int,
    max_depth: int,
    max_results: int,
    seen_dirs: set[tuple[int, int]],
    pending: list[tuple[Path, int]],
    results: list[Path],
) -> bool:
    dir_key = (int(dir_stat.st_dev), int(dir_stat.st_ino))
    if directory_name is not None and dir_name == directory_name:
        results.append(dir_path)
        if len(results) >= max_results:
            return True
    if depth < max_depth and dir_key not in seen_dirs:
        seen_dirs.add(dir_key)
        pending.append((dir_path, depth + 1))
    return False


def bounded_invocation_scan(
    root: Path,
    *,
    file_name: str | None = None,
    suffix: str | None = None,
    directory_name: str | None = None,
    max_depth: int,
    max_results: int,
    max_scan_entries: int,
    allow_cross_root_symlinks: bool = False,
    allowed_symlink_roots_fn: Callable[[], Sequence[Path]],
    match_allowed_root_fn: Callable[[Path, Sequence[Path]], Path | None],
) -> list[Path]:
    """Enumerate invocation metadata within allowlisted roots and bounded depth."""
    try:
        root_resolved = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return []
    allowed_roots: Sequence[Path] = allowed_symlink_roots_fn() if allow_cross_root_symlinks else ()
    results: list[Path] = []
    seen_dirs: set[tuple[int, int]] = set()
    try:
        st_root = os.stat(root_resolved)
        seen_dirs.add((int(st_root.st_dev), int(st_root.st_ino)))
    except OSError:
        return []
    pending: list[tuple[Path, int]] = [(root_resolved, 0)]
    entries_seen = 0
    while pending and entries_seen < max_scan_entries:
        directory, depth = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    entries_seen += 1
                    if entries_seen > max_scan_entries:
                        break
                    try:
                        entry_path = Path(entry.path)
                        if entry.is_symlink():
                            if not allowed_roots:
                                continue
                            resolved_target = entry_path.resolve(strict=True)
                            if (
                                not path_is_relative_to(resolved_target, root_resolved)
                                and match_allowed_root_fn(resolved_target, allowed_roots) is None
                            ):
                                continue
                            target_stat = os.stat(resolved_target)
                            if stat.S_ISDIR(target_stat.st_mode):
                                if _append_dir_match(
                                    resolved_target, entry.name, target_stat,
                                    directory_name=directory_name, depth=depth,
                                    max_depth=max_depth, max_results=max_results,
                                    seen_dirs=seen_dirs, pending=pending, results=results,
                                ):
                                    return sorted(results, key=str)
                                continue
                            if not stat.S_ISREG(target_stat.st_mode):
                                continue
                            candidate_path = resolved_target
                        else:
                            if entry.is_dir(follow_symlinks=False):
                                dir_stat = entry.stat(follow_symlinks=False)
                                if _append_dir_match(
                                    entry_path, entry.name, dir_stat,
                                    directory_name=directory_name, depth=depth,
                                    max_depth=max_depth, max_results=max_results,
                                    seen_dirs=seen_dirs, pending=pending, results=results,
                                ):
                                    return sorted(results, key=str)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            candidate_path = entry_path
                    except OSError:
                        continue
                    if file_name is not None and candidate_path.name != file_name:
                        continue
                    if suffix is not None and not candidate_path.name.endswith(suffix):
                        continue
                    results.append(candidate_path)
                    if len(results) >= max_results:
                        return sorted(results, key=str)
        except OSError:
            continue
    return sorted(results, key=str)


def read_invocation_file_nofollow(
    root: Path, path: Path, *, max_file_size: int,
) -> tuple[str, os.stat_result]:
    """Read one scanner result through no-follow directory descriptors."""
    root_resolved = root.resolve(strict=True)
    try:
        relative = path.relative_to(root)
    except ValueError:
        relative = path.relative_to(root_resolved)
    if not relative.parts:
        raise OSError(errno.EINVAL, "invocation path is empty")
    directory_flags = os.O_RDONLY | _o_flag("O_DIRECTORY") | _o_flag("O_NOFOLLOW")
    file_flags = os.O_RDONLY | _o_flag("O_NOFOLLOW")
    directory_fd = os.open(root_resolved, directory_flags)
    try:
        for component in relative.parts[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(relative.parts[-1], file_flags, dir_fd=directory_fd)
        try:
            stat_result = os.fstat(file_fd)
            if not stat.S_ISREG(stat_result.st_mode):
                raise OSError(errno.EINVAL, "invocation path is not a regular file")
            with os.fdopen(file_fd, "r", errors="replace", closefd=False) as stream:
                text = stream.read(max_file_size + 1)
            if len(text.encode("utf-8", errors="replace")) > max_file_size:
                raise OSError(errno.EFBIG, "invocation file exceeds size limit")
            return text, stat_result
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def read_invocation_file_allowlisted(
    primary_root: Path,
    path: Path,
    *,
    max_file_size: int,
    allowed_symlink_roots_fn: Callable[[], Sequence[Path]],
    match_allowed_root_fn: Callable[[Path, Sequence[Path]], Path | None],
) -> tuple[str, os.stat_result]:
    """Read an invocation file via no-follow FDs under primary_root or an allowlisted skill root."""
    try:
        return read_invocation_file_nofollow(primary_root, path, max_file_size=max_file_size)
    except (OSError, ValueError):
        resolved = path.resolve(strict=True)
        matched_root = match_allowed_root_fn(resolved, allowed_symlink_roots_fn())
        if matched_root is None:
            raise
        return read_invocation_file_nofollow(matched_root, resolved, max_file_size=max_file_size)


def scan_cached_md_dir_step(dir_path: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        st = os.stat(dir_path)
    except OSError:
        return (), ()
    if not stat.S_ISDIR(st.st_mode):
        return (), ()
    cache_key = (dir_path, int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns))
    with MD_TREE_DIR_CACHE_LOCK:
        cached = MD_TREE_DIR_CACHE.get(cache_key)
        if cached is not None:
            MD_TREE_DIR_CACHE.move_to_end(cache_key)
            return cached
    subdirs: list[str] = []
    md_files: list[str] = []
    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                name = entry.name
                try:
                    if entry.is_dir(follow_symlinks=True):
                        subdirs.append(entry.path)
                    elif name.endswith(".md") and entry.is_file(follow_symlinks=True):
                        md_files.append(entry.path)
                except OSError:
                    continue
    except OSError:
        return (), ()
    subdirs.sort()
    md_files.sort()
    result = (tuple(subdirs), tuple(md_files))
    with MD_TREE_DIR_CACHE_LOCK:
        MD_TREE_DIR_CACHE[cache_key] = result
        MD_TREE_DIR_CACHE.move_to_end(cache_key)
        while len(MD_TREE_DIR_CACHE) > MD_TREE_DIR_CACHE_MAX:
            _ = MD_TREE_DIR_CACHE.popitem(last=False)
    return result


def collect_markdown_signature_entries(
    root: Path,
    *,
    resolved_root: Path | None = None,
    allowed_symlink_roots: Sequence[Path] = (),
    match_allowed_root_fn: Callable[[Path, Sequence[Path]], Path | None] | None = None,
) -> list[tuple[str, float, int]]:
    entries: list[tuple[str, float, int]] = []
    seen_dirs: set[tuple[int, int]] = set()
    stack = [str(root)]
    while stack:
        current_dir = stack.pop()
        try:
            dir_st = os.stat(current_dir)
        except OSError:
            continue
        dir_id = (int(dir_st.st_dev), int(dir_st.st_ino))
        if dir_id in seen_dirs:
            continue
        seen_dirs.add(dir_id)
        subdirs, md_files = scan_cached_md_dir_step(current_dir)
        for sub in reversed(subdirs):
            stack.append(sub)
        for md_raw in md_files:
            try:
                if resolved_root is not None:
                    resolved = Path(md_raw).resolve()
                    if not path_is_relative_to(resolved, resolved_root) and (
                        match_allowed_root_fn is None
                        or match_allowed_root_fn(resolved, allowed_symlink_roots) is None
                    ):
                        continue
                    st = resolved.stat()
                    entries.append((str(resolved), st.st_mtime, st.st_size))
                else:
                    st = os.stat(md_raw)
                    entries.append((md_raw, st.st_mtime, st.st_size))
            except OSError:
                continue
    entries.sort(key=lambda t: t[0])
    return entries


def scan_md_dir(
    dir_path: Path,
    source_label: str,
    *,
    name_prefix: str = "/",
    parse_frontmatter: Callable[[str], Mapping[str, str]],
    first_prose_line: Callable[[str], str],
) -> list[dict[str, object]]:  # allow-wire-dict
    """Generic scanner for `.md` slash command files in a directory."""
    items: list[dict[str, object]] = []
    if not dir_path.is_dir():
        return items
    try:
        files = sorted(dir_path.glob("*.md"))
    except OSError:
        return items
    for p in files:
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        fm = parse_frontmatter(text)
        desc = fm.get("description") or first_prose_line(text)
        items.append({
            "name": f"{name_prefix}{p.stem}",
            "description": desc,
            "source": source_label,
            "args": fm.get("args"),
        })
    return items
