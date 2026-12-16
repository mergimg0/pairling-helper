#!/usr/bin/env python3
"""Pure-Python Git workspace identity and cached single-fork status resolution."""

from __future__ import annotations

import stat
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from daemon_infra import is_callable_unpatched

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(frozen=True, slots=True)
class GitWorkspaceStatus:
    branch: str | None
    dirty_count: int | None
    modified_lines: tuple[str, ...] = ()
    recent_commits: tuple[str, ...] = ()
    worktree: str | None = None

_GIT_STATUS_CACHE_TTL_SECONDS: Final[float] = 5.0
_GIT_STATUS_CACHE_MAX_ENTRIES: Final[int] = 128
_git_status_cache_lock: Final[threading.Lock] = threading.Lock()
_git_status_cache: Final[OrderedDict[tuple[str, int, int], tuple[float, GitWorkspaceStatus]]] = (
    OrderedDict()
)


def clear_git_status_cache() -> None:
    """Clear the short-TTL workspace git status cache."""
    with _git_status_cache_lock:
        _git_status_cache.clear()


def _resolve_git_dir(candidate: Path, git_marker: Path, mode: int) -> tuple[Path, bool] | None:
    if stat.S_ISDIR(mode):
        return git_marker, False
    if not stat.S_ISREG(mode):
        return None
    try:
        raw_gitdir = git_marker.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not raw_gitdir.startswith("gitdir:"):
        return None
    git_dir = Path(raw_gitdir.split(":", 1)[1].strip())
    if not git_dir.is_absolute():
        git_dir = (candidate / git_dir).resolve(strict=False)
    return git_dir, True


def _parse_head_branch(git_dir: Path) -> str | None:
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not head.startswith("ref: "):
        return ""
    ref = head[5:].strip()
    return ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ""


def pure_python_git_workspace_identity(project_path: Path) -> dict[str, str | None] | None:
    """Resolve branch and linked-worktree root directly from .git / .git/HEAD.

    Returns None only when an unexpected or symlinked .git layout requires a
    fallback to the git CLI.
    """
    try:
        resolved = project_path.resolve(strict=True)
    except OSError:
        return None
    for candidate in (resolved, *resolved.parents):
        git_marker = candidate / ".git"
        try:
            st = git_marker.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            return None
        resolved_dir = _resolve_git_dir(candidate, git_marker, st.st_mode)
        if resolved_dir is None:
            continue
        git_dir, is_worktree = resolved_dir
        branch = _parse_head_branch(git_dir)
        if branch is None:
            return None
        return {
            "branch": branch or None,
            "worktree": str(candidate) if is_worktree else None,
        }
    return {"branch": None, "worktree": None}


def _parse_porcelain_status(
    stdout: str, branch: str | None, max_modified_lines: int
) -> tuple[str | None, int, list[str]]:
    entry_lines: list[str] = []
    resolved_branch = branch
    for raw_line in stdout.splitlines():
        if raw_line.startswith("## "):
            if resolved_branch is None:
                head_part = raw_line[3:].split("...", 1)[0].strip()
                head_part = head_part.removeprefix("No commits yet on ").strip()
                if head_part and head_part != "HEAD (no branch)":
                    resolved_branch = head_part
            continue
        if raw_line.strip():
            entry_lines.append(raw_line)
    modified = entry_lines[:max_modified_lines] if max_modified_lines > 0 else []
    return resolved_branch, len(entry_lines), modified


def _read_recent_commits(cwd: str, log_count: int, timeout: float) -> list[str]:
    if log_count <= 0:
        return []
    try:
        lp = subprocess.run(  # noqa: S603
            ["git", "-C", cwd, "log", "-n", str(log_count), "--oneline"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return lp.stdout.strip().splitlines()[:log_count] if lp.returncode == 0 and lp.stdout.strip() else []


def git_workspace_status(
    cwd: str | None,
    *,
    git_usable: Callable[[], bool] | None = None,
    max_modified_lines: int = 0,
    log_count: int = 0,
    timeout: float = 2.0,
) -> GitWorkspaceStatus:
    """Read branch + dirty count in at most one git fork (zero for branch-only)."""
    if not cwd or not Path(cwd).is_dir():
        return GitWorkspaceStatus(branch=None, dirty_count=None)

    cache_allowed = is_callable_unpatched(subprocess.run)
    cache_key = (cwd, max_modified_lines, log_count)
    now = time.monotonic()
    if cache_allowed:
        with _git_status_cache_lock:
            cached = _git_status_cache.get(cache_key)
            if cached is not None and (now - cached[0]) < _GIT_STATUS_CACHE_TTL_SECONDS:
                _git_status_cache.move_to_end(cache_key)
                return cached[1]

    identity = pure_python_git_workspace_identity(Path(cwd))
    branch = identity.get("branch") if identity is not None else None
    worktree = identity.get("worktree") if identity is not None else None
    if git_usable is not None and not git_usable():
        return GitWorkspaceStatus(branch=branch, dirty_count=None, worktree=worktree)

    dirty_count: int | None = None
    modified: list[str] = []
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "-C", cwd, "status", "--porcelain", "-b"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            branch, dirty_count, modified = _parse_porcelain_status(
                proc.stdout, branch, max_modified_lines
            )
    except (OSError, subprocess.SubprocessError):
        return GitWorkspaceStatus(branch=branch, dirty_count=None, worktree=worktree)

    commits = _read_recent_commits(cwd, log_count, timeout)
    result = GitWorkspaceStatus(
        branch=branch,
        dirty_count=dirty_count,
        modified_lines=tuple(modified),
        recent_commits=tuple(commits),
        worktree=worktree,
    )
    if cache_allowed:
        with _git_status_cache_lock:
            _git_status_cache[cache_key] = (time.monotonic(), result)
            _git_status_cache.move_to_end(cache_key)
            while len(_git_status_cache) > _GIT_STATUS_CACHE_MAX_ENTRIES:
                _ = _git_status_cache.popitem(last=False)
    return result
