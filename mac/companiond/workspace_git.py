#!/usr/bin/env python3
"""Pure-Python Git workspace identity resolution without spawning git subprocesses."""

from __future__ import annotations

import stat
from pathlib import Path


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
        is_worktree_file = stat.S_ISREG(st.st_mode)
        if is_worktree_file:
            try:
                raw_gitdir = git_marker.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None
            if not raw_gitdir.startswith("gitdir:"):
                return None
            gitdir_str = raw_gitdir.split(":", 1)[1].strip()
            git_dir = Path(gitdir_str)
            if not git_dir.is_absolute():
                git_dir = (candidate / git_dir).resolve(strict=False)
        elif stat.S_ISDIR(st.st_mode):
            git_dir = git_marker
        else:
            continue
        head_path = git_dir / "HEAD"
        try:
            head = head_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if head.startswith("ref: "):
            ref = head[5:].strip()
            branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ""
        else:
            branch = ""
        return {
            "branch": branch or None,
            "worktree": str(candidate) if is_worktree_file else None,
        }
    return {"branch": None, "worktree": None}
