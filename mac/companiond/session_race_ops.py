"""Session race worktree preparation, parallel status inspection, and clean teardown."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import state_sidecars as _state_sidecars


@dataclass(frozen=True, slots=True)
class SessionRaceDeps:
    registry_path: Path
    races_lock: threading.Lock
    canonical_user_directory: Callable[..., str]
    revalidate_canonical_user_directory: Callable[..., str]
    valid_provider_filter: Callable[..., bool]
    run_text: Callable[..., tuple[bool, str, str]]
    pretrust_claude_projects: Callable[[Sequence[str]], None]
    claude_trust_error_cls: type[Exception]
    time_now: Callable[[], float]


def races_read(registry_path: Path) -> dict[str, object]:  # allow-wire-dict
    return _state_sidecars.read_races_store(registry_path)


def races_write(registry_path: Path, data: Mapping[str, object]) -> None:
    _state_sidecars.write_races_store(registry_path, dict(data))


def race_upsert(registry_path: Path, race_id: str, payload: Mapping[str, object]) -> None:
    _state_sidecars.upsert_race(registry_path, race_id, payload)


def race_delete(registry_path: Path, race_id: str) -> bool:
    return _state_sidecars.delete_race(registry_path, race_id)


def race_git(
    deps: SessionRaceDeps, project: str, args: Sequence[str], *, timeout: float = 10.0,
) -> tuple[bool, str, str]:
    try:
        safe_project = deps.revalidate_canonical_user_directory(project, allow_tmp=False)
    except (
        FileNotFoundError, NotADirectoryError, PermissionError, RuntimeError, OSError, ValueError,
    ) as error:
        return False, "", f"project path is no longer safe: {error}"
    return deps.run_text(["git", "-C", safe_project, *args], timeout=timeout)


def _rollback_race_sides(
    deps: SessionRaceDeps, project: str, sides: Mapping[str, Mapping[str, object]],
) -> None:
    for done in sides.values():
        _ = race_git(deps, project, ["worktree", "remove", "--force", str(done["path"])], timeout=30.0)
        _ = race_git(deps, project, ["branch", "-D", str(done["branch"])])


def race_prepare(
    deps: SessionRaceDeps,
    project: str,
    *,
    provider_a: str | None = None,
    provider_b: str | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Set up two clean sibling git worktrees off HEAD for a session race."""
    try:
        project = deps.canonical_user_directory(project, allow_tmp=False)
    except (
        FileNotFoundError, NotADirectoryError, PermissionError, RuntimeError, OSError, ValueError,
    ):
        return {
            "ok": False,
            "status": 400,
            "code": "not_a_git_repo",
            "message": "the project is not a safe git repository",
        }
    resolved_a = (provider_a or "claude").strip().lower()
    resolved_b = (provider_b or resolved_a).strip().lower()
    for candidate in (resolved_a, resolved_b):
        if not deps.valid_provider_filter(candidate, allow_all=False):
            return {
                "ok": False,
                "status": 400,
                "code": "unknown_provider",
                "message": f"unknown provider: {candidate}",
            }

    ok, out, _ = race_git(deps, project, ["rev-parse", "--is-inside-work-tree", "--short", "HEAD"])
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if not ok or len(lines) < 2 or lines[0] != "true":
        return {
            "ok": False,
            "status": 400,
            "code": "not_a_git_repo",
            "message": "the project is not a git repository",
        }
    head = lines[1]
    ok, out, _ = race_git(deps, project, ["status", "--porcelain"])
    if not ok:
        return {"ok": False, "status": 500, "code": "git_failed", "message": "git status failed"}
    if out.strip():
        return {
            "ok": False,
            "status": 409,
            "code": "dirty_tree",
            "message": "a race must start from a clean tree",
        }

    try:
        _ = _state_sidecars.ensure_races_store_parent(deps.registry_path)
    except (_state_sidecars.SidecarStoreError, OSError) as error:
        return {
            "ok": False,
            "status": 503,
            "code": "race_store_unavailable",
            "message": f"race store directory unavailable: {error}",
        }

    race_id = "race_" + secrets.token_hex(4)
    base = project.rstrip("/")
    side_providers = {"a": resolved_a, "b": resolved_b}
    sides: dict[str, dict[str, object]] = {}
    for side in ("a", "b"):
        path = f"{base}-{race_id}-{side}"
        branch = f"races/{race_id}-{side}"
        ok, _, err = race_git(
            deps, project, ["worktree", "add", "-b", branch, path, "HEAD"], timeout=30.0,
        )
        if not ok:
            _rollback_race_sides(deps, project, sides)
            return {
                "ok": False,
                "status": 500,
                "code": "worktree_failed",
                "message": err.strip()[:200],
            }
        sides[side] = {"path": path, "branch": branch, "provider": side_providers[side]}

    claude_paths = [str(info["path"]) for info in sides.values() if info.get("provider") == "claude"]
    if claude_paths:
        try:
            deps.pretrust_claude_projects(claude_paths)
        except deps.claude_trust_error_cls as error:
            _rollback_race_sides(deps, project, sides)
            raw_status = cast(object, getattr(error, "status", 500))
            err_status = raw_status if isinstance(raw_status, int) else 500
            err_code = str(cast(object, getattr(error, "code", "claude_trust_failed")))
            return {"ok": False, "status": err_status, "code": err_code, "message": str(error)}

    record: dict[str, object] = {
        "race_id": race_id,
        "project": project,
        "base_revision": head,
        "sides": sides,
        "created_at": deps.time_now(),
        "state": "open",
    }
    try:
        with deps.races_lock:
            _state_sidecars.upsert_race(deps.registry_path, race_id, record)
    except (_state_sidecars.SidecarStoreError, OSError, sqlite3.Error) as error:
        _rollback_race_sides(deps, project, sides)
        return {
            "ok": False,
            "status": 503,
            "code": "race_store_unavailable",
            "message": f"failed to persist race record: {error}",
        }
    return {"ok": True, "status": 200, "race_id": race_id, "base_revision": head, "sides": sides}


def race_status(deps: SessionRaceDeps, race_id: str) -> dict[str, object]:  # allow-wire-dict
    try:
        record = _state_sidecars.read_race(deps.registry_path, race_id, raise_on_error=True)
    except (_state_sidecars.SidecarStoreError, OSError, sqlite3.Error) as error:
        return {
            "ok": False,
            "status": 503,
            "code": "race_store_unavailable",
            "message": f"failed to read race record: {error}",
        }
    if record is None:
        return {"ok": False, "status": 404, "code": "unknown_race"}
    project = str(record["project"])
    base_rev = str(record["base_revision"])
    raw_sides = cast(Mapping[str, Mapping[str, object]], record.get("sides") or {})
    sides: dict[str, dict[str, object]] = {}
    tasks: dict[tuple[str, str], Future[tuple[bool, str, str]]] = {}
    branch_a = str(raw_sides["a"]["branch"])
    branch_b = str(raw_sides["b"]["branch"])

    with ThreadPoolExecutor(max_workers=7, thread_name_prefix="pairling-race-git") as pool:
        for side, info in raw_sides.items():
            path = str(info["path"])
            present = os.path.isdir(path)
            sides[side] = {
                "path": path,
                "branch": str(info["branch"]),
                "provider": info.get("provider"),
                "present": present,
            }
            if present:
                tasks[(side, "status")] = pool.submit(
                    deps.run_text, ["git", "-C", path, "status", "--porcelain"], timeout=10.0,
                )
                tasks[(side, "diff")] = pool.submit(
                    deps.run_text, ["git", "-C", path, "diff", "--stat", "HEAD"], timeout=10.0,
                )
                tasks[(side, "log")] = pool.submit(
                    deps.run_text,
                    ["git", "-C", path, "log", "--oneline", f"{base_rev}..HEAD"],
                    timeout=10.0,
                )
        cross_future = pool.submit(
            race_git, deps, project, ["diff", "--stat", f"{branch_a}..{branch_b}"], timeout=15.0,
        )
        for (side, kind), future in tasks.items():
            ok, out, _ = future.result()
            if kind == "status":
                sides[side]["dirty_files"] = (
                    len([line for line in out.splitlines() if line.strip()]) if ok else None
                )
            elif kind == "diff":
                sides[side]["workdir_diffstat"] = out.strip()[-2000:] if ok else ""
            elif kind == "log":
                sides[side]["commits_ahead"] = len(out.splitlines()) if ok else None
        ok_cross, out_cross, _ = cross_future.result()

    return {
        "ok": True,
        "status": 200,
        "race_id": race_id,
        "project": project,
        "base_revision": base_rev,
        "state": record.get("state", "open"),
        "created_at": record.get("created_at"),
        "sides": sides,
        "cross_diffstat": out_cross.strip()[-4000:] if ok_cross else "",
    }


def race_finish(
    deps: SessionRaceDeps, race_id: str, *, force: bool,
) -> dict[str, object]:  # allow-wire-dict
    """Archive a race by removing both worktrees and deleting the race branches."""
    try:
        record = _state_sidecars.read_race(deps.registry_path, race_id, raise_on_error=True)
    except (_state_sidecars.SidecarStoreError, OSError, sqlite3.Error) as error:
        return {
            "ok": False,
            "status": 503,
            "code": "race_store_unavailable",
            "message": f"failed to read race record: {error}",
        }
    if record is None:
        return {"ok": False, "status": 404, "code": "unknown_race"}
    project = str(record["project"])
    raw_sides = cast(Mapping[str, Mapping[str, object]], record.get("sides") or {})
    removed: list[str] = []
    for side, info in raw_sides.items():
        path = str(info["path"])
        if os.path.isdir(path):
            if not force:
                ok, out, _ = deps.run_text(
                    ["git", "-C", path, "status", "--porcelain"], timeout=10.0,
                )
                if ok and out.strip():
                    return {
                        "ok": False,
                        "status": 409,
                        "code": "side_dirty",
                        "message": f"side {side} has uncommitted work; pass force to discard",
                        "side": side,
                    }
            args = ["worktree", "remove", path] if not force else ["worktree", "remove", "--force", path]
            ok, _, err = race_git(deps, project, args, timeout=30.0)
            if not ok:
                return {
                    "ok": False,
                    "status": 500,
                    "code": "worktree_remove_failed",
                    "message": err.strip()[:200],
                }
        _ = race_git(deps, project, ["branch", "-D", str(info["branch"])])
        removed.append(side)

    def _mark_finished(fresh: dict[str, object]) -> dict[str, object]:  # allow-wire-dict
        updated = dict(fresh)
        updated["state"] = "finished"
        updated["finished_at"] = deps.time_now()
        return updated

    try:
        with deps.races_lock:
            _ = _state_sidecars.update_race(deps.registry_path, race_id, _mark_finished)
    except (_state_sidecars.SidecarStoreError, OSError, sqlite3.Error) as error:
        return {
            "ok": False,
            "status": 503,
            "code": "race_store_unavailable",
            "message": f"failed to update race record: {error}",
        }
    return {"ok": True, "status": 200, "race_id": race_id, "removed_sides": removed}
