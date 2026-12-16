"""Invocation catalog orchestration, signature hashing, and LRU catalog caching."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import assert_never

from daemon_types import ProviderId
from invocation_providers import (
    InvocationCatalogDeps,
    builtin_invocations,
    codex_skill_roots,
    dedupe_invocations,
    omp_live_snapshot_path,
    provider_command_dir_name,
    scan_antigravity_skill_invocations,
    scan_claude_plugin_invocations,
    scan_claude_skill_invocations,
    scan_codex_dollar_skill_invocations,
    scan_md_dir_invocations,
    scan_omp_live_snapshot_invocations,
    scan_omp_skill_root,
)

INVOCATION_CATALOG_CACHE_LOCK = threading.Lock()
INVOCATION_CATALOG_CACHE_MAX = 64
INVOCATION_CATALOG_CACHE: OrderedDict[
    tuple[str, str, str, str, str, str], tuple[list[dict[str, object]], dict[str, object]],
] = OrderedDict()


def build_invocation_catalog(
    deps: InvocationCatalogDeps,
    *,
    cwd: str = "",
    provider: str = "claude",
    trigger: str | None = None,
    session_id: str = "",
) -> list[dict[str, object]]:  # allow-wire-dict
    provider = (provider or "claude").strip().lower()
    if not deps.provider_supports(provider, "commands"):
        return []
    items: list[dict[str, object]] = []
    cmd_dir = provider_command_dir_name(provider)
    pid = ProviderId.parse(provider)
    if trigger in (None, "/"):
        if pid is not ProviderId.ANTIGRAVITY:
            items.extend(builtin_invocations(provider, deps.builtin_commands_for))
        user_root: Path | None = (
            deps.home / ".omp" / "agent" / "commands"
            if pid is ProviderId.OMP
            else (deps.home / cmd_dir / "commands" if cmd_dir else None)
        )
        if user_root is not None:
            items.extend(scan_md_dir_invocations(
                deps, user_root, source_label="user", namespace="user", provider=provider,
            ))
        if cwd and os.path.isdir(cwd):
            project_root: Path | None = (
                Path(cwd) / ".omp" / "commands"
                if pid is ProviderId.OMP
                else (Path(cwd) / cmd_dir / "commands" if cmd_dir else None)
            )
            if project_root is not None:
                items.extend(scan_md_dir_invocations(
                    deps, project_root, source_label="project", namespace="project",
                    provider=provider,
                ))
        match pid:
            case ProviderId.CLAUDE:
                items.extend(scan_claude_plugin_invocations(deps))
                items.extend(scan_claude_skill_invocations(deps))
            case ProviderId.OMP:
                seen_omp_skills: set[str] = set()
                seen_omp_commands: set[str] = {
                    str(item.get("name") or "").lower()
                    for item in items
                    if item.get("kind") in {"builtin", "command"}
                }
                omp_skill_roots: list[tuple[Path, str, str]] = []
                if cwd and os.path.isdir(cwd):
                    omp_skill_roots.append((Path(cwd) / ".omp" / "skills", "project-skill", "project-skill"))
                omp_skill_roots.extend([
                    (deps.home / ".omp" / "agent" / "skills", "skill", "skill"),
                    (deps.home / ".omp" / "agent" / "managed-skills", "managed-skill", "managed-skill"),
                    (deps.home / ".agents" / "skills", "agents-skill", "agents-skill"),
                    (deps.home / ".claude" / "skills", "claude-skill", "claude-skill"),
                ])
                for skill_dir, src_label, ns_label in omp_skill_roots:
                    for skill_item in scan_omp_skill_root(
                        deps, skill_dir, source=src_label, namespace=ns_label,
                    ):
                        key = str(skill_item.get("name") or "").lower()
                        if key and key not in seen_omp_skills:
                            seen_omp_skills.add(key)
                            items.append(skill_item)
                items.extend(scan_omp_live_snapshot_invocations(
                    deps, session_id, seen_skill_names=seen_omp_skills,
                    seen_command_names=seen_omp_commands,
                ))
            case ProviderId.ANTIGRAVITY:
                if (
                    deps.scan_antigravity_workflow_invocations is not None
                    and deps.scan_antigravity_skills_with_seen is not None
                    and deps.scan_antigravity_acp_invocations is not None
                ):
                    items.extend(deps.scan_antigravity_workflow_invocations(cwd=cwd))
                    skill_items, all_disk_skill_names = deps.scan_antigravity_skills_with_seen(cwd=cwd)
                    items.extend(skill_items)
                    discovered_names = all_disk_skill_names | {
                        str(item.get("name") or "").strip().lower()
                        for item in items
                        if item.get("name")
                    }
                    acp_items = deps.scan_antigravity_acp_invocations(
                        cwd=cwd, excluded_names=discovered_names,
                    )
                    items.extend(acp_items)
                    acp_and_fs_names = discovered_names | {
                        str(item.get("name") or "").strip().lower()
                        for item in acp_items
                        if item.get("name")
                    }
                    for floor_item in builtin_invocations("antigravity", deps.builtin_commands_for):
                        key = str(floor_item.get("name") or "").strip().lower()
                        if key and key not in acp_and_fs_names:
                            items.append(floor_item)
                else:
                    items.extend(builtin_invocations("antigravity", deps.builtin_commands_for))
                    items.extend(scan_antigravity_skill_invocations(deps, cwd=cwd))
            case ProviderId.CODEX | None:
                pass
            case _:
                assert_never(pid)
    if pid is ProviderId.CODEX and trigger in (None, "$"):
        items.extend(scan_codex_dollar_skill_invocations(deps))
    return dedupe_invocations(items)


def invocations_signature(
    deps: InvocationCatalogDeps,
    *,
    cwd: str = "",
    provider: str = "claude",
    trigger: str | None = None,
    session_id: str = "",
) -> str:
    provider = (provider or "claude").strip().lower()
    if not deps.provider_supports(provider, "commands"):
        return f"unsupported:{provider}:{trigger or ''}"
    h = hashlib.sha256()
    h.update(f"epoch:{deps.catalog_epoch}\n".encode())
    h.update(json.dumps(deps.builtin_catalog_meta_for(provider), sort_keys=True).encode())
    allowed_symlink_roots = deps.allowed_symlink_roots()
    roots: list[Path] = []
    pid = ProviderId.parse(provider)
    if trigger in (None, "/"):
        cmd_dir = provider_command_dir_name(provider)
        if pid is ProviderId.OMP:
            roots.append(deps.home / ".omp" / "agent" / "commands")
        elif cmd_dir:
            roots.append(deps.home / cmd_dir / "commands")
        match pid:
            case ProviderId.CLAUDE:
                roots.extend([deps.home / ".claude" / "skills", deps.home / ".claude" / "plugins"])
            case ProviderId.OMP:
                roots.extend([
                    deps.home / ".omp" / "agent" / "skills",
                    deps.home / ".omp" / "agent" / "managed-skills",
                    deps.home / ".agents" / "skills",
                    deps.home / ".claude" / "skills",
                ])
                snap_path = omp_live_snapshot_path(deps, session_id)
                if snap_path is not None:
                    with suppress(OSError):
                        snap_st = snap_path.stat()
                        h.update(f"OMP_SNAP:{snap_path}|{snap_st.st_mtime_ns}|{snap_st.st_size}\n".encode())
            case ProviderId.ANTIGRAVITY:
                roots.extend([
                    deps.home / ".gemini" / "workflows",
                    deps.home / ".gemini" / "config" / "skills",
                    deps.home / ".gemini" / "skills",
                    deps.home / ".agents" / "skills",
                    deps.home / ".gemini" / "antigravity-cli" / "builtin" / "skills",
                    deps.home / ".gemini" / "antigravity-cli" / "builtin" / "contrib" / "skills",
                ])
                if deps.antigravity_binary_signature is not None:
                    with suppress(Exception):
                        bin_sig = deps.antigravity_binary_signature(home=deps.home)
                        if bin_sig is not None:
                            h.update(f"AGY_BIN:{bin_sig[0]}|{bin_sig[1]}|{bin_sig[2]}\n".encode())
                if deps.antigravity_acp_cache_path is not None:
                    with suppress(OSError):
                        cache_p = deps.antigravity_acp_cache_path(home=deps.home)
                        if cache_p.is_file():
                            cst = cache_p.stat()
                            h.update(f"AGY_ACP:{cache_p}|{cst.st_mtime_ns}|{cst.st_size}\n".encode())
            case ProviderId.CODEX | None:
                pass
            case _:
                assert_never(pid)
        if cwd and os.path.isdir(cwd):
            if pid is ProviderId.OMP:
                roots.extend([Path(cwd) / ".omp" / "commands", Path(cwd) / ".omp" / "skills"])
            elif pid is ProviderId.ANTIGRAVITY:
                roots.extend([
                    Path(cwd) / ".gemini" / "commands",
                    Path(cwd) / ".gemini" / "workflows",
                    Path(cwd) / ".gemini" / "skills",
                    Path(cwd) / ".agents" / "skills",
                ])
            elif cmd_dir:
                roots.append(Path(cwd) / cmd_dir / "commands")
    if pid is ProviderId.CODEX and trigger in (None, "$"):
        roots.extend(codex_skill_roots(deps))
    for root in roots:
        try:
            resolved_root = root.resolve()
        except OSError:
            resolved_root = root
        if not root.is_dir():
            h.update(b"M:" + str(resolved_root).encode() + b"\n")
            continue
        entries = deps.collect_md_signature_entries(
            root,
            resolved_root=resolved_root,
            allowed_symlink_roots=(
                allowed_symlink_roots
                if pid in {ProviderId.CLAUDE, ProviderId.OMP, ProviderId.ANTIGRAVITY}
                else ()
            ),
        )
        for path, mtime, size in entries:
            h.update(f"{path}|{mtime}|{size}\n".encode())
    return h.hexdigest()


def commands_signature(
    deps: InvocationCatalogDeps, *, cwd: str = "", provider: str = "claude",
) -> str:
    provider = (provider or "claude").strip().lower()
    if not deps.provider_supports(provider, "commands"):
        return f"unsupported:{provider}"
    h = hashlib.sha256()
    h.update(f"epoch:{deps.catalog_epoch}\n".encode())
    h.update(json.dumps(deps.builtin_catalog_meta_for(provider), sort_keys=True).encode())
    sources: list[Path] = (
        [deps.home / ".codex" / "commands", deps.home / ".codex" / "plugins", deps.home / ".codex" / "skills"]
        if provider == "codex"
        else [deps.home / ".claude" / "commands", deps.home / ".claude" / "skills", deps.home / ".claude" / "plugins"]
    )
    if cwd and os.path.isdir(cwd):
        cmd_dir = provider_command_dir_name(provider)
        if cmd_dir:
            sources.append(Path(cwd) / cmd_dir / "commands")
    for root in sources:
        if not root.is_dir():
            h.update(b"M:" + str(root).encode() + b"\n")
            continue
        for path, mtime, size in deps.collect_md_signature_entries(root):
            h.update(f"{path}|{mtime}|{size}\n".encode())
    return h.hexdigest()


def cached_annotated_invocation_catalog(
    deps: InvocationCatalogDeps,
    *,
    cwd: str = "",
    provider: str = "claude",
    trigger: str | None = None,
    session_id: str = "",
    build_catalog_fn: Callable[..., Sequence[Mapping[str, object]]],
    signature_fn: Callable[..., str],
) -> tuple[str, list[dict[str, object]], dict[str, object]]:  # allow-wire-dict
    provider_norm = (provider or "claude").strip().lower()
    sig = signature_fn(cwd=cwd, provider=provider_norm, trigger=trigger, session_id=session_id)
    visible_ids = (
        deps.visible_invocation_provider_ids()
        if deps.visible_invocation_provider_ids is not None
        else deps.visible_agent_provider_ids()
    )
    if provider_norm not in visible_ids:
        items, extras = deps.catalog_payload_extras(provider_norm, [], sig)
        return sig, items, extras
    cache_key = (str(deps.home), provider_norm, cwd, session_id, trigger or "", sig)
    with INVOCATION_CATALOG_CACHE_LOCK:
        cached = INVOCATION_CATALOG_CACHE.get(cache_key)
        if cached is not None:
            INVOCATION_CATALOG_CACHE.move_to_end(cache_key)
            return sig, cached[0], cached[1]
    built = [
        dict(item)
        for item in build_catalog_fn(
            cwd=cwd, provider=provider_norm, trigger=trigger, session_id=session_id,
        )
    ]
    annotated, extras = deps.catalog_payload_extras(provider_norm, built, sig)
    with INVOCATION_CATALOG_CACHE_LOCK:
        INVOCATION_CATALOG_CACHE[cache_key] = (annotated, extras)
        INVOCATION_CATALOG_CACHE.move_to_end(cache_key)
        while len(INVOCATION_CATALOG_CACHE) > INVOCATION_CATALOG_CACHE_MAX:
            _ = INVOCATION_CATALOG_CACHE.popitem(last=False)
    return sig, annotated, extras
