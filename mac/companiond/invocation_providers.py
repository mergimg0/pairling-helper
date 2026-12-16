"""Invocation model constructors, deduplication, and per-provider filesystem scanners."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import invocation_scanner as _invocation_scanner

_TITLE_SPLIT_RE = re.compile(r"[-_\s]+")
_STRUCTURED_CONTROL_CMDS = frozenset({
    "model", "effort", "thinking", "rename", "name", "resume",
    "permissions", "hooks", "memory", "mcp",
})
_PROMPT_TURN_CMDS = frozenset({"review", "security-review", "pr-comments", "init"})
_PROVIDER_COMMAND_DIRS: dict[str, str] = {
    "claude": ".claude",
    "codex": ".codex",
    "omp": ".omp",
    "droid": ".factory",
    "gemini": ".gemini",
    "antigravity": ".gemini",
}


def _text(value: object) -> str:
    return str(value or "").strip()


def default_invocation_execution_kind(kind: str, clean_name: str) -> str:
    if kind in {"command", "skill", "plugin"}:
        return "prompt_turn"
    lowered = clean_name.strip().lower()
    if lowered == "btw":
        return "side_question"
    if lowered in _STRUCTURED_CONTROL_CMDS:
        return "structured_control"
    if lowered in _PROMPT_TURN_CMDS:
        return "prompt_turn"
    return "terminal_modal"


def title_from_invocation_name(name: str) -> str:
    parts = _TITLE_SPLIT_RE.split(name.strip())
    return " ".join(p[:1].upper() + p[1:] for p in parts if p) or name


def bool_frontmatter(value: str | None, default: bool = True) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() not in {"false", "0", "no", "off"}


def invocation_id(provider: str, trigger: str, kind: str, namespace: str, name: str) -> str:
    return f"{provider}:{trigger}:{kind}:{namespace}:{name}"


def make_invocation(
    *,
    provider: str,
    trigger: str,
    name: str,
    description: str,
    source: str,
    kind: str,
    namespace: str,
    args: object = None,
    insert_text: str | None = None,
    display_name: str | None = None,
    source_path: Path | str | None = None,
    trust: Mapping[str, object] | None = None,
    visibility: Mapping[str, object] | None = None,
    execution_kind: str | None = None,
) -> dict[str, object]:  # allow-wire-dict
    clean_name = name.lstrip("/$")
    resolved_exec = execution_kind or default_invocation_execution_kind(kind, clean_name)
    return {
        "id": invocation_id(provider, trigger, kind, namespace, clean_name),
        "provider": provider,
        "trigger": trigger,
        "name": clean_name,
        "display_name": display_name or title_from_invocation_name(clean_name),
        "insert_text": insert_text or f"{trigger}{clean_name}",
        "kind": kind,
        "namespace": namespace,
        "source": source,
        "source_path": str(Path(source_path).resolve()) if source_path else None,
        "description": description or "",
        "args": args,
        "execution_kind": resolved_exec,
        "trust": dict(trust) if trust is not None else None,
        "visibility": dict(visibility) if visibility is not None else {
            "user_invocable": True, "hidden": False,
        },
    }


def invocation_sort_key(item: Mapping[str, object]) -> tuple[int, int, int, str, str]:
    source = str(item.get("source") or "")
    kind = str(item.get("kind") or "")
    trigger = str(item.get("trigger") or "")
    return (
        0 if trigger == "/" else 1,
        0 if kind == "builtin" else 1 if kind == "command" else 2 if kind == "skill" else 3,
        0 if source == "builtin" else 1 if source == "user" else 2 if source == "project"
        else 3 if source.startswith("plugin:") else 4,
        str(item.get("display_name") or item.get("name") or "").lower(),
        str(item.get("id") or ""),
    )


def dedupe_invocations(items: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:  # allow-wire-dict
    seen: set[str] = set()
    out: list[dict[str, object]] = []
    for item in sorted(items, key=invocation_sort_key):
        item_id = str(item.get("id") or "")
        if not item_id or item_id in seen:
            continue
        seen.add(item_id)
        out.append(dict(item))
    return out


def legacy_command_from_invocation(item: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    insert_text = str(item.get("insert_text") or "")
    name = insert_text if insert_text.startswith("/") else f"/{item.get('name', '')}"
    return {
        "name": name,
        "description": item.get("description") or "",
        "source": item.get("source") or "",
        "args": item.get("args"),
    }


def provider_command_dir_name(provider: str) -> str | None:
    return _PROVIDER_COMMAND_DIRS.get((provider or "").strip().lower())


def builtin_invocations(
    provider: str, builtin_commands_for: Callable[[str], Sequence[Mapping[str, object]]],
) -> list[dict[str, object]]:  # allow-wire-dict
    return [
        make_invocation(
            provider=provider,
            trigger="/",
            name=str(cmd.get("name") or "").lstrip("/"),
            description=str(cmd.get("description") or ""),
            source="builtin",
            kind="builtin",
            namespace="builtin",
            args=cmd.get("args"),
            insert_text=str(cmd.get("name") or ""),
            source_path=None,
            trust={"local": True, "allowlisted_root": True, "signed": False},
            execution_kind=_text(cmd.get("execution_kind")) or None,
        )
        for cmd in builtin_commands_for(provider)
    ]


@dataclass(frozen=True, slots=True)
class InvocationCatalogDeps:
    home: Path
    catalog_epoch: int
    max_skill_files: int
    max_traversal_depth: int
    provider_supports: Callable[[str, str], bool]
    visible_agent_provider_ids: Callable[[], Sequence[str]]
    builtin_commands_for: Callable[[str], Sequence[Mapping[str, object]]]
    builtin_catalog_meta_for: Callable[[str], object]
    catalog_payload_extras: Callable[
        [str, list[dict[str, object]], str], tuple[list[dict[str, object]], dict[str, object]]
    ]
    allowed_symlink_roots: Callable[[], tuple[Path, ...]]
    bounded_scan: Callable[..., list[Path]]
    read_nofollow: Callable[[Path, Path], tuple[str, os.stat_result]]
    read_allowlisted: Callable[[Path, Path], tuple[str, os.stat_result]]
    scan_budget: Callable[..., _invocation_scanner.ScanBudget]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    safe_agent_native_id: Callable[[str], bool]
    resolve_native_alias: Callable[[str, str], str]
    collect_md_signature_entries: Callable[..., list[tuple[str, float, int]]]
    visible_invocation_provider_ids: Callable[[], Sequence[str]] | None = None
    scan_antigravity_workflow_invocations: Callable[..., list[dict[str, object]]] | None = None
    scan_antigravity_skills_with_seen: Callable[..., tuple[list[dict[str, object]], set[str]]] | None = None
    scan_antigravity_acp_invocations: Callable[..., list[dict[str, object]]] | None = None
    antigravity_binary_signature: Callable[..., tuple[object, object, object] | None] | None = None
    antigravity_acp_cache_path: Callable[..., Path] | None = None


def scan_md_dir_invocations(
    deps: InvocationCatalogDeps,
    dir_path: Path,
    *,
    source_label: str,
    namespace: str,
    provider: str,
    trigger: str = "/",
    kind: str = "command",
) -> list[dict[str, object]]:  # allow-wire-dict
    items: list[dict[str, object]] = []
    candidates = deps.bounded_scan(dir_path, suffix=".md", max_depth=0)
    for hit in _invocation_scanner.iter_bounded_invocation_files(
        dir_path, candidates, reader=deps.read_nofollow, budget=deps.scan_budget(),
    ):
        name = hit.frontmatter.get("name") or hit.path.stem
        items.append(make_invocation(
            provider=provider, trigger=trigger, name=name,
            description=hit.frontmatter.get("description") or _invocation_scanner.first_prose_line(hit.text),
            source=source_label, kind=kind, namespace=namespace, args=hit.frontmatter.get("args"),
            insert_text=f"{trigger}{name.lstrip('/$')}", source_path=hit.path,
            trust=_invocation_scanner.local_allowlisted_trust(),
            visibility=_invocation_scanner.default_visibility(),
        ))
    return items


def scan_omp_skill_root(
    deps: InvocationCatalogDeps, skills_dir: Path, *, source: str, namespace: str,
) -> list[dict[str, object]]:  # allow-wire-dict
    items: list[dict[str, object]] = []
    candidates = deps.bounded_scan(
        skills_dir, file_name="SKILL.md", max_depth=1, allow_cross_root_symlinks=True,
    )
    for hit in _invocation_scanner.iter_bounded_invocation_files(
        skills_dir, candidates, reader=deps.read_allowlisted, budget=deps.scan_budget(),
    ):
        clean_name = (
            hit.frontmatter.get("name") or hit.path.parent.name
        ).lstrip("/").removeprefix("skill:")
        items.append(make_invocation(
            provider="omp", trigger="/", name=clean_name,
            description=hit.frontmatter.get("description") or _invocation_scanner.first_prose_line(hit.text),
            source=source, kind="skill", namespace=namespace, args=hit.frontmatter.get("args"),
            insert_text=f"/skill:{clean_name}", source_path=hit.path,
            trust=_invocation_scanner.local_allowlisted_trust(),
            visibility=_invocation_scanner.default_visibility(), execution_kind="prompt_turn",
        ))
    return items


def scan_claude_skill_invocations(
    deps: InvocationCatalogDeps,
) -> list[dict[str, object]]:  # allow-wire-dict
    items: list[dict[str, object]] = []
    skills_dir = deps.home / ".claude" / "skills"
    candidates = deps.bounded_scan(
        skills_dir, file_name="SKILL.md", max_depth=1, allow_cross_root_symlinks=True,
    )
    for hit in _invocation_scanner.iter_bounded_invocation_files(
        skills_dir, candidates, reader=deps.read_allowlisted, budget=deps.scan_budget(),
    ):
        name = hit.frontmatter.get("name") or hit.path.parent.name
        items.append(make_invocation(
            provider="claude", trigger="/", name=name,
            description=hit.frontmatter.get("description") or _invocation_scanner.first_prose_line(hit.text),
            source="skill", kind="skill", namespace="skill", args=hit.frontmatter.get("args"),
            insert_text=f"/{name.lstrip('/')}", source_path=hit.path,
            trust=_invocation_scanner.local_allowlisted_trust(),
            visibility=_invocation_scanner.default_visibility(), execution_kind="prompt_turn",
        ))
    return items


def scan_antigravity_skill_invocations(
    deps: InvocationCatalogDeps, cwd: str = "",
) -> list[dict[str, object]]:  # allow-wire-dict
    if deps.scan_antigravity_skills_with_seen is not None:
        skill_items, _seen = deps.scan_antigravity_skills_with_seen(cwd=cwd)
        return skill_items
    items: list[dict[str, object]] = []
    seen_names: set[str] = set()
    roots: list[tuple[Path, str, str]] = []
    if cwd and os.path.isdir(cwd):
        roots.append((Path(cwd) / ".agents" / "skills", "project-skill", "project-skill"))
    roots.extend([
        (deps.home / ".agents" / "skills", "skill", "skill"),
        (deps.home / ".gemini" / "antigravity-cli" / "builtin" / "skills", "builtin-skill", "builtin-skill"),
    ])
    budget = deps.scan_budget()
    for skills_dir, source, namespace in roots:
        candidates = deps.bounded_scan(
            skills_dir, file_name="SKILL.md", max_depth=1, allow_cross_root_symlinks=True,
        )
        for hit in _invocation_scanner.iter_bounded_invocation_files(
            skills_dir, candidates, reader=deps.read_allowlisted, budget=budget,
        ):
            name = (hit.frontmatter.get("name") or hit.path.parent.name).lstrip("/")
            if not name or name.lower() in seen_names:
                continue
            seen_names.add(name.lower())
            items.append(make_invocation(
                provider="antigravity", trigger="/", name=name,
                description=hit.frontmatter.get("description") or _invocation_scanner.first_prose_line(hit.text),
                source=source, kind="skill", namespace=namespace, args=hit.frontmatter.get("args"),
                insert_text=f"/{name}", source_path=hit.path,
                trust=_invocation_scanner.local_allowlisted_trust(),
                visibility=_invocation_scanner.default_visibility(), execution_kind="prompt_turn",
            ))
        if budget.exhausted:
            break
    return items


def omp_live_snapshot_path(deps: InvocationCatalogDeps, session_id: str = "") -> Path | None:
    companion_root = deps.home / ".claude" / "companion"
    if session_id:
        provider, native_id = deps.parse_agent_session_ref(session_id)
        if provider == "omp" and native_id and deps.safe_agent_native_id(native_id):
            resolved_native = deps.resolve_native_alias("omp", native_id)
            for candidate_id in (resolved_native, native_id):
                if candidate_id and deps.safe_agent_native_id(candidate_id):
                    candidate = companion_root / "omp-sessions" / f"{candidate_id}.json"
                    if candidate.is_file():
                        return candidate
    latest = companion_root / "omp-commands" / "latest.json"
    return latest if latest.is_file() else None


def read_omp_live_snapshot(
    deps: InvocationCatalogDeps, session_id: str = "",
) -> dict[str, object] | None:  # allow-wire-dict
    path = omp_live_snapshot_path(deps, session_id)
    if path is None:
        return None
    try:
        st = path.stat()
        if st.st_size <= 0 or st.st_size > 2 * 1024 * 1024:
            return None
        parsed = cast(object, json.loads(path.read_text(encoding="utf-8", errors="replace")))
        return dict(cast(Mapping[str, object], parsed)) if isinstance(parsed, Mapping) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def scan_omp_live_snapshot_invocations(
    deps: InvocationCatalogDeps,
    session_id: str = "",
    *,
    seen_skill_names: set[str] | None = None,
    seen_command_names: set[str] | None = None,
) -> list[dict[str, object]]:  # allow-wire-dict
    snapshot = read_omp_live_snapshot(deps, session_id)
    if not snapshot:
        return []
    raw_commands = snapshot.get("commands")
    if not isinstance(raw_commands, list):
        return []
    seen_skills: set[str] = seen_skill_names if seen_skill_names is not None else set()
    seen_cmds: set[str] = seen_command_names if seen_command_names is not None else set()
    items: list[dict[str, object]] = []
    for raw_obj in cast(list[object], raw_commands)[:512]:
        if not isinstance(raw_obj, Mapping):
            continue
        raw = cast(Mapping[str, object], raw_obj)
        raw_name = _text(raw.get("name")).lstrip("/")
        if not raw_name:
            continue
        raw_source = _text(raw.get("source")).lower()
        description = _text(raw.get("description"))
        raw_path = _text(raw.get("path")) or None
        existing_path = raw_path if raw_path and os.path.exists(raw_path) else None
        if raw_source == "skill" or raw_name.startswith("skill:"):
            skill_name = raw_name[len("skill:"):] if raw_name.startswith("skill:") else raw_name
            if not skill_name or skill_name.lower() in seen_skills:
                continue
            seen_skills.add(skill_name.lower())
            items.append(make_invocation(
                provider="omp", trigger="/", name=skill_name, description=description,
                source="skill", kind="skill", namespace="skill",
                insert_text=f"/skill:{skill_name}", source_path=existing_path,
                trust=_invocation_scanner.local_allowlisted_trust(),
                visibility=_invocation_scanner.default_visibility(), execution_kind="prompt_turn",
            ))
        else:
            if raw_name.lower() in seen_cmds:
                continue
            seen_cmds.add(raw_name.lower())
            source_label = "extension" if raw_source == "extension" else "user"
            items.append(make_invocation(
                provider="omp", trigger="/", name=raw_name, description=description,
                source=source_label, kind="command", namespace=source_label,
                insert_text=f"/{raw_name}", source_path=existing_path,
                trust=_invocation_scanner.local_allowlisted_trust(),
                visibility=_invocation_scanner.default_visibility(), execution_kind="prompt_turn",
            ))
    return items


def scan_claude_plugin_invocations(
    deps: InvocationCatalogDeps,
) -> list[dict[str, object]]:  # allow-wire-dict
    items: list[dict[str, object]] = []
    plugins_dir = deps.home / ".claude" / "plugins"
    try:
        resolved_plugins_dir = plugins_dir.resolve()
    except OSError:
        return items
    plugin_by_path: dict[Path, str] = {}
    candidates: list[Path] = []
    for path in deps.bounded_scan(plugins_dir, suffix=".md"):
        if path.parent.name != "commands":
            continue
        try:
            plugin_name = _invocation_scanner.extract_claude_plugin_name(
                path.relative_to(resolved_plugins_dir).parts,
            )
        except ValueError:
            continue
        if plugin_name:
            plugin_by_path[path] = plugin_name
            candidates.append(path)
    for hit in _invocation_scanner.iter_bounded_invocation_files(
        plugins_dir, candidates, reader=deps.read_nofollow, budget=deps.scan_budget(),
    ):
        plugin_name = plugin_by_path[hit.path]
        name = hit.frontmatter.get("name") or hit.path.stem
        items.append(make_invocation(
            provider="claude", trigger="/", name=name,
            description=hit.frontmatter.get("description") or _invocation_scanner.first_prose_line(hit.text),
            source=f"plugin:{plugin_name}", kind="plugin", namespace=plugin_name,
            args=hit.frontmatter.get("args"), insert_text=f"/{name.lstrip('/')}",
            source_path=hit.path, trust=_invocation_scanner.local_allowlisted_trust(),
            visibility=_invocation_scanner.default_visibility(),
        ))
    return items


def codex_skill_roots(deps: InvocationCatalogDeps) -> list[Path]:
    roots = [deps.home / ".codex" / "skills" / ".system", deps.home / ".agents" / "skills"]
    cache_root = deps.home / ".codex" / "plugins" / "cache"
    roots.extend(deps.bounded_scan(cache_root, directory_name="skills"))
    out: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        try:
            key = str(root.resolve())
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            out.append(root)
    return out


def scan_codex_dollar_skill_invocations(
    deps: InvocationCatalogDeps,
) -> list[dict[str, object]]:  # allow-wire-dict
    items: list[dict[str, object]] = []
    budget = deps.scan_budget(max_files=deps.max_skill_files)
    sys_root = deps.home / ".codex" / "skills" / ".system"
    agents_root = deps.home / ".agents" / "skills"
    for root in codex_skill_roots(deps):
        if not root.is_dir():
            continue
        try:
            root_resolved = root.resolve()
            candidates = deps.bounded_scan(root, file_name="SKILL.md")
        except OSError:
            continue
        for hit in _invocation_scanner.iter_bounded_invocation_files(
            root, candidates, reader=deps.read_nofollow, budget=budget,
            resolved_root=root_resolved, max_rel_depth=deps.max_traversal_depth,
        ):
            name = hit.frontmatter.get("name") or hit.resolved_path.parent.name
            namespace, source = _invocation_scanner.extract_codex_skill_namespace(
                hit.resolved_path, root, codex_system_root=sys_root, agents_skills_root=agents_root,
            )
            hidden = _text(hit.frontmatter.get("visibility")).lower() == "hidden"
            items.append(make_invocation(
                provider="codex", trigger="$", name=name,
                display_name=title_from_invocation_name(name),
                description=(
                    hit.frontmatter.get("description")
                    or hit.frontmatter.get("metadata.short-description")
                    or _invocation_scanner.first_prose_line(hit.text)
                ),
                source=source, kind="skill", namespace=namespace,
                args=hit.frontmatter.get("args"), insert_text=f"${name.lstrip('$')}",
                source_path=hit.resolved_path,
                trust=_invocation_scanner.local_allowlisted_trust(),
                visibility=_invocation_scanner.default_visibility(hidden=hidden),
            ))
        if budget.exhausted:
            break
    return items
