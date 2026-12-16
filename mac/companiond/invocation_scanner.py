"""Bounded, strictly typed skill/command invocation file scanner helpers.

Unifies the 6x duplicated markdown frontmatter parsing, size/total-byte budget
enforcement, and plugin/Codex namespace extraction used by companiond's
invocation catalog scanners. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict


class InvocationTrust(TypedDict):
    local: bool
    allowlisted_root: bool
    signed: bool


class InvocationVisibility(TypedDict):
    user_invocable: bool
    hidden: bool


@dataclass(frozen=True, slots=True)
class SkillScanHit:
    path: Path
    resolved_path: Path
    text: str
    frontmatter: dict[str, str]
    size_bytes: int


@dataclass(slots=True)
class ScanBudget:
    max_file_bytes: int
    max_total_bytes: int
    max_files: int | None = None
    total_bytes: int = 0
    files_seen: int = 0
    exhausted: bool = False

    def try_consume(self, size_bytes: int) -> bool | None:
        """Return True to accept, False to skip file, None to stop scanning."""
        if self.max_files is not None and self.files_seen >= self.max_files:
            self.exhausted = True
            return None
        if size_bytes > self.max_file_bytes:
            return False
        if self.total_bytes + size_bytes > self.max_total_bytes:
            self.exhausted = True
            return None
        self.total_bytes += size_bytes
        self.files_seen += 1
        return True


def local_allowlisted_trust() -> InvocationTrust:
    return {"local": True, "allowlisted_root": True, "signed": False}


def default_visibility(*, hidden: bool = False) -> InvocationVisibility:
    return {"user_invocable": True, "hidden": hidden}


def parse_md_frontmatter(text: str) -> dict[str, str]:
    """Pull flat key: value pairs from a leading YAML frontmatter block."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    out: dict[str, str] = {}
    for line in text[3:end].split("\n"):
        line = line.rstrip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def first_prose_line(text: str) -> str:
    """Fallback description: first non-empty, non-header line of markdown body."""
    body = text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end >= 0:
            body = text[end + 4:]
    for line in body.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("---"):
            continue
        return stripped[:200]
    return ""


def bool_frontmatter(value: str | None, default: bool = True) -> bool:
    if value is None or not str(value).strip():
        return default
    return str(value).strip().lower() not in {"false", "0", "no", "off"}


def iter_bounded_invocation_files(
    root: Path,
    candidates: Iterable[Path],
    *,
    reader: Callable[[Path, Path], tuple[str, os.stat_result]],
    budget: ScanBudget,
    resolved_root: Path | None = None,
    max_rel_depth: int | None = None,
) -> Iterator[SkillScanHit]:
    """Read bounded markdown invocation files, filtering by size, budget, and user-invocable."""
    for path in candidates:
        if budget.max_files is not None and budget.files_seen >= budget.max_files:
            return
        try:
            resolved = path.resolve() if resolved_root is not None else path
            if resolved_root is not None:
                rel_parts = resolved.relative_to(resolved_root).parts
                if max_rel_depth is not None and len(rel_parts) > max_rel_depth:
                    continue
            read_root = resolved_root if resolved_root is not None else root
            text, stat_result = reader(read_root, path)
        except (OSError, ValueError):
            continue
        decision = budget.try_consume(stat_result.st_size)
        if decision is None:
            return
        if not decision:
            continue
        fm = parse_md_frontmatter(text)
        if not bool_frontmatter(fm.get("user-invocable"), True):
            continue
        yield SkillScanHit(
            path=path,
            resolved_path=resolved,
            text=text,
            frontmatter=fm,
            size_bytes=stat_result.st_size,
        )


def extract_claude_plugin_name(relative_parts: tuple[str, ...]) -> str | None:
    """Derive the logical plugin name from a path under ~/.claude/plugins."""
    if not relative_parts:
        return None
    plugin_name = relative_parts[0]
    if plugin_name == "cache":
        if len(relative_parts) >= 4:
            return relative_parts[2]
        if len(relative_parts) >= 3:
            return relative_parts[1]
        return None
    if plugin_name == "marketplaces":
        return relative_parts[1] if len(relative_parts) >= 3 else None
    return plugin_name


def extract_codex_skill_namespace(
    skill_md: Path,
    root: Path,
    *,
    codex_system_root: Path,
    agents_skills_root: Path,
) -> tuple[str, str]:
    """Derive (namespace, source) for a Codex $-skill SKILL.md path."""
    try:
        root_resolved = root.resolve()
        skill_resolved = skill_md.resolve()
        system_resolved = codex_system_root.resolve()
        agents_resolved = agents_skills_root.resolve()
    except OSError:
        return ("unknown", "unknown")
    if root_resolved == system_resolved:
        return (".system", "system")
    if root_resolved == agents_resolved:
        return ("agents", "agents")
    parts = skill_resolved.parts
    namespace = "plugin"
    try:
        cache_idx = parts.index("cache")
        skills_idx = parts.index("skills")
        if skills_idx > cache_idx + 1:
            namespace = parts[cache_idx + 2] if len(parts) > cache_idx + 2 else parts[cache_idx + 1]
    except (ValueError, IndexError):
        namespace = root_resolved.name
    return (namespace, f"plugin:{namespace}")
