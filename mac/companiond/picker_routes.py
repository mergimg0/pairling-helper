"""Strictly typed picker diagnostics and resume preview helpers.

Extracts pure resume-preview turn parsing, bounded OMP O_NOFOLLOW reading,
permissions/hooks validation, Claude project memory CRUD + index sync, and
MCP `claude mcp list` parsing from Handler into stdlib-only Python 3.12 code.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TypedDict, cast

import invocation_scanner

VALID_DEFAULT_MODES: Final[frozenset[str]] = frozenset({
    "default",
    "acceptEdits",
    "plan",
    "bypassPermissions",
    "dontAsk",
})
VALID_EFFORT_LEVELS: Final[frozenset[str]] = frozenset({"low", "medium", "high", "xhigh", "max"})
VALID_MEMORY_TYPES: Final[frozenset[str]] = frozenset({"user", "feedback", "project", "reference"})
PERMISSION_BUCKETS: Final[tuple[str, ...]] = ("allow", "deny", "ask", "additionalDirectories")
FRONTMATTER_STRIP_RE: Final[re.Pattern[str]] = re.compile(r"^---\n.*?\n---\n?", flags=re.DOTALL)
MEMORY_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9_-]+")


class ResumeSessionItem(TypedDict):
    id: str
    mtime: float
    turns: int
    preview: str
    bytes: int


class MemoryEntrySummary(TypedDict):
    filename: str
    name: str
    description: str
    type: str


class MemoryEntryDetail(MemoryEntrySummary):
    content: str


class McpServerEntry(TypedDict):
    name: str
    target: str
    status: str
    status_text: str


@dataclass(frozen=True, slots=True)
class PermissionsUpdateResult:
    updated_settings: dict[str, object] | None
    error_message: str | None


def cap_preview_turns(
    turns: Sequence[str],
    *,
    limit: int,
    ellipsis: str = "…[truncated]…",
) -> list[str]:
    """Keep the last `limit` turns and cap each turn to <= ~2000 chars."""
    return [
        turn if len(turn) <= 2000 else f"{turn[:1000]}\n\n{ellipsis}\n\n{turn[-1000:]}"
        for turn in turns[-limit:]
    ]


def _extract_first_user_preview(content: object) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        for raw_blk in cast(list[object], content):
            if isinstance(raw_blk, Mapping):
                blk = cast(Mapping[str, object], raw_blk)
                if blk.get("type") == "text":
                    return str(blk.get("text") or "")
    return ""


def scan_claude_resume_stream(
    lines: Iterable[bytes],
    *,
    session_id: str,
    mtime: float,
    byte_size: int,
) -> ResumeSessionItem:
    """Count non-empty JSONL lines and extract the first user message preview."""
    preview = ""
    turns = 0
    for raw in lines:
        if not raw.strip():
            continue
        turns += 1
        if not preview:
            try:
                loaded = cast(object, json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(loaded, dict):
                continue
            obj = cast(Mapping[str, object], loaded)
            if obj.get("type") == "user":
                raw_msg = obj.get("message")
                msg: Mapping[str, object] = (
                    cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
                )
                candidate = _extract_first_user_preview(msg.get("content"))
                if candidate:
                    preview = candidate.replace("\n", " ").strip()[:120]
    return {
        "id": session_id,
        "mtime": mtime,
        "turns": turns,
        "preview": preview,
        "bytes": byte_size,
    }


def _extract_assistant_text_chunks(content: object) -> list[str]:
    if isinstance(content, str):
        return [content] if content.strip() else []
    if not isinstance(content, list):
        return []
    chunks: list[str] = []
    for raw_blk in cast(list[object], content):
        if not isinstance(raw_blk, Mapping):
            continue
        blk = cast(Mapping[str, object], raw_blk)
        if blk.get("type") == "text":
            text = blk.get("text")
            if isinstance(text, str) and text.strip():
                chunks.append(text)
    return chunks


def extract_claude_preview_turns(lines: Iterable[bytes]) -> list[str]:
    """Collect per-turn assistant text outputs from a Claude JSONL stream."""
    turns: list[str] = []
    current: list[str] = []
    for raw in lines:
        if not raw.strip():
            continue
        try:
            loaded = cast(object, json.loads(raw))
        except (ValueError, json.JSONDecodeError):
            continue
        if not isinstance(loaded, dict):
            continue
        obj = cast(Mapping[str, object], loaded)
        kind = obj.get("type")
        if kind == "user":
            if current:
                turns.append("\n\n".join(current))
                current = []
            continue
        if kind != "assistant":
            continue
        raw_msg = obj.get("message")
        msg: Mapping[str, object] = (
            cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
        )
        chunks = _extract_assistant_text_chunks(msg.get("content"))
        if chunks:
            current.append("\n\n".join(chunks))
    if current:
        turns.append("\n\n".join(current))
    return turns


def _read_bounded_tail_lines_nofollow(
    path: str | Path,
    *,
    max_bytes: int = 2 * 1024 * 1024,
    max_line_bytes: int = 256 * 1024,
    max_lines: int = 10_000,
) -> list[bytes]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("OMP session is not a regular file")
        offset = max(0, metadata.st_size - max_bytes)
        remaining = metadata.st_size - offset
        _ = os.lseek(descriptor, offset, os.SEEK_SET)
        out: list[bytes] = []
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            if offset:
                skipped = handle.readline(min(remaining, max_line_bytes) + 1)
                remaining = 0 if len(skipped) > remaining or len(skipped) > max_line_bytes else remaining - len(skipped)
            for _ in range(max_lines):
                if remaining <= 0:
                    break
                raw = handle.readline(min(remaining, max_line_bytes) + 1)
                if not raw or len(raw) > remaining or len(raw) > max_line_bytes:
                    break
                remaining -= len(raw)
                if raw.strip():
                    out.append(raw)
        return out
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def extract_omp_preview_turns(session_path: str | Path) -> list[str]:
    """Read bounded tail of an OMP JSONL session without following symlinks."""
    turns: list[str] = []
    current: list[str] = []
    for raw in _read_bounded_tail_lines_nofollow(session_path):
        try:
            loaded = cast(object, json.loads(raw))
        except (ValueError, json.JSONDecodeError):
            continue
        if not isinstance(loaded, dict):
            continue
        event = cast(Mapping[str, object], loaded)
        if event.get("type") != "message":
            continue
        raw_msg = event.get("message")
        if not isinstance(raw_msg, Mapping):
            continue
        message = cast(Mapping[str, object], raw_msg)
        role = message.get("role")
        if role == "user":
            if current:
                turns.append("\n\n".join(current))
                current = []
            continue
        if role != "assistant":
            continue
        raw_content = message.get("content")
        if not isinstance(raw_content, list):
            continue
        chunks = _extract_assistant_text_chunks(cast(object, raw_content))
        if chunks:
            current.append("\n\n".join(chunks))
    if current:
        turns.append("\n\n".join(current))
    return turns


def apply_permissions_update(
    settings: Mapping[str, object],
    payload: Mapping[str, object],
) -> PermissionsUpdateResult:
    """Validate and merge a permissions update into a copy of settings.json."""
    updated: dict[str, object] = dict(settings)
    raw_existing = updated.get("permissions")
    perms: dict[str, object] = (
        dict(cast(Mapping[str, object], raw_existing))
        if isinstance(raw_existing, Mapping)
        else {}
    )
    raw_input = payload.get("permissions")
    perm_input: Mapping[str, object] = (
        cast(Mapping[str, object], raw_input) if isinstance(raw_input, Mapping) else payload
    )
    for bucket in PERMISSION_BUCKETS:
        if bucket in perm_input:
            raw_list = perm_input.get(bucket)
            if not isinstance(raw_list, list):
                return PermissionsUpdateResult(None, f"{bucket} must be a list")
            cleaned = [
                item.strip()
                for item in cast(list[object], raw_list)
                if isinstance(item, str) and item.strip()
            ]
            perms[bucket] = cleaned[:500]
    if "defaultMode" in perm_input:
        mode = str(perm_input.get("defaultMode") or "default").strip()
        if mode not in VALID_DEFAULT_MODES:
            return PermissionsUpdateResult(None, "invalid defaultMode")
        perms["defaultMode"] = mode
    updated["permissions"] = perms
    if "effortLevel" in perm_input:
        effort = str(perm_input.get("effortLevel") or "medium").strip().lower()
        if effort not in VALID_EFFORT_LEVELS:
            return PermissionsUpdateResult(None, "invalid effortLevel")
        updated["effortLevel"] = effort
    return PermissionsUpdateResult(updated, None)


def sanitize_hooks_payload(raw_hooks: object) -> dict[str, list[dict[str, object]]] | None:  # allow-wire-dict
    """Sanitize Claude lifecycle hooks map while preserving all hook types/keys."""
    if not isinstance(raw_hooks, Mapping):
        return None
    sanitized: dict[str, list[dict[str, object]]] = {}
    for event_name, raw_entries in cast(Mapping[object, object], raw_hooks).items():
        event = str(event_name).strip() if event_name else ""
        if not event or not isinstance(raw_entries, list):
            continue
        cleaned_entries: list[dict[str, object]] = []
        for raw_entry in cast(list[object], raw_entries):
            if not isinstance(raw_entry, Mapping):
                continue
            entry = cast(Mapping[str, object], raw_entry)
            raw_cmds = entry.get("hooks")
            if not isinstance(raw_cmds, list):
                continue
            cleaned_cmds: list[dict[str, object]] = []
            for raw_cmd in cast(list[object], raw_cmds):
                if not isinstance(raw_cmd, Mapping):
                    continue
                preserved: dict[str, object] = dict(cast(Mapping[str, object], raw_cmd))
                preserved["type"] = str(preserved.get("type") or "command").strip() or "command"
                cleaned_cmds.append(preserved)
            if not cleaned_cmds:
                continue
            cleaned_entry: dict[str, object] = dict(entry)
            cleaned_entry["hooks"] = cleaned_cmds
            if "matcher" in cleaned_entry and cleaned_entry["matcher"] is not None:
                matcher_val = str(cleaned_entry["matcher"]).strip()
                if matcher_val:
                    cleaned_entry["matcher"] = matcher_val
                else:
                    _ = cleaned_entry.pop("matcher", None)
            cleaned_entries.append(cleaned_entry)
        if cleaned_entries:
            sanitized[event] = cleaned_entries
    return sanitized


def is_valid_memory_filename(filename: str) -> bool:
    return bool(filename) and "/" not in filename and "\\" not in filename and ".." not in filename and filename.endswith(".md")


def resolve_new_memory_filename(raw_filename: str, *, name: str, mem_type: str) -> str:
    if raw_filename:
        return raw_filename if raw_filename.endswith(".md") else f"{raw_filename}.md"
    slug = MEMORY_SLUG_RE.sub("_", name.lower()).strip("_")[:60] or f"entry_{secrets.token_hex(4)}"
    return f"{slug}.md" if slug.startswith(f"{mem_type}_") else f"{mem_type}_{slug}.md"


def normalize_memory_type(raw_type: object) -> str:
    mem_type = str(raw_type or "project").strip().lower()
    return mem_type if mem_type in VALID_MEMORY_TYPES else "project"


def build_memory_document(
    filename: str,
    *,
    name: str,
    description: str,
    mem_type: str,
    content: str,
) -> str:
    if filename == "MEMORY.md":
        return content
    return (
        "---\n"
        f"name: {name}\n"
        f"description: {description}\n"
        f"type: {mem_type}\n"
        "---\n\n"
        + content.lstrip("\n")
    )


def atomic_write_text(directory: Path, filename: str, text: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / f".{filename}.{secrets.token_hex(6)}.tmp"
    _ = tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, directory / filename)


def sync_memory_index(mem_dir: Path) -> None:
    """Keep MEMORY.md synchronized with individual memory entry markdown files."""
    mem_dir.mkdir(parents=True, exist_ok=True)
    lines = ["# Project Memory", ""]
    for md_path in sorted(mem_dir.glob("*.md")):
        if md_path.name == "MEMORY.md":
            continue
        try:
            text = md_path.read_text(encoding="utf-8")
        except OSError:
            continue
        fm = invocation_scanner.parse_md_frontmatter(text)
        name = (fm.get("name") or md_path.stem).strip()
        desc = (fm.get("description") or "").strip()
        lines.append(f"- [{name}]({md_path.name}) — {desc}" if desc else f"- [{name}]({md_path.name})")
    lines.append("")
    atomic_write_text(mem_dir, "MEMORY.md", "\n".join(lines))


def list_memory_entries(mem_dir: Path) -> list[MemoryEntrySummary]:
    entries: list[MemoryEntrySummary] = []
    if not mem_dir.exists():
        return entries
    if (mem_dir / "MEMORY.md").is_file():
        entries.append({
            "filename": "MEMORY.md",
            "name": "MEMORY.md (Index)",
            "description": "Project memory index loaded into every session",
            "type": "reference",
        })
    for md_path in sorted(mem_dir.glob("*.md")):
        if md_path.name == "MEMORY.md":
            continue
        try:
            text = md_path.read_text(encoding="utf-8")
        except OSError:
            continue
        fm = invocation_scanner.parse_md_frontmatter(text)
        entries.append({
            "filename": md_path.name,
            "name": fm.get("name") or md_path.stem,
            "description": fm.get("description") or "",
            "type": fm.get("type") or "project",
        })
    return entries


def read_memory_entry(target: Path, filename: str) -> MemoryEntryDetail:
    text = target.read_text(encoding="utf-8")
    if filename == "MEMORY.md":
        return {
            "filename": filename,
            "name": "MEMORY.md (Index)",
            "description": "Project memory index loaded into every session",
            "type": "reference",
            "content": text,
        }
    fm = invocation_scanner.parse_md_frontmatter(text)
    match = FRONTMATTER_STRIP_RE.match(text)
    body_text = text[match.end():] if match else text
    return {
        "filename": filename,
        "name": fm.get("name") or target.stem,
        "description": fm.get("description") or "",
        "type": fm.get("type") or "project",
        "content": body_text,
    }


def parse_claude_mcp_list(stdout: str) -> tuple[list[McpServerEntry], int]:
    """Parse `claude mcp list` stdout into typed server rows + unparsed count."""
    servers: list[McpServerEntry] = []
    unparsed_lines = 0
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Checking MCP", "No MCP servers configured", "No MCP servers found")):
            continue
        try:
            server_text, status_text = line.rsplit(" - ", 1)
            name, target = server_text.rsplit(": ", 1)
        except ValueError:
            unparsed_lines += 1
            continue
        name, target, status_text = name.strip(), target.strip(), status_text.strip()
        if not name or not target or not status_text:
            unparsed_lines += 1
            continue
        if "Connected" in status_text or "✓" in status_text:
            status = "connected"
        elif "Connecting" in status_text or "Pending" in status_text:
            status = "connecting"
        elif "Failed" in status_text or "Error" in status_text or "✗" in status_text:
            status = "failed"
        else:
            status = "unknown"
        servers.append({
            "name": name,
            "target": target,
            "status": status,
            "status_text": status_text,
        })
    return servers, unparsed_lines
