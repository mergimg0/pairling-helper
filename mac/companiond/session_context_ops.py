"""Strictly typed multi-provider session context summary and project path resolution."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

from daemon_types import GitWorkspaceStatus, ProviderId

_EMPTY_MAP: Mapping[str, object] = {}


class _SavedOmpSessionLike(Protocol):
    session_id: str
    project: str | None
    session_path: str


class SessionContextDepsLike(Protocol):
    resolve_transcript: Callable[[str], Path | None]
    lookup_claude_field: Callable[[str, str], str | None]
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    codex_project_for_session: Callable[[str], str | None]
    normalize_codex_line: Callable[[bytes | str, str], Sequence[Mapping[str, object]]]
    omp_saved_sessions: Callable[..., Sequence[_SavedOmpSessionLike]] | None
    tail_lines: Callable[..., Sequence[str]]
    git_workspace_status: Callable[..., GitWorkspaceStatus]
    git_usable: Callable[[str], bool]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    home: Path
    antigravity_transcript_path: Callable[..., Path | None] | None
    extract_antigravity_user_text: Callable[[object], str] | None
    antigravity_conversation_facts: Callable[..., Mapping[str, object] | None] | None


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


def _extract_content_text(content: object) -> str:
    parts: list[str] = []
    if isinstance(content, str):
        parts.append(content)
    elif isinstance(content, list):
        for blk in cast(Sequence[object], content):
            blk_map = _as_map(blk)
            if blk_map.get("type") == "text":
                txt = _text(blk_map.get("text"))
                if txt:
                    parts.append(txt)
    return " ".join(parts).strip()


def extract_session_context_summary(
    provider: str,
    native_id: str,
    project: str,
    *,
    max_turns: int = 8,
    max_chars: int = 2200,
    deps: SessionContextDepsLike,
) -> str:
    turns: list[tuple[str, str]] = []
    match ProviderId.parse(provider):
        case ProviderId.CLAUDE:
            path = deps.resolve_transcript(native_id)
            if path and path.is_file():
                with suppress(OSError, ValueError, json.JSONDecodeError):
                    for raw in deps.tail_lines(path, max_lines=400, max_bytes=256 * 1024):
                        if not raw.strip():
                            continue
                        obj = _as_map(cast(object, json.loads(raw)))
                        lt = obj.get("type")
                        if lt not in ("user", "assistant"):
                            continue
                        joined = _extract_content_text(_as_map(obj.get("message")).get("content"))
                        if joined:
                            turns.append((str(lt), joined[:500]))
        case ProviderId.CODEX:
            path = deps.resolve_codex_transcript(native_id)
            if path and path.is_file():
                with suppress(OSError):
                    for raw in deps.tail_lines(path, max_lines=400, max_bytes=256 * 1024):
                        for obj in deps.normalize_codex_line(
                            raw.encode("utf-8", errors="replace"), native_id
                        ):
                            lt = obj.get("type")
                            if lt not in ("user", "assistant"):
                                continue
                            joined = _extract_content_text(_as_map(obj.get("message")).get("content"))
                            if joined:
                                turns.append((str(lt), joined[:500]))
        case ProviderId.OMP:
            if deps.omp_saved_sessions is not None:
                for saved in deps.omp_saved_sessions(limit=200):
                    if saved.session_id == native_id:
                        with suppress(OSError, ValueError, json.JSONDecodeError):
                            for raw in deps.tail_lines(
                                Path(saved.session_path), max_lines=300, max_bytes=256 * 1024
                            ):
                                if not raw.strip():
                                    continue
                                obj = _as_map(cast(object, json.loads(raw)))
                                if obj.get("type") != "message":
                                    continue
                                msg = _as_map(obj.get("message"))
                                role = str(msg.get("role") or "")
                                if role not in ("user", "assistant"):
                                    continue
                                joined = _extract_content_text(msg.get("content"))
                                if joined:
                                    turns.append((role, joined[:500]))
                        break
        case ProviderId.ANTIGRAVITY:
            path = (
                deps.antigravity_transcript_path(native_id, home=deps.home)
                if deps.antigravity_transcript_path is not None
                else None
            )
            if path and path.is_file():
                with suppress(OSError, ValueError, json.JSONDecodeError):
                    for raw in deps.tail_lines(path, max_lines=400, max_bytes=512 * 1024):
                        if not raw.strip():
                            continue
                        obj = _as_map(cast(object, json.loads(raw)))
                        step_type = str(obj.get("type") or "").strip().upper()
                        source_kind = str(obj.get("source") or "").strip().upper()
                        if step_type == "USER_INPUT" and (
                            not source_kind or source_kind == "USER_EXPLICIT"
                        ):
                            if deps.extract_antigravity_user_text is not None:
                                txt = str(
                                    deps.extract_antigravity_user_text(obj.get("content")) or ""
                                ).strip()
                            else:
                                txt = str(obj.get("content") or "").strip()
                            if txt:
                                turns.append(("user", txt[:500]))
                        elif step_type == "PLANNER_RESPONSE":
                            txt = str(obj.get("content") or "").strip()
                            if txt:
                                turns.append(("assistant", txt[:500]))
        case None:
            pass

    recent = turns[-max_turns:]
    sections: list[str] = []
    if recent:
        lines = [
            f"- {'User' if role == 'user' else 'Assistant'}: {' '.join(text.split())[:360]}"
            for role, text in recent
        ]
        sections.append("Recent conversation:\n" + "\n".join(lines))
    if project:
        gs = deps.git_workspace_status(project, git_usable=deps.git_usable, max_modified_lines=25)
        git_bits = ([f"Branch: {gs.branch}"] if gs.branch else []) + (
            ["Working tree changes:\n" + "\n".join(gs.modified_lines)] if gs.modified_lines else []
        )
        if git_bits:
            sections.append("\n".join(git_bits))
    compiled = "\n\n".join(sections).strip()
    if len(compiled) > max_chars:
        compiled = compiled[:max_chars].rstrip() + "…"
    return compiled


def resolve_session_project_for_ref(
    provider: str, native_id: str, *, deps: SessionContextDepsLike
) -> str | None:
    if provider == "claude":
        cwd = deps.lookup_claude_field(native_id, "project")
        if cwd and os.path.isdir(cwd):
            return cwd
    reg = deps.registry_get(provider, native_id) or _EMPTY_MAP
    proj = _text(reg.get("project"))
    if proj and os.path.isdir(proj):
        return proj
    if provider == "codex":
        tp = deps.resolve_codex_transcript(native_id)
        meta = deps.codex_rollout_meta(tp) if tp else None
        raw_cwd = (meta or _EMPTY_MAP).get("cwd") or deps.codex_project_for_session(native_id)
        cwd = str(raw_cwd) if raw_cwd else None
        if cwd and os.path.isdir(cwd):
            return cwd
    if provider == "omp" and deps.omp_saved_sessions is not None:
        for saved in deps.omp_saved_sessions(limit=200):
            if saved.session_id == native_id and saved.project and os.path.isdir(saved.project):
                return saved.project
    if provider == "antigravity" and deps.antigravity_conversation_facts is not None:
        facts = deps.antigravity_conversation_facts(native_id, home=deps.home) or _EMPTY_MAP
        agy_proj = _text(facts.get("project"))
        if agy_proj and os.path.isdir(agy_proj):
            return agy_proj
    return None
