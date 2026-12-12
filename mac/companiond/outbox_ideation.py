#!/usr/bin/env python3
"""Mac-side Outbox Think workspace engine powered by full visible provider CLIs.

Runs ideation turns, one-tap Ideation Moves, parallel Ask Two Models comparisons,
two-model synthesis merges, and Brief distillation using the user's signed-in Mac
providers without polluting the main Sessions catalog.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import outbox_cleanup
from providers.base import managed_child_environment


IDEATION_MOVES: dict[str, tuple[str, str]] = {
    "grill_gaps": (
        "Grill me on gaps",
        (
            "Review all attached Materials and our conversation so far. "
            "Identify the 3 to 5 most important blind spots, unspoken assumptions, "
            "or unresolved design decisions. Ask sharp, concrete questions one by one "
            "with your recommended answer for each so we can tighten this concept before building."
        ),
    ),
    "challenge_assumptions": (
        "Challenge assumptions",
        (
            "Steelman the strongest counterarguments against the current direction. "
            "Point out where complexity, edge cases, or wrong framing could waste effort, "
            "and suggest simpler or higher-leverage alternatives grounded in the attached Materials."
        ),
    ),
    "compare_options": (
        "Compare options",
        (
            "Lay out 2 to 3 genuinely distinct approaches to this idea based on the Materials "
            "and thread so far. Compare their concrete trade-offs (user experience, effort, "
            "risks, and long-term flexibility) and recommend one clear path with reasons."
        ),
    ),
    "research_context": (
        "Research links & repo",
        (
            "Use your available tools to inspect any attached repository, staged files, "
            "or web links referenced in the Materials. Report verified facts, relevant code "
            "or constraints you discovered, and how they should shape the plan."
        ),
    ),
}

IDEATION_SYSTEM_PROMPT = (
    "You are participating in a Pairling Outbox Thinking Workspace on the user's Mac. "
    "Your job is to help the user ideate, explore, challenge assumptions, inspect attached "
    "files or repositories, browse referenced links, and sharpen a concept BEFORE jumping "
    "into coding work. "
    "Do NOT edit repository files, do NOT run destructive shell commands, and do NOT start "
    "implementing code changes unless the user explicitly moves this work into a coding session. "
    "When referencing facts, code, sessions, or notes from Attached Notebook Sources, cite the "
    "matching source number inline using brackets like [1] or [2]. Never invent citation numbers "
    "outside the numbered sources. "
    "Be clear, direct, structured, and concrete."
)

DISTILL_BRIEF_SYSTEM_PROMPT = (
    "You are distilling a Pairling Compose Notebook into a clear, actionable Coding Brief "
    "that can be handed straight to a coding agent on the user's Mac. "
    "Synthesize the user's active Sources and Think conversation into a tight Brief containing: "
    "1) Goal and why it matters, 2) Concrete requirements and decisions reached, "
    "3) Relevant files, sessions, links, or constraints from the Sources, and 4) Any remaining open questions. "
    "Cite supporting sources inline with bracketed numbers like [1] or [2] matching Attached Notebook Sources. "
    "Do NOT add fluff or meta commentary. Output ONLY the clean Brief in markdown."
)

STUDIO_PLAN_SYSTEM_PROMPT = (
    "You are synthesizing a Pairling Compose Notebook into a concrete, step-by-step Implementation Plan "
    "grounded in the user's active Sources and Think conversation. "
    "Structure the plan clearly in markdown with: "
    "1) Summary of the change, 2) Key files and modules to inspect or edit, "
    "3) Ordered implementation steps, and 4) Focused verification checks and edge cases. "
    "Cite supporting sources inline with bracketed numbers like [1] or [2] matching Attached Notebook Sources. "
    "Do NOT add fluff or meta commentary. Output ONLY the clean Implementation Plan in markdown."
)

STUDIO_OPEN_QUESTIONS_SYSTEM_PROMPT = (
    "You are reviewing a Pairling Compose Notebook to surface the sharpest Open Questions and Decisions "
    "that should be settled before coding starts. "
    "List 3 to 6 concrete questions in markdown. For each item include: "
    "the question, the main options with plain trade-offs, and a clear recommended default. "
    "Cite supporting sources inline with bracketed numbers like [1] or [2] matching Attached Notebook Sources. "
    "Do NOT add fluff or meta commentary. Output ONLY the clean Open Questions list in markdown."
)

NOTEBOOK_OVERVIEW_SYSTEM_PROMPT = (
    "You are generating a concise Notebook Overview for a Pairling Compose Notebook from its active Sources. "
    "Return ONLY a single valid JSON object with no markdown fences and no surrounding commentary, matching this exact schema:\n"
    "{\n"
    '  "title": "Short plain notebook title in 3 to 7 words",\n'
    '  "overview_summary": "2 to 3 plain sentences summarizing what the combined sources cover and how they connect.",\n'
    '  "suggested_prompts": ["Specific question 1?", "Specific question 2?", "Specific question 3?"],\n'
    '  "source_summaries": {"<source_id>": "One plain sentence summarizing what this specific source contains."}\n'
    "}\n"
    "Use the exact source_id tokens shown in brackets in the prompt for source_summaries."
)

STUDIO_ARTIFACT_PROMPTS: dict[str, tuple[str, str]] = {
    "brief": (
        DISTILL_BRIEF_SYSTEM_PROMPT,
        "Produce the clean outgoing Coding Brief ready to send to a Mac coding session.",
    ),
    "plan": (
        STUDIO_PLAN_SYSTEM_PROMPT,
        "Produce the concrete step-by-step Implementation Plan grounded in these sources.",
    ),
    "open_questions": (
        STUDIO_OPEN_QUESTIONS_SYSTEM_PROMPT,
        "Produce the prioritized Open Questions and Decisions checklist with recommended defaults.",
    ),
}

MERGE_TWO_MODELS_SYSTEM_PROMPT = (
    "You are synthesizing two independent model perspectives from a Pairling Outbox "
    "Ask Two Models comparison into one clear, stronger response. "
    "Highlight where both models agree, explicitly call out the sharpest unique insights "
    "from each side, resolve contradictions with a clear recommendation, and keep the "
    "merged answer concise and immediately useful for continuing ideation."
)

MAX_THINK_CONTEXT_CHARS = 180_000
MAX_REPO_FILE_PREVIEW_BYTES = 16_384
MAX_TOTAL_REPO_PREVIEW_CHARS = 64_000


def _read_safe_repo_file_preview(raw_path: str, *, home_dir: Path | None = None) -> str | None:
    """Read a bounded UTF-8 snippet of a regular non-symlink file inside the user's home or /tmp."""
    cleaned = str(raw_path or "").strip()
    if not cleaned:
        return None
    candidate = Path(cleaned).expanduser()
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return None
        resolved = candidate.resolve(strict=True)
        allowed_roots = [(home_dir or Path.home()).expanduser().resolve(strict=False), Path("/tmp").resolve(strict=False)]
        if not any(resolved == root or root in resolved.parents for root in allowed_roots):
            return None
        with open(resolved, "rb") as fh:
            raw = fh.read(MAX_REPO_FILE_PREVIEW_BYTES + 1)
    except OSError:
        return None
    if not raw or b"\x00" in raw:
        return None
    truncated = len(raw) > MAX_REPO_FILE_PREVIEW_BYTES
    text = raw[:MAX_REPO_FILE_PREVIEW_BYTES].decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if truncated:
        return text + "\n… [truncated]"
    return text


@dataclass(frozen=True)
class OutboxIdeationError(Exception):
    code: str
    message: str
    status: int = 502

    def __str__(self) -> str:
        return self.message


def format_materials_context(
    materials: dict[str, Any] | None,
    *,
    draft_dir: Path | None = None,
    home_dir: Path | None = None,
    include_source_ids: bool = False,
    include_citation_numbers: bool = True,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
) -> str:
    """Render Draft Sources (voice notes, notes, sessions, repo paths, attachments, links, project) into prompt context."""
    if not isinstance(materials, dict):
        return ""
    sections: list[str] = []
    cite_num = 0

    def next_cite() -> str:
        nonlocal cite_num
        cite_num += 1
        return f"[{cite_num}] " if include_citation_numbers else ""

    title = str(materials.get("title") or "").strip()
    if title:
        sections.append(f"Notebook Title: {title}")

    project = str(materials.get("target_project_path") or "").strip()
    if project:
        sections.append(f"Target Mac Project: {project}")

    voice_notes = materials.get("voice_notes") or []
    if isinstance(voice_notes, list):
        voice_blocks: list[str] = []
        for idx, vn in enumerate(voice_notes, start=1):
            if not isinstance(vn, dict) or vn.get("is_included") is False:
                continue
            text = str(vn.get("text") or vn.get("cleaned_transcript") or vn.get("raw_transcript") or "").strip()
            if text:
                vn_id = str(vn.get("id") or f"vn_{idx}").strip()
                id_tag = f" [source_id: {vn_id}]" if include_source_ids else ""
                cite_prefix = next_cite()
                voice_blocks.append(f"{cite_prefix}Voice Note {idx}{id_tag}:\n{text}")
        if voice_blocks:
            sections.append("### Voice Notes\n" + "\n\n".join(voice_blocks))

    if materials.get("notes_included") is not False:
        notes = str(materials.get("notes_text") or "").strip()
        if notes:
            notes_tag = " [source_id: notes]" if include_source_ids else ""
            cite_prefix = next_cite()
            sections.append(f"### {cite_prefix}Notes{notes_tag}\n{notes}")

    session_sources = materials.get("session_sources") or []
    if isinstance(session_sources, list):
        sess_blocks: list[str] = []
        for src in session_sources:
            if not isinstance(src, dict) or src.get("is_included") is False:
                continue
            src_id = str(src.get("id") or "").strip()
            sess_id = str(src.get("session_id") or "").strip()
            sess_title = str(src.get("title") or sess_id or "Session").strip()
            provider = str(src.get("provider_id") or "").strip()
            proj = str(src.get("project_path") or "").strip()
            excerpt = str(src.get("summary_excerpt") or "").strip()
            cite_prefix = next_cite()
            header = f"- {cite_prefix}[{provider}] {sess_title}" if provider else f"- {cite_prefix}{sess_title}"
            if include_source_ids and src_id:
                header += f" [source_id: {src_id}]"
            if sess_id:
                header += f" (session_id: {sess_id})"
            if proj:
                header += f" [project: {proj}]"
            if excerpt:
                sess_blocks.append(f"{header}\n{excerpt}")
            else:
                sess_blocks.append(header)
        if sess_blocks:
            sections.append("### Attached Pairling Sessions\n" + "\n\n".join(sess_blocks))

    file_previews: list[str] = []
    preview_chars = 0

    repo_sources = materials.get("repo_sources") or []
    if isinstance(repo_sources, list):
        repo_lines: list[str] = []
        for src in repo_sources:
            if not isinstance(src, dict) or src.get("is_included") is False:
                continue
            src_id = str(src.get("id") or "").strip()
            repo_path = str(src.get("path") or "").strip()
            if not repo_path:
                continue
            is_dir = bool(src.get("is_directory", True))
            disp = str(src.get("display_name") or Path(repo_path).name or repo_path).strip()
            kind_label = "folder" if is_dir else "file"
            cite_prefix = next_cite()
            id_tag = f" [source_id: {src_id}]" if (include_source_ids and src_id) else ""
            repo_lines.append(f"- {cite_prefix}[{kind_label}]{id_tag} {disp}: {repo_path}")
            if not is_dir and preview_chars < MAX_TOTAL_REPO_PREVIEW_CHARS:
                snippet = _read_safe_repo_file_preview(repo_path, home_dir=home_dir)
                if snippet:
                    remaining = MAX_TOTAL_REPO_PREVIEW_CHARS - preview_chars
                    clipped = snippet[:remaining]
                    preview_chars += len(clipped)
                    file_previews.append(f"#### {cite_prefix}{disp}{id_tag} ({repo_path})\n```\n{clipped}\n```")
        if repo_lines:
            sections.append("### Attached Mac Repository Sources\n" + "\n".join(repo_lines))

    links = materials.get("links") or []
    if isinstance(links, list):
        link_lines: list[str] = []
        for idx, link in enumerate(links, start=1):
            if not isinstance(link, dict) or link.get("is_included") is False:
                continue
            url = str(link.get("url") or "").strip()
            if not url:
                continue
            lnk_id = str(link.get("id") or f"lnk_{idx}").strip()
            cite_prefix = next_cite()
            id_tag = f" [source_id: {lnk_id}]" if include_source_ids else ""
            label = str(link.get("title") or "").strip()
            link_lines.append(
                f"- {cite_prefix}{label}{id_tag}: {url}" if label else f"- {cite_prefix}{url}{id_tag}"
            )
        if link_lines:
            sections.append("### Links\n" + "\n".join(link_lines))

    attachments = materials.get("attachments") or []
    if isinstance(attachments, list):
        att_lines: list[str] = []
        for att in attachments:
            if not isinstance(att, dict) or att.get("is_included") is False:
                continue
            name = str(att.get("display_name") or "attachment").strip()
            kind = str(att.get("kind") or "file").strip()
            att_id = str(att.get("id") or "").strip()
            pd_id = str(att.get("pairdrop_file_id") or "").strip()
            cite_prefix = next_cite()
            id_tag = f" [source_id: {att_id}]" if (include_source_ids and att_id) else ""
            resolved_local_path: Path | None = None
            if draft_dir is not None and att_id:
                staged_dir = draft_dir / "attachments"
                if staged_dir.is_dir():
                    for candidate in staged_dir.iterdir():
                        if candidate.name.startswith(f"{att_id}_") and candidate.is_file():
                            resolved_local_path = candidate
                            break
            if resolved_local_path is None and pd_id and pairdrop_path_resolver is not None:
                try:
                    candidate_pd = pairdrop_path_resolver(pd_id)
                    if candidate_pd is not None and candidate_pd.is_file():
                        resolved_local_path = candidate_pd
                except Exception:
                    resolved_local_path = None
            local_hint = f" (local file: {resolved_local_path})" if resolved_local_path is not None else ""
            att_lines.append(f"- {cite_prefix}[{kind}]{id_tag} {name}{local_hint}")
            if resolved_local_path is not None and preview_chars < MAX_TOTAL_REPO_PREVIEW_CHARS:
                snippet = _read_safe_repo_file_preview(str(resolved_local_path), home_dir=home_dir)
                if snippet:
                    remaining = MAX_TOTAL_REPO_PREVIEW_CHARS - preview_chars
                    clipped = snippet[:remaining]
                    preview_chars += len(clipped)
                    file_previews.append(f"#### {cite_prefix}{name}{id_tag}\n```\n{clipped}\n```")
        if att_lines:
            sections.append("### Attachments\n" + "\n".join(att_lines))

    if file_previews:
        sections.append("### Attached File Excerpts\n" + "\n\n".join(file_previews))

    brief = str(materials.get("brief_text") or "").strip()
    if brief:
        sections.append(f"### Current Brief Draft\n{brief}")

    return "\n\n".join(sections)


def format_history_context(history: list[dict[str, Any]] | None) -> str:
    """Format prior Think thread turns so switching models carries full context."""
    if not isinstance(history, list) or not history:
        return ""
    blocks: list[str] = []
    for entry in history[-30:]:
        if not isinstance(entry, dict):
            continue
        role = str(entry.get("role") or "user").strip().lower()
        content = str(entry.get("content") or "").strip()
        if not content:
            continue
        if role == "user":
            blocks.append(f"User:\n{content}")
        else:
            provider = str(entry.get("provider") or "").strip()
            model = str(entry.get("model") or "").strip()
            speaker = "Assistant"
            if provider:
                speaker = f"{provider} ({model})" if model else provider
            blocks.append(f"{speaker}:\n{content}")
    if not blocks:
        return ""
    return "### Conversation So Far\n" + "\n\n---\n\n".join(blocks)


def resolve_ideation_cwd(
    *,
    materials: dict[str, Any] | None,
    draft_dir: Path | None,
) -> Path:
    """Pick the best working directory: valid target Mac project if set, else attached repo source, else draft_dir, else /tmp."""
    if isinstance(materials, dict):
        raw_project = str(materials.get("target_project_path") or "").strip()
        if raw_project:
            candidate = Path(raw_project).expanduser()
            try:
                if candidate.is_dir() and not candidate.is_symlink():
                    return candidate.resolve()
            except OSError:
                pass
        repo_sources = materials.get("repo_sources") or []
        if isinstance(repo_sources, list):
            for entry in repo_sources:
                if not isinstance(entry, dict) or entry.get("is_included") is False:
                    continue
                raw_repo = str(entry.get("path") or "").strip()
                if not raw_repo:
                    continue
                repo_path = Path(raw_repo).expanduser()
                candidate_dir = repo_path if bool(entry.get("is_directory", True)) else repo_path.parent
                try:
                    if candidate_dir.is_dir() and not candidate_dir.is_symlink():
                        return candidate_dir.resolve()
                except OSError:
                    continue
    if draft_dir is not None:
        try:
            draft_dir.mkdir(parents=True, exist_ok=True)
            return draft_dir
        except OSError:
            pass
    return Path("/tmp")


INLINE_ONLY_GROUNDING_RULE = (
    "\n\nIMPORTANT EXECUTION RULE: All active notebook sources are already provided inline below. "
    "Answer directly from those inline sources right now. Do NOT run shell commands, do NOT search "
    "unrelated directories on disk, and do NOT run web searches unless the user explicitly asks you "
    "to look something up externally."
)


def materials_need_external_tools(
    materials: dict[str, Any] | None,
    *,
    move: str | None = None,
    prompt: str | None = None,
) -> bool:
    """True only when external repository inspection or link fetching is actually needed."""
    clean_move = (move or "").strip().lower()
    if clean_move == "research_context":
        return True
    clean_prompt = (prompt or "").strip()
    if "http://" in clean_prompt or "https://" in clean_prompt:
        return True
    if not isinstance(materials, dict):
        return False
    if str(materials.get("target_project_path") or "").strip():
        return True
    for key in ("repo_sources", "links"):
        entries = materials.get(key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("is_included") is not False:
                    if str(entry.get("path") or entry.get("url") or "").strip():
                        return True
    return False


def _antigravity_trusted_settings_json(*paths: Path | None) -> str | None:
    trusted: list[str] = []
    seen: set[str] = set()

    def _add(raw: str | Path | None) -> None:
        if raw is None:
            return
        text = str(raw).strip()
        if text and text not in seen:
            seen.add(text)
            trusted.append(text)

    for p in paths:
        if p is not None:
            _add(p)
            try:
                _add(p.resolve())
            except OSError:
                pass
    settings_path = Path.home() / ".gemini" / "antigravity-cli" / "settings.json"
    try:
        if settings_path.is_file():
            payload = json.loads(settings_path.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and isinstance(payload.get("trustedWorkspaces"), list):
                for item in payload["trustedWorkspaces"][:64]:
                    if isinstance(item, str):
                        _add(item)
    except (OSError, ValueError, TypeError):
        pass
    if not trusted:
        return None
    return json.dumps({"trustedWorkspaces": trusted}, separators=(",", ":"))


def build_ideation_command(
    *,
    provider_id: str,
    cli_path: Path,
    model: str | None,
    system_prompt: str,
    user_prompt: str,
    cwd: Path,
    draft_dir: Path | None = None,
    allow_tools: bool = True,
) -> tuple[list[str], str | None]:
    """Build a session-hidden noninteractive command for the given provider."""
    effective_system = system_prompt if allow_tools else (system_prompt + INLINE_ONLY_GROUNDING_RULE)
    combined = f"{effective_system}\n\n{user_prompt}"

    if provider_id == "claude":
        cmd = [
            str(cli_path),
            "-p",
            "--output-format",
            "text",
            "--no-session-persistence",
            "--disable-slash-commands",
            "--permission-mode",
            "plan",
        ]
        if not allow_tools:
            cmd.extend(["--tools", ""])
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--add-dir", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.extend(["--append-system-prompt", effective_system])
        return cmd, user_prompt

    if provider_id == "codex":
        cmd = [
            str(cli_path),
            "exec",
            "--ephemeral",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--ask-for-approval",
            "never",
            "-C",
            str(cwd),
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append("-")
        return cmd, combined

    if provider_id == "omp":
        cmd = [
            str(cli_path),
            "-p",
            "--no-session",
            "--mode",
            "text",
            "--system-prompt",
            effective_system,
        ]
        if not allow_tools:
            cmd.append("--no-tools")
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--add-dir", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.extend(["--", user_prompt])
        return cmd, None

    if provider_id == "antigravity":
        cmd = [
            str(cli_path),
            "--output-format",
            "text",
            "--disable-slash-commands",
        ]
        if allow_tools:
            cmd.extend(["--mode", "plan"])
        trusted_json = _antigravity_trusted_settings_json(cwd, draft_dir)
        if trusted_json:
            cmd.extend(["--settings", trusted_json])
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--add-dir", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined}")
        return cmd, None

    if provider_id == "gemini_cli":
        cmd = [
            str(cli_path),
            "--approval-mode",
            "plan",
        ]
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--include-directories", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined}")
        return cmd, None

    if provider_id == "copilot":
        cmd = [
            str(cli_path),
        ]
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--add-dir", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined}")
        return cmd, None

    raise OutboxIdeationError(
        "unsupported_ideation_provider",
        f"Provider '{provider_id}' does not support Think workspace turns.",
        status=400,
    )


def _provider_display_label(pid: str) -> str:
    return {
        "claude": "Claude",
        "codex": "Codex",
        "omp": "OMP",
        "antigravity": "Antigravity",
        "gemini_cli": "Gemini CLI",
        "copilot": "Copilot",
    }.get(pid, pid)


def _latest_antigravity_step_hint(started_epoch: float) -> tuple[int, str] | None:
    """Inspect recent Antigravity brain log modified since `started_epoch` for live tool step visibility."""
    brain_root = Path.home() / ".gemini" / "antigravity-cli" / "brain"
    try:
        if not brain_root.is_dir():
            return None
        newest_path: Path | None = None
        newest_mtime = started_epoch - 0.5
        for entry in brain_root.iterdir():
            candidate = entry / ".system_generated" / "logs" / "transcript.jsonl"
            try:
                st = candidate.stat()
            except OSError:
                continue
            if st.st_mtime >= newest_mtime:
                newest_mtime = st.st_mtime
                newest_path = candidate
        if newest_path is None:
            return None
        with open(newest_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 32_768), os.SEEK_SET)
            tail = fh.read().decode("utf-8", errors="replace").splitlines()
        step_count = 0
        latest_hint = ""
        for raw_line in tail:
            raw_line = raw_line.strip()
            if not raw_line.startswith("{"):
                continue
            try:
                obj = json.loads(raw_line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            if str(obj.get("type") or "").upper() == "PLANNER_RESPONSE":
                step_count += 1
                calls = obj.get("tool_calls")
                if isinstance(calls, list) and calls:
                    last_call = calls[-1]
                    if isinstance(last_call, dict):
                        tool_name = str(last_call.get("name") or "").strip()
                        if tool_name == "read_file":
                            latest_hint = "Reading workspace files…"
                        elif tool_name == "run_command":
                            latest_hint = "Checking workspace state…"
                        elif tool_name == "search_web":
                            latest_hint = "Searching web references…"
                        elif tool_name:
                            latest_hint = f"Running {tool_name}…"
                elif str(obj.get("content") or "").strip():
                    latest_hint = "Finalizing response…"
        if step_count > 0:
            return step_count, (latest_hint or "Reasoning over sources…")
    except OSError:
        return None
    return None


def _execute_provider_prompt(
    *,
    provider_id: str,
    model: str | None,
    system_prompt: str,
    user_prompt: str,
    cwd: Path,
    draft_dir: Path | None = None,
    timeout_seconds: int = 300,
    allow_tools: bool = True,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    if len(user_prompt) > MAX_THINK_CONTEXT_CHARS:
        head_budget = 60_000
        tail_budget = MAX_THINK_CONTEXT_CHARS - head_budget - 40
        user_prompt = (
            user_prompt[:head_budget]
            + "\n\n[… middle truncated …]\n\n"
            + user_prompt[-tail_budget:]
        )

    pid = provider_id.strip().lower()
    provider_label = _provider_display_label(pid)
    resolver = binary_resolver or outbox_cleanup._resolve_provider_binary
    cli_path = resolver(pid)
    if cli_path is None:
        raise OutboxIdeationError(
            "ideation_cli_not_found",
            f"{pid} CLI was not found on this Mac.",
            status=503,
        )

    clean_model = (model or "").strip() or None
    cmd, stdin_text = build_ideation_command(
        provider_id=pid,
        cli_path=cli_path,
        model=clean_model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        cwd=cwd,
        draft_dir=draft_dir,
        allow_tools=allow_tools,
    )
    env = managed_child_environment()
    env["PAIRLING_OUTBOX_IDEATION"] = "1"
    if pid == "claude":
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)

    def _emit_progress(phase: str, message: str, step: int = 1, word_count: int = 0) -> None:
        if progress_callback is None:
            return
        try:
            progress_callback(
                {
                    "phase": phase,
                    "provider": pid,
                    "model": clean_model,
                    "step": step,
                    "word_count": word_count,
                    "message": message,
                }
            )
        except Exception:
            pass

    _emit_progress("starting", f"Starting {provider_label}…", step=1)

    if runner is not None or progress_callback is None:
        run_fn = runner or subprocess.run
        try:
            proc = run_fn(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                cwd=str(cwd),
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise OutboxIdeationError(
                "ideation_timeout",
                f"{pid} timed out while thinking.",
                status=504,
            ) from exc
        except OSError as exc:
            raise OutboxIdeationError(
                "ideation_launch_failed",
                f"Could not launch {pid}: {exc}",
                status=502,
            ) from exc

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:400]
            raise OutboxIdeationError(
                "ideation_provider_failed",
                f"{pid} failed: {err or f'exit {proc.returncode}'}",
                status=502,
            )

        output = (proc.stdout or "").strip()
        if not output:
            raise OutboxIdeationError(
                "ideation_empty_output",
                f"{pid} returned an empty response.",
                status=502,
            )
        _emit_progress("completed", f"{provider_label} finished.", step=2, word_count=len(output.split()))
        return output

    started = time.time()
    try:
        popen = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(cwd),
            env=env,
        )
    except OSError as exc:
        raise OutboxIdeationError(
            "ideation_launch_failed",
            f"Could not launch {pid}: {exc}",
            status=502,
        ) from exc

    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []
    chunks_lock = threading.Lock()

    def _feed_stdin() -> None:
        if popen.stdin is None:
            return
        try:
            if stdin_text:
                popen.stdin.write(stdin_text)
            popen.stdin.close()
        except OSError:
            pass

    def _drain_stream(pipe: Any, sink: list[str]) -> None:
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(512)
                if not chunk:
                    break
                with chunks_lock:
                    sink.append(chunk)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    t_in = threading.Thread(target=_feed_stdin, daemon=True)
    t_out = threading.Thread(target=_drain_stream, args=(popen.stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(popen.stderr, stderr_chunks), daemon=True)
    t_in.start()
    t_out.start()
    t_err.start()

    last_message = ""
    step_num = 1
    while True:
        rc = popen.poll()
        if rc is not None:
            break
        elapsed = time.time() - started
        if elapsed >= timeout_seconds:
            try:
                popen.terminate()
                popen.wait(timeout=2)
            except Exception:
                try:
                    popen.kill()
                except Exception:
                    pass
            raise OutboxIdeationError(
                "ideation_timeout",
                f"{pid} timed out while thinking.",
                status=504,
            )

        with chunks_lock:
            current_out = "".join(stdout_chunks)
        words = len(current_out.split())
        if words > 0:
            step_num = max(step_num, 2)
            msg = f"Drafting with {provider_label} · {words} words…"
            phase = "generating"
        elif pid == "antigravity" and allow_tools and elapsed >= 2.0:
            hint = _latest_antigravity_step_hint(started)
            if hint is not None:
                agy_step, agy_msg = hint
                step_num = max(step_num, agy_step + 1)
                msg = f"{provider_label} · {agy_msg}"
                phase = "tool"
            else:
                msg = f"Reasoning with {provider_label}…"
                phase = "thinking"
        elif elapsed < 5.0:
            msg = f"Reading notebook sources with {provider_label}…"
            phase = "thinking"
        elif elapsed < 18.0:
            msg = f"Reasoning with {provider_label}…"
            phase = "thinking"
        else:
            msg = f"Synthesizing response with {provider_label}…"
            phase = "thinking"

        if msg != last_message:
            last_message = msg
            _emit_progress(phase, msg, step=step_num, word_count=words)
        time.sleep(0.8)

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    stdout_text = "".join(stdout_chunks)
    stderr_text = "".join(stderr_chunks)

    if popen.returncode != 0:
        err = (stderr_text or stdout_text or "").strip()[:400]
        raise OutboxIdeationError(
            "ideation_provider_failed",
            f"{pid} failed: {err or f'exit {popen.returncode}'}",
            status=502,
        )

    output = stdout_text.strip()
    if not output:
        raise OutboxIdeationError(
            "ideation_empty_output",
            f"{pid} returned an empty response.",
            status=502,
        )
    _emit_progress("completed", f"{provider_label} finished.", step=step_num + 1, word_count=len(output.split()))
    return output


def compose_turn_prompt(
    *,
    prompt: str | None,
    move: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
) -> tuple[str, str]:
    """Return (effective_user_label, full_model_prompt) for one Think turn."""
    clean_prompt = (prompt or "").strip()
    clean_move = (move or "").strip().lower()
    if clean_move:
        if clean_move not in IDEATION_MOVES:
            raise OutboxIdeationError(
                "unknown_ideation_move",
                f"Unknown ideation move '{clean_move}'.",
                status=400,
            )
        move_label, move_instruction = IDEATION_MOVES[clean_move]
        if clean_prompt:
            user_message = f"{move_instruction}\n\nAdditional user focus:\n{clean_prompt}"
            display_label = f"{move_label}: {clean_prompt}"
        else:
            user_message = move_instruction
            display_label = move_label
    else:
        if not clean_prompt:
            raise OutboxIdeationError("empty_prompt", "Enter a prompt or pick an ideation move.", status=400)
        user_message = clean_prompt
        display_label = clean_prompt

    parts: list[str] = []
    materials_text = format_materials_context(
        materials,
        draft_dir=draft_dir,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    if materials_text:
        parts.append("## Attached Outbox Materials\n" + materials_text)
    history_text = format_history_context(history)
    if history_text:
        parts.append(history_text)
    parts.append("### Current Request\n" + user_message)
    return display_label, "\n\n".join(parts)


def run_think_turn(
    *,
    provider_id: str,
    model: str | None,
    prompt: str | None,
    move: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None = None,
    timeout_seconds: int = 300,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, str]:
    """Run one Think turn and return (effective_user_label, assistant_reply)."""
    display_label, full_prompt = compose_turn_prompt(
        prompt=prompt,
        move=move,
        materials=materials,
        history=history,
        draft_dir=draft_dir,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    allow_tools = materials_need_external_tools(materials, move=move, prompt=prompt)
    reply = _execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=IDEATION_SYSTEM_PROMPT,
        user_prompt=full_prompt,
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
        allow_tools=allow_tools,
        progress_callback=progress_callback,
        binary_resolver=binary_resolver,
        runner=runner,
    )
    return display_label, reply


def run_think_compare(
    *,
    provider_a: str,
    model_a: str | None,
    provider_b: str,
    model_b: str | None,
    prompt: str | None,
    move: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None = None,
    timeout_seconds: int = 300,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Run the same Think prompt concurrently on two providers and return both sides."""
    display_label, full_prompt = compose_turn_prompt(
        prompt=prompt,
        move=move,
        materials=materials,
        history=history,
        draft_dir=draft_dir,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    allow_tools = materials_need_external_tools(materials, move=move, prompt=prompt)

    def _run_side(pid: str, mdl: str | None) -> dict[str, Any]:
        try:
            content = _execute_provider_prompt(
                provider_id=pid,
                model=mdl,
                system_prompt=IDEATION_SYSTEM_PROMPT,
                user_prompt=full_prompt,
                cwd=cwd,
                draft_dir=draft_dir,
                timeout_seconds=timeout_seconds,
                allow_tools=allow_tools,
                progress_callback=progress_callback,
                binary_resolver=binary_resolver,
                runner=runner,
            )
            return {
                "ok": True,
                "provider": pid,
                "model": mdl,
                "content": content,
                "error": None,
            }
        except OutboxIdeationError as exc:
            return {
                "ok": False,
                "provider": pid,
                "model": mdl,
                "content": None,
                "error": exc.message,
            }

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(_run_side, provider_a, model_a)
        fut_b = pool.submit(_run_side, provider_b, model_b)
        side_a = fut_a.result()
        side_b = fut_b.result()

    if not side_a["ok"] and not side_b["ok"]:
        raise OutboxIdeationError(
            "compare_both_failed",
            f"Both models failed ({provider_a}: {side_a['error']}; {provider_b}: {side_b['error']}).",
            status=502,
        )
    return display_label, side_a, side_b


def run_think_merge(
    *,
    merge_provider: str,
    merge_model: str | None,
    prompt: str,
    side_a_provider: str,
    side_a_model: str | None,
    side_a_content: str,
    side_b_provider: str,
    side_b_model: str | None,
    side_b_content: str,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None = None,
    timeout_seconds: int = 300,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Synthesize two Ask Two Models replies into one unified perspective."""
    label_a = f"{side_a_provider} ({side_a_model})" if side_a_model else side_a_provider
    label_b = f"{side_b_provider} ({side_b_model})" if side_b_model else side_b_provider

    parts: list[str] = []
    materials_text = format_materials_context(
        materials,
        draft_dir=draft_dir,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    if materials_text:
        parts.append("## Attached Outbox Materials\n" + materials_text)
    history_text = format_history_context(history)
    if history_text:
        parts.append(history_text)
    parts.append(
        f"### Question Asked to Both Models\n{prompt.strip()}\n\n"
        f"### Perspective A ({label_a})\n{side_a_content.strip()}\n\n"
        f"### Perspective B ({label_b})\n{side_b_content.strip()}\n\n"
        "### Synthesis Request\n"
        "Merge the strongest ideas from both perspectives into one clear, decisive synthesis."
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    return _execute_provider_prompt(
        provider_id=merge_provider,
        model=merge_model,
        system_prompt=MERGE_TWO_MODELS_SYSTEM_PROMPT,
        user_prompt="\n\n".join(parts),
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
        allow_tools=False,
        progress_callback=progress_callback,
        binary_resolver=binary_resolver,
        runner=runner,
    )


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 2:
            if lines[-1].strip().startswith("```"):
                cleaned = "\n".join(lines[1:-1]).strip()
            else:
                cleaned = "\n".join(lines[1:]).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        pass
    first = cleaned.find("{")
    last = cleaned.rfind("}")
    if first != -1 and last > first:
        try:
            parsed = json.loads(cleaned[first : last + 1])
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return None
    return None


def run_think_distill_brief(
    *,
    provider_id: str,
    model: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None = None,
    artifact_kind: str = "brief",
    focus_instruction: str | None = None,
    timeout_seconds: int = 300,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Distill active Sources and Think conversation into a Studio output (brief, plan, or open_questions)."""
    normalized_kind = (artifact_kind or "brief").strip().lower()
    if normalized_kind not in STUDIO_ARTIFACT_PROMPTS:
        raise OutboxIdeationError(
            "unknown_studio_artifact_kind",
            f"Unknown Studio artifact kind '{normalized_kind}'.",
            status=400,
        )
    system_prompt, instruction = STUDIO_ARTIFACT_PROMPTS[normalized_kind]
    parts: list[str] = []
    materials_text = format_materials_context(
        materials,
        draft_dir=draft_dir,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    if materials_text:
        parts.append("## Attached Notebook Sources\n" + materials_text)
    history_text = format_history_context(history)
    if history_text:
        parts.append(history_text)
    if not parts:
        raise OutboxIdeationError(
            "nothing_to_distill",
            "Add Sources or Think turns before generating a Studio output.",
            status=400,
        )
    extra = (focus_instruction or "").strip()
    request_block = f"### Studio Request\n{instruction}"
    if extra:
        request_block += f"\n\nAdditional user focus:\n{extra}"
    parts.append(request_block)
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    allow_tools = materials_need_external_tools(materials, prompt=focus_instruction)
    return _execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=system_prompt,
        user_prompt="\n\n".join(parts),
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
        allow_tools=allow_tools,
        progress_callback=progress_callback,
        binary_resolver=binary_resolver,
        runner=runner,
    )


def run_notebook_overview(
    *,
    provider_id: str,
    model: str | None,
    materials: dict[str, Any] | None,
    draft_dir: Path | None = None,
    home_dir: Path | None = None,
    timeout_seconds: int = 180,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Generate a concise title, overview summary, per-source summaries, and suggested prompts."""
    materials_text = format_materials_context(
        materials,
        draft_dir=draft_dir,
        home_dir=home_dir,
        include_source_ids=True,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    if not materials_text.strip():
        raise OutboxIdeationError(
            "nothing_to_summarize",
            "Add at least one active source before generating a Notebook overview.",
            status=400,
        )
    user_prompt = (
        "## Attached Notebook Sources\n"
        f"{materials_text}\n\n"
        "### Overview Request\n"
        "Return the JSON object with title, overview_summary, suggested_prompts, and source_summaries."
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    raw_output = _execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=NOTEBOOK_OVERVIEW_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
        allow_tools=False,
        progress_callback=progress_callback,
        binary_resolver=binary_resolver,
        runner=runner,
    )
    parsed = _extract_json_object(raw_output)
    if parsed is None:
        fallback_summary = " ".join(raw_output.split())[:600]
        return {
            "title": "",
            "overview_summary": fallback_summary,
            "suggested_prompts": [],
            "source_summaries": {},
        }
    title = str(parsed.get("title") or "").strip()[:120]
    overview_summary = str(parsed.get("overview_summary") or "").strip()[:2_000]
    raw_prompts = parsed.get("suggested_prompts")
    suggested_prompts: list[str] = []
    if isinstance(raw_prompts, list):
        for item in raw_prompts[:4]:
            text = str(item or "").strip()
            if text:
                suggested_prompts.append(text[:240])
    raw_summaries = parsed.get("source_summaries")
    source_summaries: dict[str, str] = {}
    if isinstance(raw_summaries, dict):
        for k, v in list(raw_summaries.items())[:64]:
            key = str(k or "").strip()[:128]
            val = str(v or "").strip()[:500]
            if key and val:
                source_summaries[key] = val
    return {
        "title": title,
        "overview_summary": overview_summary,
        "suggested_prompts": suggested_prompts,
        "source_summaries": source_summaries,
    }
