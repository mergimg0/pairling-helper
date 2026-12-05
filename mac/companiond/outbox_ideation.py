#!/usr/bin/env python3
"""Mac-side Outbox Think workspace engine powered by full visible provider CLIs.

Runs ideation turns, one-tap Ideation Moves, parallel Ask Two Models comparisons,
two-model synthesis merges, and Brief distillation using the user's signed-in Mac
providers without polluting the main Sessions catalog.
"""

from __future__ import annotations

import concurrent.futures
import os
import subprocess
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
    "Be clear, direct, structured, and concrete."
)

DISTILL_BRIEF_SYSTEM_PROMPT = (
    "You are distilling a Pairling Outbox Thinking Workspace into a clear, actionable Brief "
    "that can be handed straight to a coding agent or queued in Outbox. "
    "Synthesize the user's Materials and Think conversation into a tight Brief containing: "
    "1) Goal and why it matters, 2) Concrete requirements and decisions reached, "
    "3) Relevant files, links, or constraints from the Materials, and 4) Any remaining open questions. "
    "Do NOT add fluff or meta commentary. Output ONLY the clean Brief in markdown."
)

MERGE_TWO_MODELS_SYSTEM_PROMPT = (
    "You are synthesizing two independent model perspectives from a Pairling Outbox "
    "Ask Two Models comparison into one clear, stronger response. "
    "Highlight where both models agree, explicitly call out the sharpest unique insights "
    "from each side, resolve contradictions with a clear recommendation, and keep the "
    "merged answer concise and immediately useful for continuing ideation."
)

MAX_THINK_CONTEXT_CHARS = 180_000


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
) -> str:
    """Render Draft Materials (voice notes, notes, attachments, links, project) into prompt context."""
    if not isinstance(materials, dict):
        return ""
    sections: list[str] = []

    title = str(materials.get("title") or "").strip()
    if title:
        sections.append(f"Draft Title: {title}")

    project = str(materials.get("target_project_path") or "").strip()
    if project:
        sections.append(f"Target Mac Project: {project}")

    voice_notes = materials.get("voice_notes") or []
    if isinstance(voice_notes, list):
        voice_blocks: list[str] = []
        for idx, vn in enumerate(voice_notes, start=1):
            if not isinstance(vn, dict):
                continue
            text = str(vn.get("text") or vn.get("cleaned_transcript") or vn.get("raw_transcript") or "").strip()
            if text:
                voice_blocks.append(f"Voice Note {idx}:\n{text}")
        if voice_blocks:
            sections.append("### Voice Notes\n" + "\n\n".join(voice_blocks))

    notes = str(materials.get("notes_text") or "").strip()
    if notes:
        sections.append(f"### Notes\n{notes}")

    links = materials.get("links") or []
    if isinstance(links, list):
        link_lines: list[str] = []
        for link in links:
            if not isinstance(link, dict):
                continue
            url = str(link.get("url") or "").strip()
            if not url:
                continue
            label = str(link.get("title") or "").strip()
            link_lines.append(f"- {label}: {url}" if label else f"- {url}")
        if link_lines:
            sections.append("### Links\n" + "\n".join(link_lines))

    attachments = materials.get("attachments") or []
    if isinstance(attachments, list):
        att_lines: list[str] = []
        for att in attachments:
            if not isinstance(att, dict):
                continue
            name = str(att.get("display_name") or "attachment").strip()
            kind = str(att.get("kind") or "file").strip()
            att_id = str(att.get("id") or "").strip()
            local_hint = ""
            if draft_dir is not None and att_id:
                staged_dir = draft_dir / "attachments"
                if staged_dir.is_dir():
                    for candidate in staged_dir.iterdir():
                        if candidate.name.startswith(f"{att_id}_") and candidate.is_file():
                            local_hint = f" (local file: {candidate})"
                            break
            att_lines.append(f"- [{kind}] {name}{local_hint}")
        if att_lines:
            sections.append("### Attachments\n" + "\n".join(att_lines))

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
    """Pick the best working directory: valid target Mac project if set, else draft_dir, else /tmp."""
    if isinstance(materials, dict):
        raw_project = str(materials.get("target_project_path") or "").strip()
        if raw_project:
            candidate = Path(raw_project).expanduser()
            try:
                if candidate.is_dir() and not candidate.is_symlink():
                    return candidate.resolve()
            except OSError:
                pass
    if draft_dir is not None:
        try:
            draft_dir.mkdir(parents=True, exist_ok=True)
            return draft_dir
        except OSError:
            pass
    return Path("/tmp")


def build_ideation_command(
    *,
    provider_id: str,
    cli_path: Path,
    model: str | None,
    system_prompt: str,
    user_prompt: str,
    cwd: Path,
    draft_dir: Path | None = None,
) -> tuple[list[str], str | None]:
    """Build a full-tool, session-hidden noninteractive command for the given provider."""
    combined = f"{system_prompt}\n\n{user_prompt}"

    if provider_id == "claude":
        cmd = [
            str(cli_path),
            "-p",
            "--output-format",
            "text",
            "--no-session-persistence",
            "--permission-mode",
            "plan",
        ]
        if draft_dir is not None and draft_dir.is_dir() and draft_dir != cwd:
            cmd.extend(["--add-dir", str(draft_dir)])
        if model:
            cmd.extend(["--model", model])
        cmd.extend(["--append-system-prompt", system_prompt])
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
            system_prompt,
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append(user_prompt)
        return cmd, None

    if provider_id == "antigravity":
        cmd = [
            str(cli_path),
            "-p",
            "--output-format",
            "text",
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append(combined)
        return cmd, None

    if provider_id == "gemini_cli":
        cmd = [
            str(cli_path),
            "-p",
            combined,
            "--approval-mode",
            "plan",
        ]
        if model:
            cmd.extend(["--model", model])
        return cmd, None

    if provider_id == "copilot":
        cmd = [
            str(cli_path),
            "-p",
            combined,
        ]
        if model:
            cmd.extend(["--model", model])
        return cmd, None

    raise OutboxIdeationError(
        "unsupported_ideation_provider",
        f"Provider '{provider_id}' does not support Think workspace turns.",
        status=400,
    )


def _execute_provider_prompt(
    *,
    provider_id: str,
    model: str | None,
    system_prompt: str,
    user_prompt: str,
    cwd: Path,
    draft_dir: Path | None = None,
    timeout_seconds: int = 150,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    if len(user_prompt) > MAX_THINK_CONTEXT_CHARS:
        user_prompt = user_prompt[-MAX_THINK_CONTEXT_CHARS:]

    pid = provider_id.strip().lower()
    resolver = binary_resolver or outbox_cleanup._resolve_provider_binary
    cli_path = resolver(pid)
    if cli_path is None:
        raise OutboxIdeationError(
            "ideation_cli_not_found",
            f"{pid} CLI was not found on this Mac.",
            status=503,
        )

    cmd, stdin_text = build_ideation_command(
        provider_id=pid,
        cli_path=cli_path,
        model=(model or "").strip() or None,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        cwd=cwd,
        draft_dir=draft_dir,
    )
    run_fn = runner or subprocess.run
    env = managed_child_environment()
    env["PAIRLING_OUTBOX_IDEATION"] = "1"
    if pid == "claude":
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)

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
    return output


def compose_turn_prompt(
    *,
    prompt: str | None,
    move: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None,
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
    materials_text = format_materials_context(materials, draft_dir=draft_dir)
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
    timeout_seconds: int = 150,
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
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    reply = _execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=IDEATION_SYSTEM_PROMPT,
        user_prompt=full_prompt,
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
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
    timeout_seconds: int = 150,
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
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)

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
    timeout_seconds: int = 150,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Synthesize two Ask Two Models replies into one unified perspective."""
    label_a = f"{side_a_provider} ({side_a_model})" if side_a_model else side_a_provider
    label_b = f"{side_b_provider} ({side_b_model})" if side_b_model else side_b_provider

    parts: list[str] = []
    materials_text = format_materials_context(materials, draft_dir=draft_dir)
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
        binary_resolver=binary_resolver,
        runner=runner,
    )


def run_think_distill_brief(
    *,
    provider_id: str,
    model: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path | None = None,
    timeout_seconds: int = 150,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Distill Materials and Think conversation into an actionable outgoing Brief."""
    parts: list[str] = []
    materials_text = format_materials_context(materials, draft_dir=draft_dir)
    if materials_text:
        parts.append("## Attached Outbox Materials\n" + materials_text)
    history_text = format_history_context(history)
    if history_text:
        parts.append(history_text)
    if not parts:
        raise OutboxIdeationError(
            "nothing_to_distill",
            "Add Materials or Think turns before generating a Brief.",
            status=400,
        )
    parts.append(
        "### Distill Request\n"
        "Produce the clean outgoing Brief ready to send to a Mac coding session."
    )
    cwd = resolve_ideation_cwd(materials=materials, draft_dir=draft_dir)
    return _execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=DISTILL_BRIEF_SYSTEM_PROMPT,
        user_prompt="\n\n".join(parts),
        cwd=cwd,
        draft_dir=draft_dir,
        timeout_seconds=timeout_seconds,
        binary_resolver=binary_resolver,
        runner=runner,
    )
