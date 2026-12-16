#!/usr/bin/env python3
"""Faithful Mac-side transcript cleanup powered by the user's visible providers."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from providers import registry_data, visibility
from providers.base import managed_child_environment, resolve_executable


CLEANUP_PROVIDER_ORDER: tuple[str, ...] = (
    "claude",
    "codex",
    "omp",
    "antigravity",
    "gemini_cli",
    "copilot",
)

SUPPORTED_CLEANUP_PROVIDERS: frozenset[str] = frozenset(CLEANUP_PROVIDER_ORDER)

_DEFAULT_PROVIDER_FALLBACK_MODELS: dict[str, tuple[str, ...]] = {
    "claude": ("sonnet", "haiku", "opus"),
    "codex": ("gpt-5.4-mini", "gpt-5.4", "gpt-5.3-codex"),
    "omp": (),
    "antigravity": (),
    "gemini_cli": (),
    "copilot": (),
}

FAITHFUL_CLEANUP_SYSTEM_PROMPT = (
    "You are cleaning up a raw voice transcript dictated by the user. "
    "Fix speech recognition errors, technical terms, punctuation, capitalization, "
    "and paragraph breaks while strictly preserving the speaker's exact ideas, "
    "meaning, details, and natural wording. "
    "Remove obvious filler stutters (like repeated 'um', 'uh', or false starts) only when "
    "removing them does not drop any substance. "
    "Do NOT summarize, do NOT shorten into bullet points unless the speaker explicitly "
    "dictated a list, do NOT add new ideas, and do NOT include any preamble, labels, "
    "or commentary. Output ONLY the cleaned transcript text."
)

MAX_CLEANUP_INPUT_CHARS = 120_000

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_JS_SOURCE_FRAME_RE = re.compile(r"^\s*\d+\s*\|")
_CARET_POINTER_RE = re.compile(r"^\s*\^+\s*$")
_JS_STACK_LINE_RE = re.compile(r"^\s*at\s+\S+")
_PROGRESS_NOISE_RE = re.compile(r"^(?:Working|Loading|Connecting|Starting)\.{0,3}$", re.IGNORECASE)
_EXPLICIT_ERROR_PREFIX_RE = re.compile(r"^(?:error|fatal|exception)\s*:\s*(.+)$", re.IGNORECASE)


def _read_omp_default_model(home: Path | None = None) -> str | None:
    """Read `modelRoles.default` from `~/.omp/agent/config.yml` when configured."""
    config_path = (home or Path.home()) / ".omp" / "agent" / "config.yml"
    try:
        text = config_path.read_text(encoding="utf-8")[:512_000]
    except (OSError, UnicodeError):
        return None
    in_model_roles = False
    roles_indent: int | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_model_roles:
            if stripped == "modelRoles:":
                in_model_roles = True
                roles_indent = indent
            continue
        if roles_indent is not None and indent <= roles_indent:
            break
        match = re.match(r'^default\s*:\s*["\']?([^"\'#\n]+?)["\']?\s*(?:#.*)?$', stripped)
        if match:
            candidate = match.group(1).strip()
            if candidate and not candidate.startswith("@"):
                return candidate[:256]
            return None
    return None


def summarize_cli_error(
    stderr: str | None,
    stdout: str | None,
    *,
    returncode: int,
    max_chars: int = 280,
) -> str:
    """Extract a clean, readable failure message from CLI stderr/stdout without raw stack dumps."""
    raw = (stderr or "").strip() or (stdout or "").strip()
    if not raw:
        return f"exit {returncode}"
    cleaned_raw = _ANSI_ESCAPE_RE.sub("", raw)
    lines = [line.strip() for line in cleaned_raw.splitlines() if line.strip()]
    if not lines:
        return f"exit {returncode}"

    # Prefer the last explicit `error: ...` line (e.g. Bun/Node/CLI errors printed after code frames).
    for line in reversed(lines):
        if _JS_SOURCE_FRAME_RE.match(line) or _CARET_POINTER_RE.match(line):
            continue
        match = _EXPLICIT_ERROR_PREFIX_RE.match(line)
        if match:
            message = match.group(1).strip()
            if message:
                return _trim_error_message(message, max_chars=max_chars)

    # Otherwise strip progress chatter, numbered code snippets, caret pointers, and stack frames.
    filtered: list[str] = []
    for line in lines:
        if (
            _PROGRESS_NOISE_RE.match(line)
            or _JS_SOURCE_FRAME_RE.match(line)
            or _CARET_POINTER_RE.match(line)
            or _JS_STACK_LINE_RE.match(line)
            or line.startswith("Traceback (most recent call last):")
        ):
            continue
        filtered.append(line)

    candidate = filtered[-1] if filtered else lines[-1]
    return _trim_error_message(candidate, max_chars=max_chars)


def _trim_error_message(message: str, *, max_chars: int) -> str:
    collapsed = " ".join(message.split())
    if len(collapsed) <= max_chars:
        return collapsed
    cutoff = collapsed.rfind(" ", 0, max_chars - 1)
    if cutoff >= max_chars // 2:
        return collapsed[:cutoff].rstrip(" ,;:") + "…"
    return collapsed[: max_chars - 1].rstrip() + "…"


@dataclass(frozen=True)
class OutboxCleanupError(Exception):
    code: str
    message: str
    status: int = 502

    def __str__(self) -> str:
        return self.message


def _entry_attr(entry: Any, key: str, default: Any = None) -> Any:
    if entry is None:
        return default
    if isinstance(entry, dict):
        return entry.get(key, default)
    return getattr(entry, key, default)


def _resolve_provider_binary(provider_id: str) -> Path | None:
    entry = registry_data.entry_or_none(provider_id)
    if entry is None:
        return None
    binary_name = str(_entry_attr(entry, "binary_name") or provider_id)
    raw_candidates = _entry_attr(entry, "binary_candidates") or ()
    candidates = [str(c) for c in raw_candidates]
    env_override = _entry_attr(entry, "env_override")
    resolved = resolve_executable(
        binary_name,
        candidates,
        env_var=str(env_override) if isinstance(env_override, str) and env_override else None,
    )
    if resolved is None:
        return None
    if isinstance(resolved, Path):
        return resolved
    return getattr(resolved, "path", None)


def list_cleanup_providers(
    *,
    home: Path | None = None,
    provider_inventory: list[dict[str, Any]] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
) -> list[dict[str, Any]]:
    """Return visible, installed cleanup-capable providers and their models."""
    excluded = visibility.read_excluded(home)
    resolver = binary_resolver or _resolve_provider_binary
    inventory_by_id: dict[str, dict[str, Any]] = {}
    for row in provider_inventory or []:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            inventory_by_id[row["id"].strip().lower()] = row

    result: list[dict[str, Any]] = []
    for pid in CLEANUP_PROVIDER_ORDER:
        if pid in excluded:
            continue
        inv = inventory_by_id.get(pid)
        if inv is not None:
            installed = bool(inv.get("installed", False))
            if not installed:
                continue
            display_name = str(inv.get("display_name") or pid.title())
            default_model = inv.get("default_model")
            if not isinstance(default_model, str) or not default_model.strip():
                default_model = None
            raw_models = inv.get("available_models")
            models = [
                str(m).strip()
                for m in (raw_models if isinstance(raw_models, list) else [])
                if isinstance(m, str) and str(m).strip()
            ]
        else:
            if resolver(pid) is None:
                continue
            entry = registry_data.entry_or_none(pid)
            display_name = str(_entry_attr(entry, "display_name") or pid.title())
            default_model = None
            models = []

        if pid == "omp" and default_model is None:
            default_model = _read_omp_default_model(home)

        fallback_models = list(_DEFAULT_PROVIDER_FALLBACK_MODELS.get(pid, ()))
        merged_models: list[str] = []
        seen: set[str] = set()
        for candidate in ([default_model] if default_model else []) + models + fallback_models:
            if candidate and candidate not in seen:
                seen.add(candidate)
                merged_models.append(candidate)

        # Never promote an arbitrary scraped session model into OMP's default;
        # when OMP has no configured default, omitting `--model` lets OMP use its own default.
        if default_model is None and merged_models and pid != "omp":
            default_model = merged_models[0]

        result.append({
            "id": pid,
            "display_name": display_name,
            "default_model": default_model,
            "available_models": merged_models,
        })
    return result


def resolve_cleanup_target(
    *,
    requested_provider: str | None,
    requested_model: str | None,
    saved_provider: str | None,
    saved_model: str | None,
    available_providers: list[dict[str, Any]],
) -> tuple[str, str | None]:
    """Resolve the exact (provider_id, model) to execute for transcript cleanup."""
    by_id = {row["id"]: row for row in available_providers}

    if requested_provider:
        pid = requested_provider.strip().lower()
        if pid not in SUPPORTED_CLEANUP_PROVIDERS:
            raise OutboxCleanupError(
                "unsupported_cleanup_provider",
                f"Provider '{pid}' does not support transcript cleanup.",
                status=400,
            )
        if pid not in by_id:
            raise OutboxCleanupError(
                "cleanup_provider_unavailable",
                f"Provider '{pid}' is not installed or is hidden on this Mac.",
                status=503,
            )
        model = (requested_model or "").strip() or by_id[pid].get("default_model")
        return pid, model

    if saved_provider:
        pid = saved_provider.strip().lower()
        if pid in by_id:
            model = (saved_model or "").strip() or by_id[pid].get("default_model")
            return pid, model

    if not available_providers:
        raise OutboxCleanupError(
            "no_cleanup_provider_available",
            "No visible Mac provider CLI is installed for transcript cleanup.",
            status=503,
        )

    first = available_providers[0]
    return str(first["id"]), first.get("default_model")


def build_cleanup_command(
    *,
    provider_id: str,
    cli_path: Path,
    model: str | None,
    raw_transcript: str,
) -> tuple[list[str], str | None]:
    """Return (argv, stdin_text) for the selected provider's non-interactive print mode."""
    user_payload = (
        "Clean up the following raw voice transcript faithfully. "
        "Output ONLY the cleaned transcript text.\n\n"
        f"<transcript>\n{raw_transcript}\n</transcript>"
    )
    combined_prompt = f"{FAITHFUL_CLEANUP_SYSTEM_PROMPT}\n\n{user_payload}"

    if provider_id == "claude":
        cmd = [
            str(cli_path),
            "-p",
            "--output-format",
            "text",
            "--tools",
            "",
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.extend(["--append-system-prompt", FAITHFUL_CLEANUP_SYSTEM_PROMPT])
        return cmd, user_payload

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
            "/tmp",
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append("-")
        return cmd, combined_prompt

    if provider_id == "omp":
        cmd = [
            str(cli_path),
            "-p",
            "--no-session",
            "--no-tools",
            "--mode",
            "text",
            "--system-prompt",
            FAITHFUL_CLEANUP_SYSTEM_PROMPT,
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.extend(["--", user_payload])
        return cmd, None

    if provider_id == "antigravity":
        cmd = [
            str(cli_path),
            "--output-format",
            "text",
            "--disable-slash-commands",
            "--settings",
            '{"trustedWorkspaces":["/tmp","/private/tmp"]}',
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined_prompt}")
        return cmd, None

    if provider_id == "gemini_cli":
        cmd = [
            str(cli_path),
            "--approval-mode",
            "plan",
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined_prompt}")
        return cmd, None

    if provider_id == "copilot":
        cmd = [
            str(cli_path),
        ]
        if model:
            cmd.extend(["--model", model])
        cmd.append(f"-p={combined_prompt}")
        return cmd, None

    raise OutboxCleanupError(
        "unsupported_cleanup_provider",
        f"Provider '{provider_id}' does not support transcript cleanup.",
        status=400,
    )


def _strip_wrapping_tags(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("<transcript>") and cleaned.endswith("</transcript>"):
        cleaned = cleaned[len("<transcript>"):-len("</transcript>")].strip()
    return cleaned


def run_transcript_cleanup(
    *,
    provider_id: str,
    model: str | None,
    raw_transcript: str,
    timeout_seconds: int = 90,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Execute faithful transcript cleanup using the specified Mac provider CLI."""
    text = raw_transcript.strip()
    if not text:
        raise OutboxCleanupError("empty_transcript", "Transcript is empty.", status=400)
    if len(text) > MAX_CLEANUP_INPUT_CHARS:
        raise OutboxCleanupError(
            "transcript_too_large",
            f"Transcript exceeds the {MAX_CLEANUP_INPUT_CHARS}-character cleanup limit.",
            status=413,
        )

    pid = provider_id.strip().lower()
    resolver = binary_resolver or _resolve_provider_binary
    cli_path = resolver(pid)
    if cli_path is None:
        raise OutboxCleanupError(
            "cleanup_cli_not_found",
            f"{pid} CLI was not found on this Mac.",
            status=503,
        )

    cmd, stdin_text = build_cleanup_command(
        provider_id=pid,
        cli_path=cli_path,
        model=(model or "").strip() or None,
        raw_transcript=text,
    )
    run_fn = runner or subprocess.run
    env = managed_child_environment()
    # Keep Claude interactive OAuth env variable stripped just like interactive runs.
    if pid == "claude":
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)

    try:
        proc = run_fn(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            cwd="/tmp",
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise OutboxCleanupError(
            "cleanup_timeout",
            f"{pid} timed out while cleaning up the transcript.",
            status=504,
        ) from exc
    except OSError as exc:
        raise OutboxCleanupError(
            "cleanup_launch_failed",
            f"Could not launch {pid}: {exc}",
            status=502,
        ) from exc

    if proc.returncode != 0:
        err = summarize_cli_error(proc.stderr, proc.stdout, returncode=proc.returncode)
        raise OutboxCleanupError(
            "cleanup_provider_failed",
            f"{pid} cleanup failed: {err}",
            status=502,
        )

    output = _strip_wrapping_tags(proc.stdout or "")
    if not output:
        raise OutboxCleanupError(
            "cleanup_empty_output",
            f"{pid} returned an empty cleaned transcript.",
            status=502,
        )
    return output
