#!/usr/bin/env python3
"""Trusted local agent runner plus the filesystem-isolated remote route contract."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from providers.base import managed_child_environment


HOME = Path.home()


@dataclass(frozen=True)
class LLMRouteError(Exception):
    code: str
    message: str
    status: int = 502

    def __str__(self) -> str:
        return self.message


def llm_route_model_family(model: str) -> str | None:
    if model in ("sonnet", "haiku", "opus"):
        return "claude"
    if model in ("gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5.3-codex"):
        return "codex"
    return None


_CLI_PATH_CACHE: dict[tuple[str, ...], Path] = {}


def find_executable(candidates: list[Path | str]) -> Path | None:
    cache_key = tuple(str(candidate) for candidate in candidates)
    cached = _CLI_PATH_CACHE.get(cache_key)
    if cached is not None and cached.exists() and os.access(cached, os.X_OK):
        return cached
    for candidate in candidates:
        path = Path(candidate)
        if path.exists() and os.access(path, os.X_OK):
            _CLI_PATH_CACHE[cache_key] = path
            return path
    return None


def run_remote_llm(
    *,
    model: str,
    prompt: str,
    system: str | None = None,
    timeout_seconds: int = 120,
) -> str:
    """Fail closed until a prompt-only backend has no access to local files.

    Agent CLIs are intentionally excluded here. Disabling model-visible tools
    does not prove that an agent process cannot load user configuration,
    project instructions, hooks, or other filesystem context.
    """
    del prompt, system, timeout_seconds
    if llm_route_model_family(model) is None:
        raise LLMRouteError(
            "invalid_model",
            "model must be sonnet|haiku|opus|gpt-5.5|gpt-5.4|gpt-5.4-mini|gpt-5.3-codex",
            400,
        )
    raise LLMRouteError(
        "remote_llm_backend_unavailable",
        "remote prompts cannot be isolated from local agent filesystem access",
        503,
    )


def run_local_prompt_rewrite(
    *,
    model: str,
    prompt: str,
    system: str | None = None,
    timeout_seconds: int = 120,
) -> str:
    """Run a prompt-only rewrite in an empty temporary working directory
    with tools disabled, falling back across installed CLIs when needed.
    """
    family = llm_route_model_family(model)
    if family is None:
        raise LLMRouteError(
            "invalid_model",
            "model must be sonnet|haiku|opus|gpt-5.5|gpt-5.4|gpt-5.4-mini|gpt-5.3-codex",
            400,
        )
    candidates: list[str] = [model]
    if family == "claude":
        candidates.append("gpt-5.4-mini")
    else:
        candidates.append("haiku")
    last_error: LLMRouteError | None = None
    for candidate_model in candidates:
        try:
            return run_local_llm(
                model=candidate_model,
                prompt=prompt,
                system=system,
                timeout_seconds=timeout_seconds,
            )
        except LLMRouteError as exc:
            last_error = exc
            if exc.code in {"claude_cli_not_found", "codex_cli_not_found"}:
                continue
            raise
    if last_error is not None:
        raise last_error
    raise LLMRouteError(
        "remote_llm_backend_unavailable",
        "no local agent CLI is installed for prompt completion",
        503,
    )


def run_local_llm(
    *,
    model: str,
    prompt: str,
    system: str | None = None,
    timeout_seconds: int = 120,
) -> str:
    """Run an agent CLI only for trusted, locally constructed Pairling prompts."""
    family = llm_route_model_family(model)
    if family is None:
        raise LLMRouteError(
            "invalid_model",
            "model must be sonnet|haiku|opus|gpt-5.5|gpt-5.4|gpt-5.4-mini|gpt-5.3-codex",
            400,
        )

    if family == "claude":
        cli = find_executable([
            HOME / ".local" / "bin" / "claude",
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude",
        ])
        if cli is None:
            raise LLMRouteError("claude_cli_not_found", "claude CLI not found", 502)
        cmd = [
            str(cli), "-p",
            "--output-format", "text",
            "--model", model,
            "--tools", "",
        ]
        if system:
            cmd.extend(["--append-system-prompt", system])
        full_prompt = prompt
    else:
        cli = find_executable([
            HOME / ".local" / "bin" / "codex",
            "/opt/homebrew/bin/codex",
            "/usr/local/bin/codex",
        ])
        if cli is None:
            raise LLMRouteError("codex_cli_not_found", "codex CLI not found", 502)
        cmd = [
            str(cli), "exec",
            "--ephemeral",
            "--skip-git-repo-check",
            "--model", model,
            "--sandbox", "read-only",
            "--ask-for-approval", "never",
            "-C", "/tmp",
            "-",
        ]
        full_prompt = f"System instructions:\n{system}\n\nUser prompt:\n{prompt}" if system else prompt

    try:
        proc = subprocess.run(
            cmd,
            input=full_prompt,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            cwd="/tmp",
            env=managed_child_environment(),
        )
    except subprocess.TimeoutExpired as exc:
        raise LLMRouteError(f"{family}_cli_timeout", f"{family} CLI timeout", 504) from exc

    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:500]
        raise LLMRouteError(f"{family}_cli_failed", f"{family} CLI failed: {err}", 502)
    return (proc.stdout or "").strip()
