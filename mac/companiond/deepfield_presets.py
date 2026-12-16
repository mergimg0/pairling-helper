"""Strictly typed Deepfield observation drop and prompt-helper/preset helpers.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Preserves O_NOFOLLOW
+ owner-UID verification, atomic os.link publishing, and prompt rewrite context
assembly.
"""

from __future__ import annotations

import os
import secrets
import stat
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from daemon_types import GitWorkspaceStatus

DEEPFIELD_MAX_BYTES: Final[int] = 65_536
PROMPT_HELPER_MAX_DRAFT_CHARS: Final[int] = 40_000


class UnsafeDeepfieldPathError(OSError):
    """The observation destination failed no-follow or ownership validation."""


def deepfield_directory_flags() -> int:
    """Return mandatory O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC flags."""
    nofollow = cast(object, getattr(os, "O_NOFOLLOW", None))
    directory = cast(object, getattr(os, "O_DIRECTORY", None))
    if not isinstance(nofollow, int) or not isinstance(directory, int):
        raise UnsafeDeepfieldPathError("no-follow directory opens are unavailable")
    cloexec = cast(object, getattr(os, "O_CLOEXEC", 0))
    return os.O_RDONLY | nofollow | directory | (cloexec if isinstance(cloexec, int) else 0)


def open_owned_deepfield_directory(path: Path | str, *, dir_fd: int | None = None) -> int:
    """Open a directory without following symlinks and verify current-user ownership."""
    try:
        descriptor = os.open(path, deepfield_directory_flags(), dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise UnsafeDeepfieldPathError("unsafe Deepfield directory") from exc
    try:
        directory_stat = os.fstat(descriptor)
        if not stat.S_ISDIR(directory_stat.st_mode):
            raise UnsafeDeepfieldPathError("Deepfield path is not a directory")
        if directory_stat.st_uid != os.getuid():
            raise UnsafeDeepfieldPathError("Deepfield directory has an unexpected owner")
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def deepfield_repository_root(inbox_dir: Path) -> Path:
    """Validate inbox_dir ends with observations/inbox without traversal components."""
    if (
        not inbox_dir.is_absolute()
        or any(part in {"", ".", ".."} for part in inbox_dir.parts)
        or inbox_dir.name != "inbox"
        or inbox_dir.parent.name != "observations"
    ):
        raise UnsafeDeepfieldPathError("invalid Deepfield inbox path")
    return inbox_dir.parent.parent


def open_or_create_deepfield_directory(name: str, *, parent_fd: int) -> int:
    """Open or create a single-component child directory under parent_fd safely."""
    if not name or name in {".", ".."} or "/" in name:
        raise UnsafeDeepfieldPathError("invalid Deepfield directory component")
    try:
        return open_owned_deepfield_directory(name, dir_fd=parent_fd)
    except FileNotFoundError:
        with suppress(FileExistsError):
            os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        return open_owned_deepfield_directory(name, dir_fd=parent_fd)


@dataclass(frozen=True, slots=True)
class DeepfieldDropResult:
    """Outcome of writing one verbatim observation file into Deepfield's inbox."""

    state: str
    status: int
    error_code: str | None = None
    error_message: str | None = None
    file_name: str | None = None


def write_deepfield_observation(
    raw: bytes,
    *,
    home: Path,
    inbox_dir: Path,
    open_dir_fd: Callable[..., int],
    ensure_dir_fd: Callable[..., int],
    strftime: Callable[[str], str],
) -> DeepfieldDropResult:
    """Validate observatory path and atomically publish a verbatim .md observation."""
    try:
        deepfield_root = deepfield_repository_root(inbox_dir)
        project_fd = open_dir_fd(deepfield_root, root=home)
    except FileNotFoundError:
        return DeepfieldDropResult("rejected", 404, "no_observatory", "deepfield is not present on this Mac")
    except (OSError, ValueError):
        return DeepfieldDropResult(
            "rejected", 409, "unsafe_observatory_path", "deepfield repository path is unsafe"
        )
    else:
        os.close(project_fd)

    if not raw.strip():
        return DeepfieldDropResult("rejected", 400, "empty", "empty observation")
    if len(raw) > DEEPFIELD_MAX_BYTES:
        return DeepfieldDropResult("rejected", 413, "too_large", "observation exceeds 64KB")

    published_path: Path | None = None
    directory_fd = -1
    temporary_name: str | None = None
    try:
        directory_fd = ensure_dir_fd(inbox_dir, root=deepfield_root, mode=0o700)
    except FileNotFoundError:
        return DeepfieldDropResult("rejected", 404, "no_observatory", "deepfield is not present on this Mac")
    except (OSError, ValueError):
        return DeepfieldDropResult(
            "rejected", 409, "unsafe_observatory_path", "deepfield repository path is unsafe"
        )

    try:
        stamp = strftime("%Y-%m-%d-%H%M%S")
        header = f"<!-- caught {strftime('%Y-%m-%d %H:%M:%S %Z')} via pairling-blurt, unprocessed -->\n\n".encode()
        payload = header + raw + (b"" if raw.endswith(b"\n") else b"\n")
        temporary_name = f".{stamp}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | int(getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(temporary_name, flags, 0o600, dir_fd=directory_fd)
        try:
            file_stat = os.fstat(fd)
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != os.getuid():
                raise UnsafeDeepfieldPathError("unsafe observation temporary file")
            view = memoryview(payload)
            written = 0
            while written < len(view):
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError("observation write made no progress")
                written += count
            os.fsync(fd)
        finally:
            os.close(fd)

        suffix = 1
        while True:
            name = f"{stamp}.md" if suffix == 1 else f"{stamp}-{suffix}.md"
            try:
                os.link(
                    temporary_name,
                    name,
                    src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd,
                    follow_symlinks=False,
                )
                published_path = inbox_dir / name
                break
            except FileExistsError:
                suffix += 1
                if suffix > 100_000:
                    raise
        os.fsync(directory_fd)
    except Exception as exc:  # noqa: BLE001 - map write failure to durable indeterminate/failed receipt
        return DeepfieldDropResult(
            state="indeterminate" if published_path is not None else "failed",
            status=500,
            error_code="observation_outcome_unknown" if published_path is not None else "write_failed",
            error_message=f"{type(exc).__name__}",
            file_name=published_path.name if published_path is not None else None,
        )
    finally:
        if directory_fd >= 0:
            if temporary_name is not None:
                with suppress(OSError):
                    os.unlink(temporary_name, dir_fd=directory_fd)
            os.close(directory_fd)
    return DeepfieldDropResult("applied", 200, file_name=published_path.name)


@dataclass(frozen=True, slots=True)
class PromptRewriteRequest:
    """Validated inputs + assembled prompt/system strings for local prompt rewriting."""

    provider: str
    model: str
    system: str
    prompt: str
    used_repo_context: bool


def build_prompt_rewrite_request(
    payload: Mapping[str, object],
    *,
    canonical_user_dir: Callable[[str], str],
    git_status: Callable[[str], GitWorkspaceStatus],
) -> PromptRewriteRequest | tuple[int, str, str]:
    """Validate /prompt-helper/rewrite payload and gather optional repo context."""
    draft = str(payload.get("draft") or "").strip()
    if not draft:
        return 400, "draft_required", "draft is required"
    if len(draft) > PROMPT_HELPER_MAX_DRAFT_CHARS:
        return 413, "draft_too_long", "draft exceeds 40,000 characters"
    instructions = str(
        payload.get("instructions")
        or "Rewrite this prompt to be clearer, more actionable, and well structured."
    ).strip()[:4000]
    preset_name = str(payload.get("preset_name") or payload.get("preset_id") or "Rewrite").strip()[:120]
    provider = str(payload.get("provider") or "claude").strip().lower()
    model = "gpt-5.4" if provider == "codex" else "claude-sonnet-4-6"
    repo_parts: list[str] = []
    used_repo = False
    project_input = str(payload.get("project") or "").strip()
    if project_input:
        try:
            project = canonical_user_dir(project_input)
            used_repo = True
            repo_parts.append(f"Repository directory: {project}")
            gs = git_status(project)
            if gs.branch:
                repo_parts.append(f"Git branch: {gs.branch}")
            if gs.modified_lines:
                repo_parts.append("Modified files:\n" + "\n".join(gs.modified_lines))
            if gs.recent_commits:
                repo_parts.append("Recent commits:\n" + "\n".join(gs.recent_commits))
            for doc_name in ("CLAUDE.md", "AGENTS.md"):
                doc_path = Path(project) / doc_name
                if doc_path.is_file():
                    with suppress(OSError):
                        snippet = doc_path.read_text(encoding="utf-8", errors="replace").strip()[:1200]
                        if snippet:
                            repo_parts.append(f"{doc_name} excerpt:\n{snippet}")
                            break
        except Exception:  # noqa: BLE001 - optional repo context degrades gracefully
            used_repo = False
    system = (
        f"You are Pairling Prompt Helper applying preset '{preset_name}'.\n"
        f"Instructions: {instructions}\n"
        "Return ONLY the rewritten prompt text with no preamble, explanation, or surrounding markdown code fences. "
        "Preserve all technical details, file paths, identifiers, and intent from the user's draft."
    )
    sections: list[str] = []
    if repo_parts:
        sections.append("Repository context (use accurate paths/names if relevant):\n" + "\n".join(repo_parts))
    sections.append(f"Original draft:\n{draft}")
    return PromptRewriteRequest(
        provider=provider,
        model=model,
        system=system,
        prompt="\n\n".join(sections),
        used_repo_context=used_repo,
    )


def format_prompt_preset_conflict(  # allow-wire-dict
    exc: Exception,
) -> dict[str, object]:
    """Build wire error dict for PromptPresetConflict exceptions."""
    raw_current = getattr(exc, "current", None)
    current_summary: dict[str, object] | None = None
    if isinstance(raw_current, Mapping):
        current_map = cast(Mapping[str, object], raw_current)
        current_summary = {
            key: current_map.get(key)
            for key in ("slug", "name", "description", "mtime", "revision")
        }
    return {
        "code": "prompt_preset_conflict",
        "message": str(exc)[:200],
        "current": current_summary,
        "conflict_copies": getattr(exc, "conflict_copies", None),
    }
