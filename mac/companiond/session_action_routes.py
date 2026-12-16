"""Typed session resume/handoff/review and context-summary routes."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import uuid
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import spawn_helpers as _spawn_helpers
from daemon_infra import coerce_int
from daemon_types import GitWorkspaceStatus, ProviderId
from session_context_ops import (
    extract_session_context_summary as extract_session_context_summary,
)
from session_context_ops import (
    resolve_session_project_for_ref as resolve_session_project_for_ref,
)

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}


class _SavedOmpSessionLike(Protocol):
    session_id: str
    project: str | None
    session_path: str


class _ProbeDiagLike(Protocol):
    cli_path: object


class _ProbeResultLike(Protocol):
    diagnostics: _ProbeDiagLike


class _ProviderAdapterLike(Protocol):
    def probe(self) -> _ProbeResultLike: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SessionActionDeps:
    read_body: Callable[[], bytes | None]
    read_json_object: Callable[[], Mapping[str, object]]
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    send_unknown_provider: Callable[[str], None]
    send_unsupported_provider: Callable[[str, str], None]
    resolve_transcript: Callable[[str], Path | None]
    lookup_claude_field: Callable[[str, str], str | None]
    resolve_session_project_for_ref: Callable[[str, str], str | None]
    extract_session_context_summary: Callable[..., str]
    handle_spawn_session_broker: Callable[..., None]
    handle_resume_omp: Callable[..., None]
    handle_resume_session_broker: Callable[..., None]
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    codex_project_for_session: Callable[[str], str | None]
    normalize_codex_line: Callable[[bytes | str, str], Sequence[Mapping[str, object]]]
    omp_saved_sessions: Callable[..., Sequence[_SavedOmpSessionLike]] | None
    tail_lines: Callable[..., Sequence[str]]
    git_workspace_status: Callable[..., GitWorkspaceStatus]
    git_usable: Callable[[str], bool]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    safe_agent_native_id: Callable[[str], bool]
    canonical_user_directory: Callable[..., str]
    inject_rate_check: Callable[..., tuple[bool, int]]
    configured_spawn_model: Callable[[str], str | None]
    direct_claude_phone_command: Callable[[], str | None]
    sanitize_terminal_text_input: Callable[..., tuple[str, Mapping[str, object] | None]]
    valid_provider_filter: Callable[..., bool]
    provider_supports: Callable[[str, str], bool]
    provider_visible: Callable[[str], bool]
    provider_hidden_payload: Callable[[str], _Row]
    provider_get: Callable[[str], _ProviderAdapterLike | None]
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None]
    finalize_receipted_mutation: Callable[..., _Row]
    home: Path
    handle_resume_claude: Callable[..., None] | None = None
    handle_resume_antigravity: Callable[..., None] | None = None
    try_resume_live_handoff: Callable[..., bool] | None = None
    antigravity_transcript_path: Callable[..., Path | None] | None = None
    extract_antigravity_user_text: Callable[[object], str] | None = None
    antigravity_conversation_facts: Callable[..., Mapping[str, object] | None] | None = None


def handle_sessions_resume(*, deps: SessionActionDeps) -> None:
    try:
        payload = deps.read_json_object()
    except Exception:  # allow-swallow: malformed JSON body returns 400
        deps.reply_error(400, "bad_json", "invalid JSON")
        return
    raw_session = str(payload.get("session_id") or payload.get("id") or "").strip()
    req_provider = _text(payload.get("provider")).lower()
    parsed_provider, parsed_native = deps.parse_agent_session_ref(raw_session)
    provider = req_provider or (parsed_provider if ":" in raw_session else "claude")
    native_id = parsed_native if ":" in raw_session else raw_session
    if not native_id or not deps.safe_agent_native_id(native_id):
        deps.reply_error(400, "bad_session_id", "valid session_id required")
        return
    prompt = _text(payload.get("prompt"))
    if len(prompt) > 4000:
        deps.reply_error(413, "prompt_too_long", "prompt too long")
        return
    project_input = str(payload.get("project") or payload.get("cwd") or "").strip()
    requested_action_id = _text(payload.get("client_action_id"))
    if provider == "antigravity":
        if deps.handle_resume_antigravity is None:
            deps.reply_error(
                400, "unsupported_provider", f"resume is not supported for provider: {provider}"
            )
            return
        deps.handle_resume_antigravity(
            project=project_input,
            native_id=native_id,
            prompt=prompt,
            fallback_action_id=requested_action_id or None,
        )
        return
    if provider not in {"claude", "codex", "omp"}:
        deps.reply_error(
            400, "unsupported_provider", f"resume is not supported for provider: {provider}"
        )
        return
    if not project_input:
        project_input = deps.resolve_session_project_for_ref(provider, native_id) or ""
    try:
        project = deps.canonical_user_directory(project_input, allow_tmp=True)
    except Exception:  # allow-swallow: invalid project path returns 400
        deps.reply_error(400, "bad_project", "valid project directory required")
        return
    allowed, retry = deps.inject_rate_check("__spawn_session__")
    if not allowed:
        deps.reply_error(
            429, "rate_limited", f"rate limited, retry in {retry}s", extra={"retry_after": retry}
        )
        return
    resolved_model = _text(payload.get("model")) or deps.configured_spawn_model(provider)
    reviewed_command = ""
    if provider == "claude":
        try:
            final_uuid = str(uuid.UUID(native_id))
        except ValueError:
            deps.reply_error(400, "bad_session_id", "Claude resume requires a UUID session id")
            return
        native_id = final_uuid
        base_cmd = deps.direct_claude_phone_command()
        if not base_cmd:
            deps.reply_error(503, "claude_unavailable", "Claude CLI launch command is unavailable")
            return
        reviewed_command = f"{base_cmd} --resume {shlex.quote(final_uuid)}"
        if resolved_model:
            reviewed_command += f" --model {shlex.quote(resolved_model)}"
    action_id = requested_action_id or f"resume-{secrets.token_hex(8)}"
    body_hash = hashlib.sha256(
        json.dumps(
            {"op": "resume", "provider": provider, "native_id": native_id, "project": project},
            sort_keys=True,
        ).encode()
    ).hexdigest()
    deps.handle_spawn_session_broker(
        project,
        provider,
        native_id_override=native_id,
        first_prompt=prompt,
        spawn_action_id=action_id,
        spawn_body_hash=body_hash,
        resolved_model=resolved_model,
        reviewed_command=reviewed_command,
    )


def _handle_compiled_context_spawn(*, op: str, deps: SessionActionDeps) -> None:
    try:
        payload = deps.read_json_object()
    except Exception:  # allow-swallow: malformed JSON body returns 400
        deps.reply_error(400, "bad_json", "invalid JSON")
        return
    source_ref = str(payload.get("source_session_id") or payload.get("session_id") or "").strip()
    if op == "review":
        target_provider = str(
            payload.get("reviewer_provider")
            or payload.get("target_provider")
            or payload.get("provider")
            or ""
        ).strip().lower()
        target_label = "reviewer"
    else:
        target_provider = str(
            payload.get("target_provider") or payload.get("provider") or ""
        ).strip().lower()
        target_label = "handoff target"
    if not source_ref:
        deps.reply_error(400, "source_required", "source_session_id required")
        return
    if target_provider not in {"claude", "codex", "omp", "antigravity"}:
        deps.reply_error(
            400,
            "unsupported_provider",
            f"{target_label} must be claude, codex, omp, or antigravity (got {target_provider or 'empty'})",
        )
        return
    src_provider, src_native = deps.parse_agent_session_ref(source_ref)
    project_input = _text(payload.get("project")) or (
        deps.resolve_session_project_for_ref(src_provider, src_native) or ""
    )
    try:
        project = deps.canonical_user_directory(project_input, allow_tmp=True)
    except Exception:  # allow-swallow: invalid project path returns 400
        deps.reply_error(400, "bad_project", "valid project directory required")
        return
    allowed, retry = deps.inject_rate_check("__spawn_session__")
    if not allowed:
        deps.reply_error(
            429, "rate_limited", f"rate limited, retry in {retry}s", extra={"retry_after": retry}
        )
        return
    if op == "review":
        extra_note = str(payload.get("focus") or payload.get("note") or "").strip()
        summary = deps.extract_session_context_summary(
            src_provider, src_native, project, max_turns=6, max_chars=1800
        )
        brief_parts = [
            f"Independent code review of work from {src_provider} session ({source_ref}) in {project}.",
            "IMPORTANT: Perform a read-only review. Do NOT modify files or run destructive commands. Inspect git diff and the changed files, and report concrete bugs, regressions, security issues, missing edge cases, and test gaps with file/line references.",
        ]
        note_heading = "Review focus requested by the user"
        hash_obj = {"op": "review", "source": source_ref, "reviewer": target_provider, "project": project}
    else:
        extra_note = str(payload.get("note") or payload.get("instruction") or "").strip()
        summary = deps.extract_session_context_summary(src_provider, src_native, project)
        brief_parts = [
            f"Handoff from {src_provider} session ({source_ref}) in {project}.",
            "Pick up this work cleanly from the current repository state without repeating completed work.",
        ]
        note_heading = "Next instruction from the user"
        hash_obj = {"op": "handoff", "source": source_ref, "target": target_provider, "project": project}
    if summary:
        brief_parts.append(summary)
    if extra_note:
        brief_parts.append(f"{note_heading}:\n{extra_note}")
    raw_prompt = "\n\n".join(brief_parts)
    first_prompt, fp_err = deps.sanitize_terminal_text_input(
        raw_prompt[:3950], allow_newline=True, max_chars=4000
    )
    if fp_err:
        deps.reply_error(
            coerce_int(fp_err.get("status")) or 400, str(fp_err["code"]), str(fp_err["message"])
        )
        return
    resolved_model = _text(payload.get("model")) or deps.configured_spawn_model(target_provider)
    action_id = str(payload.get("client_action_id") or f"{op}-{secrets.token_hex(8)}")
    body_hash = hashlib.sha256(json.dumps(hash_obj, sort_keys=True).encode()).hexdigest()
    match ProviderId.parse(target_provider):
        case ProviderId.CLAUDE:
            native_override: str | None = str(uuid.uuid4())
        case ProviderId.CODEX:
            native_override = "pending-" + secrets.token_hex(8)
        case ProviderId.OMP | ProviderId.ANTIGRAVITY | None:
            native_override = None
    deps.handle_spawn_session_broker(
        project,
        target_provider,
        native_id_override=native_override,
        first_prompt=first_prompt,
        spawn_action_id=action_id,
        spawn_body_hash=body_hash,
        resolved_model=resolved_model,
    )


def handle_sessions_handoff(*, deps: SessionActionDeps) -> None:
    _handle_compiled_context_spawn(op="handoff", deps=deps)


def handle_sessions_review(*, deps: SessionActionDeps) -> None:
    _handle_compiled_context_spawn(op="review", deps=deps)


def handle_resume_omp(
    handler: object, *, project: str, native_id: str, prompt: str, deps: SessionActionDeps
) -> None:
    try:
        canonical_project = deps.canonical_user_directory(project, allow_tmp=True)
    except (ValueError, OSError) as exc:
        status, _code, msg = _spawn_helpers.map_project_dir_exception(exc, project, style="resume")
        deps.send_error(status, msg)
        return
    if not deps.safe_agent_native_id(native_id):
        deps.send_error(400, "bad OMP session id")
        return
    if len(prompt) > 4000:
        deps.send_error(413, "prompt too long")
        return
    saved_list: Sequence[_SavedOmpSessionLike] = (
        deps.omp_saved_sessions(project=canonical_project, limit=200)
        if deps.omp_saved_sessions is not None
        else ()
    )
    source_record = next((r for r in saved_list if r.session_id == native_id), None)
    if source_record is None:
        deps.send_error(404, "No OMP session exists for this project")
        return
    if not deps.provider_visible("omp"):
        deps.send_error(409, "OMP is hidden in Pairling settings.")
        return
    adapter = deps.provider_get("omp")
    if adapter is None or not str(adapter.probe().diagnostics.cli_path or ""):
        deps.send_unsupported_provider("omp", "resume")
        return
    if deps.try_resume_live_handoff is not None and deps.try_resume_live_handoff(
        provider="omp",
        native_id=native_id,
        project=canonical_project,
        prompt=prompt,
    ):
        return
    receipt_context = deps.begin_receipted_mutation(
        handler,
        receipt_scope=f"resume:{deps.qualified_session_id('omp', native_id)}",
        action_kind="resume_session",
        material={
            "provider": "omp",
            "project": canonical_project,
            "native_id": native_id,
            "prompt": prompt,
        },
        action_label="OMP session resume",
    )
    if receipt_context is None:
        return
    deps.handle_resume_session_broker(
        provider="omp",
        project=canonical_project,
        native_id=native_id,
        prompt=prompt,
        receipt_context=receipt_context,
    )


def handle_resume_session(handler: object, *, deps: SessionActionDeps) -> None:
    try:
        decoded = cast(object, json.loads(deps.read_body() or b"{}"))
    except json.JSONDecodeError:
        deps.send_error(400, "body must be JSON")
        return
    payload = _as_map(decoded)
    provider = str(payload.get("provider") or "").lower()
    project = _text(payload.get("project"))
    native_id = _text(payload.get("session_id") or payload.get("native_id"))
    prompt = _text(payload.get("prompt"))
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    if not deps.provider_supports(provider, "resume"):
        deps.send_unsupported_provider(provider, "resume")
        return
    if provider == "omp":
        deps.handle_resume_omp(project=project, native_id=native_id, prompt=prompt)
        return
    if provider == "claude" and deps.handle_resume_claude is not None:
        deps.handle_resume_claude(project=project, native_id=native_id, prompt=prompt)
        return
    if provider == "antigravity" and deps.handle_resume_antigravity is not None:
        deps.handle_resume_antigravity(project=project, native_id=native_id, prompt=prompt)
        return
    if provider != "codex":
        deps.send_unsupported_provider(provider, "resume")
        return
    try:
        project = deps.canonical_user_directory(project, allow_tmp=True)
    except (ValueError, OSError) as exc:
        status, _code, msg = _spawn_helpers.map_project_dir_exception(exc, project, style="resume")
        deps.send_error(status, msg)
        return
    if not deps.safe_agent_native_id(native_id):
        deps.send_error(400, "bad Codex session id")
        return
    if len(prompt) > 4000:
        deps.send_error(413, "prompt too long")
        return

    receipt_context = deps.begin_receipted_mutation(
        handler,
        receipt_scope=f"resume:{deps.qualified_session_id(provider, native_id)}",
        action_kind="resume_session",
        material={"provider": provider, "project": project, "native_id": native_id, "prompt": prompt},
        action_label="session resume",
    )
    if receipt_context is None:
        return

    def reject_resume(
        status: int, code: str, message: str, *, fields: Mapping[str, object]
    ) -> None:
        receipt = deps.finalize_receipted_mutation(
            receipt_context,
            state="rejected",
            http_status=status,
            backend="session_resume",
            error_code=code,
            error_message=message,
            fields=fields,
            audit_action={"type": "resume_session", "provider": provider},
        )
        deps.reply_error(status, code, message, extra={**fields, "receipt": receipt})

    if not deps.provider_visible(provider):
        body = deps.provider_hidden_payload(provider)
        err_msg = str(_as_map(body.get("error")).get("message") or "provider hidden")
        body["receipt"] = deps.finalize_receipted_mutation(
            receipt_context,
            state="rejected",
            http_status=409,
            backend="session_resume",
            error_code="provider_hidden",
            error_message=err_msg,
            fields={"provider": provider},
            audit_action={"type": "resume_session", "provider": provider},
        )
        deps.send_json(body, status=409)
        return
    if not os.path.isdir(project):
        reject_resume(
            400,
            "project_unavailable",
            "The project directory is no longer available.",
            fields={"project": project},
        )
        return
    qualified_id = deps.qualified_session_id(provider, native_id)
    transcript_path = deps.resolve_codex_transcript(native_id)
    if not transcript_path:
        reject_resume(
            404,
            "transcript_not_found",
            "No Codex transcript exists for this session.",
            fields={"session_id": qualified_id},
        )
        return
    transcript_metadata = deps.codex_rollout_meta(transcript_path) or _EMPTY_MAP
    recorded_project = _text(transcript_metadata.get("cwd"))
    if not recorded_project or os.path.realpath(recorded_project) != os.path.realpath(project):
        reject_resume(
            409,
            "project_mismatch",
            "The requested project does not match this Codex session's recorded workspace.",
            fields={"session_id": qualified_id, "project": project},
        )
        return
    allowed, retry = deps.inject_rate_check("__resume_session__")
    if not allowed:
        reject_resume(
            429, "rate_limited", f"rate limited, retry in {retry}s", fields={"retry_after": retry}
        )
        return
    deps.handle_resume_session_broker(
        provider=provider,
        project=project,
        native_id=native_id,
        prompt=prompt,
        receipt_context=receipt_context,
    )
