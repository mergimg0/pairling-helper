"""Session /btw action dispatcher across OMP mailbox, OMP PTY fallback, and Claude forks."""

from __future__ import annotations

import json
import secrets
import subprocess
import threading
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from daemon_types import ProviderId
from session_btw_omp import dispatch_omp_fallback, dispatch_omp_mailbox
from session_btw_ops import (
    BTW_SAFE_RECORD_ID_RE,
    annotate_btw_record_for_client,
    atomic_write_btw_json,
    claude_btw_history_dir,
    loads_json_dict,
    read_btw_inject_prompt_from_dir,
)


def _text(value: object) -> str:
    return str(value or "").strip()

_DELEGATED_SETTINGS_ACTIONS = frozenset({"set_model", "set_thinking", "set_name"})


@dataclass(frozen=True, slots=True)
class BtwDispatchDeps:
    home: Path
    pty_broker_present: bool
    resolve_native_alias: Callable[[str, str], str]
    qualified_session_id: Callable[[str, str], str]
    omp_mailbox_ready: Callable[[str], Mapping[str, object] | None]
    omp_mailbox_request: Callable[[str, Mapping[str, object], float], Mapping[str, object] | None]
    resolve_omp_history_dir: Callable[[str, str], Path | None]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object | None]
    broker_session_id: Callable[[object], str]
    broker_send_text_with_truth: Callable[..., tuple[Mapping[str, object], object, object]]
    send_terminal_app_text_exact: Callable[[str, str], Mapping[str, object]]
    resolve_claude_executable: Callable[[], str | None]
    resolve_claude_btw_context: Callable[[str, str], tuple[str, str | None, str]]
    spawn_claude_btw_turn: Callable[..., None]
    publish_btw_wakeup: Callable[[str, str | None], None]
    claude_procs_lock: threading.Lock
    claude_procs_map: dict[tuple[str, str], subprocess.Popen[str]]
    time_now: Callable[[], float]
    sleep: Callable[[float], None]
    resolve_btw_runner: Callable[[str], tuple[str, str, str] | None] | None = None
    resolve_provider_btw_context: (
        Callable[[str, str, str], tuple[str, str | None, Path | None, str, str]] | None
    ) = None
    provider_btw_history_dir: Callable[[str, str], Path] | None = None
    extract_session_context_summary: Callable[..., str] | None = None
    spawn_provider_btw_turn: Callable[..., None] | None = None
    btw_procs_lock: threading.Lock | None = None
    btw_procs_map: dict[tuple[str, ...], subprocess.Popen[str]] | None = None


def _refused(
    status: int, code: str, message: str, *, backend: str = "session_btw",
) -> dict[str, object]:  # allow-wire-dict
    return {
        "ok": False,
        "status": status,
        "code": code,
        "message": message,
        "backend": backend,
    }


_PROVIDER_DISPLAY_LABELS: dict[str, str] = {
    "claude": "Claude Code",
    "antigravity": "Antigravity",
    "codex": "Codex",
}


def _dispatch_provider_runner(
    deps: BtwDispatchDeps,
    *,
    provider: str,
    resolved_native: str,
    session_id: str,
    canonical_session_id: str,
    action: str,
    payload: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    use_universal = (
        deps.resolve_btw_runner is not None
        and deps.resolve_provider_btw_context is not None
        and deps.provider_btw_history_dir is not None
        and deps.spawn_provider_btw_turn is not None
    )
    if use_universal:
        assert deps.resolve_btw_runner is not None
        assert deps.resolve_provider_btw_context is not None
        assert deps.provider_btw_history_dir is not None
        assert deps.spawn_provider_btw_turn is not None
        runner = deps.resolve_btw_runner(provider)
        backend_name = runner[0] if runner is not None else f"{provider}_btw"
    else:
        claude_bin = deps.resolve_claude_executable() if provider == "claude" else None
        runner = ("claude_ephemeral_fork", "claude", claude_bin) if claude_bin else None
        backend_name = "claude_ephemeral_fork" if provider == "claude" else f"{provider}_btw"

    if action in _DELEGATED_SETTINGS_ACTIONS:
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": action,
            "applied_in_process": False,
            "delegate_to_send": True,
            "backend": backend_name,
        }
    if runner is None:
        if provider == "claude":
            return _refused(
                503,
                "claude_binary_unavailable",
                "Claude Code CLI is not installed on this Mac.",
                backend="claude_ephemeral_fork",
            )
        return _refused(
            503,
            "btw_runner_unavailable",
            f"No supported CLI runtime is installed on this Mac to answer /btw side questions for {provider}.",
            backend=backend_name,
        )
    backend, runner_kind, binary_path = runner
    if use_universal:
        assert deps.resolve_provider_btw_context is not None
        assert deps.provider_btw_history_dir is not None
        storage_id, native_fork_id, transcript_path, project_cwd, session_title = (
            deps.resolve_provider_btw_context(provider, resolved_native, session_id)
        )
        history_dir = deps.provider_btw_history_dir(provider, storage_id)
    else:
        storage_id, native_fork_id, project_cwd = deps.resolve_claude_btw_context(
            resolved_native, session_id,
        )
        transcript_path = None
        session_title = ""
        history_dir = claude_btw_history_dir(deps.home, storage_id)

    needs_context_summary = use_universal and not (
        (provider == "claude" and runner_kind == "claude" and native_fork_id)
        or (provider == "codex" and runner_kind == "codex" and native_fork_id)
    )
    procs_lock = deps.btw_procs_lock if deps.btw_procs_lock is not None else deps.claude_procs_lock

    def _is_running(rec_id: str) -> bool:
        with procs_lock:
            if deps.btw_procs_map is not None:
                return (provider, storage_id, rec_id) in deps.btw_procs_map
            return (storage_id, rec_id) in deps.claude_procs_map

    def _spawn_turn(rec_id: str, prompt_text: str, follow_up_index: int | None) -> None:
        if use_universal:
            assert deps.spawn_provider_btw_turn is not None
            context_summary = (
                deps.extract_session_context_summary(
                    provider, transcript_path, project_cwd=project_cwd, title=session_title,
                )
                if needs_context_summary and deps.extract_session_context_summary is not None
                else ""
            )
            deps.spawn_provider_btw_turn(
                provider=provider,
                runner_kind=runner_kind,
                binary_path=binary_path,
                storage_id=storage_id,
                native_fork_id=native_fork_id,
                project_cwd=project_cwd,
                session_id=session_id,
                canonical_session_id=canonical_session_id,
                record_id=rec_id,
                prompt_text=prompt_text,
                context_summary=context_summary,
                follow_up_index=follow_up_index,
            )
            return
        deps.spawn_claude_btw_turn(
            claude_bin=binary_path,
            storage_id=storage_id,
            claude_uuid=native_fork_id,
            project_cwd=project_cwd,
            session_id=session_id,
            canonical_session_id=canonical_session_id,
            record_id=rec_id,
            prompt_text=prompt_text,
            follow_up_index=follow_up_index,
        )

    if action == "ask":
        question = _text(payload.get("question"))
        if not question or len(question) > 32768:
            return _refused(
                400, "bad_question", "A non-empty question up to 32 KB is required.", backend=backend,
            )
        requested_id = _text(payload.get("record_id"))
        rec_id = requested_id if BTW_SAFE_RECORD_ID_RE.match(requested_id) else secrets.token_hex(8)
        now_ms = int(deps.time_now() * 1000)
        raw_record: dict[str, object] = {
            "id": rec_id,
            "leafId": native_fork_id or storage_id,
            "question": question,
            "answer": "",
            "status": "running",
            "createdAt": now_ms,
            "updatedAt": now_ms,
        }
        atomic_write_btw_json(history_dir / f"entry-{rec_id}.json", raw_record)
        _spawn_turn(rec_id, question, None)
        deps.publish_btw_wakeup(session_id, canonical_session_id)
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": "ask",
            "record": annotate_btw_record_for_client(
                raw_record, provider=provider, session_id=session_id,
            ),
            "backend": backend,
        }

    if action == "follow_up":
        rec_id = _text(payload.get("record_id"))
        question = _text(payload.get("question"))
        if not BTW_SAFE_RECORD_ID_RE.match(rec_id):
            return _refused(400, "bad_record_id", "Valid record_id is required.", backend=backend)
        if not question or len(question) > 32768:
            return _refused(
                400, "bad_question", "A non-empty follow-up question is required.", backend=backend,
            )
        entry_file = history_dir / f"entry-{rec_id}.json"
        if not entry_file.is_file():
            return _refused(
                404, "record_not_found", "Side-question thread was not found.", backend=backend,
            )
        try:
            loaded = loads_json_dict(entry_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return _refused(
                500, "record_corrupt", "Could not read side-question thread.", backend=backend,
            )
        if loaded is None:
            return _refused(
                500, "record_corrupt", "Invalid side-question thread.", backend=backend,
            )
        if _is_running(rec_id):
            return _refused(
                409, "btw_busy", "This side question is still streaming a reply.", backend=backend,
            )
        prior_turns = [
            f"Previous side question: {loaded.get('question', '')}\n"
            f"Previous side answer: {loaded.get('answer', '')}"
        ]
        raw_fus = loaded.get("followUps")
        follow_ups: list[object] = list(cast(list[object], raw_fus)) if isinstance(raw_fus, list) else []
        for item in follow_ups:
            if isinstance(item, Mapping):
                imap = cast(Mapping[str, object], item)
                prior_turns.append(
                    f"Follow-up question: {imap.get('question', '')}\n"
                    f"Follow-up answer: {imap.get('answer', '')}"
                )
        now_ms = int(deps.time_now() * 1000)
        fu_idx = len(follow_ups)
        follow_ups.append({
            "question": question,
            "answer": "",
            "status": "running",
            "createdAt": now_ms,
            "updatedAt": now_ms,
        })
        loaded["followUps"] = follow_ups
        loaded["updatedAt"] = now_ms
        atomic_write_btw_json(entry_file, loaded)
        combined_prompt = (
            "Side-question thread history (not part of the main transcript):\n\n"
            + "\n\n".join(prior_turns)
            + f"\n\nNew follow-up side question:\n{question}"
        )
        _spawn_turn(rec_id, combined_prompt, fu_idx)
        deps.publish_btw_wakeup(session_id, canonical_session_id)
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": "follow_up",
            "record": annotate_btw_record_for_client(
                loaded, provider=provider, session_id=session_id,
            ),
            "backend": backend,
        }

    if action == "cancel":
        rec_id = _text(payload.get("record_id"))
        cancelled_any = False
        with procs_lock:
            if deps.btw_procs_map is not None:
                u_keys = [
                    key for key in list(deps.btw_procs_map.keys())
                    if len(key) == 3
                    and key[0] == provider
                    and key[1] == storage_id
                    and (not rec_id or key[2] == rec_id)
                ]
                for key in u_keys:
                    proc = deps.btw_procs_map.pop(key, None)
                    if proc is not None:
                        cancelled_any = True
                        with suppress(OSError):
                            proc.terminate()
            else:
                c_keys = [
                    key for key in list(deps.claude_procs_map.keys())
                    if key[0] == storage_id and (not rec_id or key[1] == rec_id)
                ]
                for key in c_keys:
                    proc = deps.claude_procs_map.pop(key, None)
                    if proc is not None:
                        cancelled_any = True
                        with suppress(OSError):
                            proc.terminate()
        updated_record: dict[str, object] | None = None
        if rec_id and BTW_SAFE_RECORD_ID_RE.match(rec_id):
            ef = history_dir / f"entry-{rec_id}.json"
            if ef.is_file():
                with suppress(OSError, json.JSONDecodeError):
                    raw_cancel = loads_json_dict(ef.read_text(encoding="utf-8", errors="replace"))
                    if raw_cancel is not None:
                        now_ms = int(deps.time_now() * 1000)
                        if raw_cancel.get("status") == "running":
                            raw_cancel["status"] = "cancelled"
                        raw_fus_c = raw_cancel.get("followUps")
                        if isinstance(raw_fus_c, list):
                            for fu in cast(list[object], raw_fus_c):
                                if isinstance(fu, dict):
                                    fu_dict = cast(dict[str, object], fu)
                                    if fu_dict.get("status") == "running":
                                        fu_dict["status"] = "cancelled"
                                        fu_dict["updatedAt"] = now_ms
                        raw_cancel["updatedAt"] = now_ms
                        atomic_write_btw_json(ef, raw_cancel)
                        updated_record = annotate_btw_record_for_client(
                            raw_cancel, provider=provider, session_id=session_id,
                        )
        deps.publish_btw_wakeup(session_id, canonical_session_id)
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": "cancel",
            "cancelled": cancelled_any,
            "record": updated_record,
            "backend": backend,
        }

    if action == "inject":
        rec_id = _text(payload.get("record_id"))
        inject_prompt = _text(payload.get("prompt")) or read_btw_inject_prompt_from_dir(
            history_dir, rec_id, provider=provider, session_id=session_id,
        )
        if not inject_prompt:
            return _refused(
                400,
                "no_inject_prompt",
                "No <inject> prompt was found on this side question.",
                backend=backend,
            )
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": "inject",
            "injected": False,
            "delegate_to_send": True,
            "inject_prompt": inject_prompt,
            "backend": backend,
        }

    if action == "branch":
        provider_label = _PROVIDER_DISPLAY_LABELS.get(provider, provider.capitalize())
        return _refused(
            409,
            "branch_unsupported_for_provider",
            f"{provider_label} side questions keep the main transcript untouched. "
            "Use Inject into Session to continue in the main chat.",
            backend=backend,
        )

    return _refused(400, "bad_action", f"Unsupported /btw action: {action}", backend=backend)


def dispatch_session_btw_action(
    deps: BtwDispatchDeps,
    *,
    provider: str,
    native_id: str,
    session_id: str,
    action: str,
    payload: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    resolved_native = deps.resolve_native_alias(provider, native_id) or native_id
    canonical_session_id = deps.qualified_session_id(provider, resolved_native)
    if ProviderId.parse(provider) is ProviderId.OMP:
        if deps.omp_mailbox_ready(resolved_native) is not None:
            return dispatch_omp_mailbox(
                deps,
                resolved_native=resolved_native,
                session_id=session_id,
                canonical_session_id=canonical_session_id,
                action=action,
                payload=payload,
            )
        return dispatch_omp_fallback(
            deps,
            native_id=native_id,
            resolved_native=resolved_native,
            session_id=session_id,
            action=action,
            payload=payload,
        )
    if not use_provider_runner_supported(deps, provider):
        return _refused(
            422,
            "btw_unsupported_provider",
            f"Provider {provider} does not support /btw side questions.",
        )
    return _dispatch_provider_runner(
        deps,
        provider=provider,
        resolved_native=resolved_native,
        session_id=session_id,
        canonical_session_id=canonical_session_id,
        action=action,
        payload=payload,
    )


def use_provider_runner_supported(deps: BtwDispatchDeps, provider: str) -> bool:
    if deps.resolve_btw_runner is not None:
        return bool(provider)
    return ProviderId.parse(provider) is ProviderId.CLAUDE
