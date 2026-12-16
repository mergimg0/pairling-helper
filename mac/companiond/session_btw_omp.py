"""OMP mailbox and PTY fallback /btw side-question action dispatchers."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

from session_btw_ops import (
    BTW_SAFE_RECORD_ID_RE,
    annotate_btw_record_for_client,
    loads_json_dict,
    read_btw_inject_prompt_from_dir,
)

_DELEGATED_SETTINGS_ACTIONS = frozenset({"set_model", "set_thinking", "set_name"})
_CONFLICT_CODES = frozenset({
    "btw_busy",
    "branch_requires_idle",
    "branch_leaf_moved",
    "branch_single_turn_only",
})


class OmpBtwDepsLike(Protocol):
    @property
    def pty_broker_present(self) -> bool: ...
    @property
    def omp_mailbox_request(
        self,
    ) -> Callable[[str, Mapping[str, object], float], Mapping[str, object] | None]: ...
    @property
    def resolve_omp_history_dir(self) -> Callable[[str, str], Path | None]: ...
    @property
    def registry_get(self) -> Callable[[str, str], Mapping[str, object] | None]: ...
    @property
    def registry_owned_broker_session(
        self,
    ) -> Callable[[str, str, Mapping[str, object]], object | None]: ...
    @property
    def broker_session_id(self) -> Callable[[object], str]: ...
    @property
    def broker_send_text_with_truth(
        self,
    ) -> Callable[..., tuple[Mapping[str, object], object, object]]: ...
    @property
    def send_terminal_app_text_exact(self) -> Callable[[str, str], Mapping[str, object]]: ...
    @property
    def publish_btw_wakeup(self) -> Callable[[str, str | None], None]: ...
    @property
    def time_now(self) -> Callable[[], float]: ...
    @property
    def sleep(self) -> Callable[[float], None]: ...


def _text(value: object) -> str:
    return str(value or "").strip()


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


def dispatch_omp_mailbox(
    deps: OmpBtwDepsLike,
    *,
    resolved_native: str,
    session_id: str,
    canonical_session_id: str,
    action: str,
    payload: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    backend = "omp_extension_mailbox"
    req: dict[str, object] = {"action": action}
    if action in {"ask", "follow_up"}:
        question = _text(payload.get("question"))
        if not question or len(question) > 32768:
            return _refused(
                400, "bad_question", "A non-empty question up to 32 KB is required.", backend=backend,
            )
        req["question"] = question
    if action in {"follow_up", "cancel", "inject", "branch"}:
        rec_id = _text(payload.get("record_id"))
        if rec_id and not BTW_SAFE_RECORD_ID_RE.match(rec_id):
            return _refused(400, "bad_record_id", "Invalid record_id.", backend=backend)
        if action != "cancel" and not rec_id:
            return _refused(400, "record_id_required", "record_id is required.", backend=backend)
        if rec_id:
            req["recordId"] = rec_id
    if action == "ask":
        rec_id = _text(payload.get("record_id"))
        if rec_id and BTW_SAFE_RECORD_ID_RE.match(rec_id):
            req["recordId"] = rec_id
    elif action == "set_model":
        req["model"] = _text(payload.get("model"))
    elif action == "set_thinking":
        req["level"] = _text(payload.get("level"))
    elif action == "set_name":
        req["name"] = _text(payload.get("name"))

    res = deps.omp_mailbox_request(resolved_native, req, 4.0)
    if res is None:
        return _refused(
            503,
            "btw_mailbox_timeout",
            "The OMP session did not respond to the side-question mailbox in time.",
            backend=backend,
        )
    if not res.get("ok"):
        raw_err = res.get("error")
        err: Mapping[str, object] = cast(Mapping[str, object], raw_err) if isinstance(raw_err, Mapping) else {}
        code = str(err.get("code") or "btw_action_rejected")
        msg = str(err.get("message") or "The OMP session rejected the side-question action.")
        http_status = 404 if "not_found" in code else (409 if code in _CONFLICT_CODES else 400)
        return _refused(http_status, code, msg, backend=backend)

    out: dict[str, object] = {
        "ok": True,
        "status": 200,
        "session_id": session_id,
        "action": action,
        "backend": backend,
    }
    raw_record = res.get("record")
    if isinstance(raw_record, Mapping):
        out["record"] = annotate_btw_record_for_client(
            cast(Mapping[str, object], raw_record), provider="omp", session_id=session_id,
        )
    if action == "inject":
        out["injected"] = True
        out["delegate_to_send"] = False
        out["inject_prompt"] = str(res.get("injected_text") or "")
    elif action == "branch":
        out["branched"] = True
    elif action in _DELEGATED_SETTINGS_ACTIONS:
        out["applied_in_process"] = True
        out["delegate_to_send"] = False
        for key in ("model", "thinking_level", "name"):
            if key in res:
                out[key] = res[key]
    deps.publish_btw_wakeup(session_id, canonical_session_id)
    return out


def dispatch_omp_fallback(
    deps: OmpBtwDepsLike,
    *,
    native_id: str,
    resolved_native: str,
    session_id: str,
    action: str,
    payload: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    backend = "omp_pty_fallback"
    if action in _DELEGATED_SETTINGS_ACTIONS:
        return {
            "ok": True,
            "status": 200,
            "session_id": session_id,
            "action": action,
            "applied_in_process": False,
            "delegate_to_send": True,
            "backend": backend,
        }
    if action == "inject":
        rec_id = _text(payload.get("record_id"))
        history_dir = deps.resolve_omp_history_dir(resolved_native, session_id)
        inject_prompt = _text(payload.get("prompt")) or read_btw_inject_prompt_from_dir(
            history_dir, rec_id, provider="omp", session_id=session_id,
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
    if action != "ask":
        return _refused(
            409,
            "btw_mailbox_unavailable",
            "This OMP session was started before live side-question controls were loaded. "
            "Restart or resume the session to use follow-ups, cancel, or branch.",
            backend=backend,
        )
    question = " ".join(str(payload.get("question") or "").split())
    if not question or len(question) > 16384:
        return _refused(400, "bad_question", "A non-empty question is required.", backend=backend)
    reg = deps.registry_get("omp", resolved_native) or deps.registry_get("omp", native_id)
    if not reg or reg.get("closed_at") is not None:
        return _refused(409, "session_closed", "OMP session is closed.", backend=backend)
    history_dir = deps.resolve_omp_history_dir(resolved_native, session_id)
    before_names: set[str] = set()
    if history_dir and history_dir.is_dir():
        with suppress(OSError):
            before_names = {
                p.name for p in history_dir.iterdir()
                if p.name.startswith("entry-") and p.name.endswith(".json")
            }
    slash_line = f"/btw {question}"
    broker_session = deps.registry_owned_broker_session("omp", resolved_native, reg)
    if broker_session is not None and deps.pty_broker_present:
        send_res, _, _ = deps.broker_send_text_with_truth(
            deps.broker_session_id(broker_session), slash_line, public_session_id=session_id,
        )
    else:
        tty = _text(reg.get("terminal_tty"))
        if not tty:
            return _refused(
                409, "terminal_unavailable", "OMP session has no controllable terminal.", backend=backend,
            )
        send_res = deps.send_terminal_app_text_exact(tty, slash_line)
    if not send_res.get("ok"):
        return _refused(
            503, "pty_send_failed", "Could not dispatch /btw to the OMP terminal.", backend=backend,
        )

    matched_record: dict[str, object] | None = None
    if history_dir is not None:
        wait_until = deps.time_now() + 1.8
        while deps.time_now() < wait_until:
            if history_dir.is_dir():
                new_files: list[Path] = []
                with suppress(OSError):
                    new_files = [
                        p for p in history_dir.iterdir()
                        if p.name.startswith("entry-")
                        and p.name.endswith(".json")
                        and p.name not in before_names
                    ]
                if new_files:
                    newest = max(new_files, key=lambda p: p.stat().st_mtime_ns)
                    with suppress(OSError, json.JSONDecodeError):
                        raw = loads_json_dict(newest.read_text(encoding="utf-8", errors="replace"))
                        if raw is not None and raw.get("id"):
                            matched_record = annotate_btw_record_for_client(
                                raw, provider="omp", session_id=session_id,
                            )
                            break
            deps.sleep(0.06)
    return {
        "ok": True,
        "status": 200,
        "session_id": session_id,
        "action": "ask",
        "record": matched_record,
        "pending_terminal_capture": matched_record is None,
        "backend": backend,
    }
