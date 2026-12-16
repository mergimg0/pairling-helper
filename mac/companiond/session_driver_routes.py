"""Session driver remote-action and local-loop HTTP handlers."""

from __future__ import annotations

import signal
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol, cast

from http_router import error_payload
from session_driver_local import handle_session_driver_local as handle_session_driver_local


def _text(value: object) -> str:
    return str(value or "").strip()


def _int_val(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return int(raw)
    return default


class _DriverStoreLike(Protocol):
    def attach(self, **kwargs: object) -> Mapping[str, object]: ...
    def detach(self, child_session_id: str) -> Mapping[str, object] | None: ...
    def link_for_child(self, child_session_id: str) -> Mapping[str, object] | None: ...
    def mark_state(self, child_session_id: str, state: str, **kwargs: object) -> Mapping[str, object]: ...
    def detach_all_for_parent(self, parent_session_id: str) -> list[Mapping[str, object]]: ...
    def release_writer_lease(self, child_session_id: str, lease_id: str | None = None) -> object: ...
    def try_claim_writer_lease(
        self, project: str, child_session_id: str, lease_id: str, *, ttl_seconds: float,
    ) -> object: ...
    def renew_writer_lease(
        self, project: str, child_session_id: str, lease_id: str, *, ttl_seconds: float,
    ) -> object: ...
    def advance_cursor(self, child_session_id: str, generation: int, seq: int) -> object: ...


class _EventLogLike(Protocol):
    def read_with_generation_bounded(
        self,
        session_id: str,
        *,
        since_seq: int,
        limit: int,
        max_bytes: int,
        include_raw: bool,
    ) -> tuple[int, list[Mapping[str, object]], bool]: ...


@dataclass(frozen=True, slots=True)
class SessionDriverDeps:
    driver_error_cls: type[Exception]
    make_driver_error: Callable[..., Exception]
    ensure_driver_store: Callable[[], _DriverStoreLike | None]
    parse_qualified_driver_session_id: Callable[[str], tuple[str, str, str]] | None
    ensure_session_event_log: Callable[[], _EventLogLike | None]
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None]
    finalize_receipted_mutation: Callable[..., object]
    reply_error: Callable[..., None]
    read_json_object: Callable[[object], Mapping[str, object]]
    send_json: Callable[..., None]
    resolve_session_row_and_projection: Callable[
        [object, str], tuple[str, Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    spawn_antigravity_parent: Callable[[object, str, str | None, str], tuple[int, Mapping[str, object]]]
    build_child_brief: Callable[[object, str, int | None], Mapping[str, object]]
    send_text_internal: Callable[[object, str, str, str | None], tuple[int, Mapping[str, object]]]
    signal_internal: Callable[[object, str, int, str, str | None], tuple[int, Mapping[str, object]]]
    project_agent_activity: Callable[[object, Mapping[str, object]], object]
    format_parent_kickoff_prompt: Callable[..., str]
    format_parent_steering_prompt: Callable[..., str]
    answer_question: Callable[[str, str, str, Mapping[str, object]], dict[str, object]]
    alert_session_waiting: Callable[..., object]
    bump_catalog_epoch: Callable[[], None]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]] | None = None
    resolve_session_project_for_ref: Callable[[object, str, str], str | None] | None = None
    extract_session_context_summary: Callable[..., str] | None = None
    close_all_current_thread_resources: Callable[[], None] | None = None


def _err(deps: SessionDriverDeps, code: str, message: str, status: int = 400) -> Exception:
    return deps.make_driver_error(code, message, status=status)


def _driver_err_fields(exc: Exception) -> tuple[int, str, str]:
    raw_st = cast(object, getattr(exc, "status", 400))
    status = raw_st if isinstance(raw_st, int) else 400
    code = str(cast(object, getattr(exc, "code", "session_driver_error")))
    msg = str(cast(object, getattr(exc, "message", str(exc))))
    return status, code, msg


def _raise_subcall_error(
    deps: SessionDriverDeps,
    resp: Mapping[str, object],
    *,
    status: int,
    fallback_code: str,
    fallback_message: str,
    use_reason_key: bool = False,
) -> None:
    raw_err = resp.get("error")
    err_map: Mapping[str, object] = (
        cast(Mapping[str, object], raw_err) if isinstance(raw_err, Mapping) else {}
    )
    code = str(err_map.get("code") or resp.get("error_code") or fallback_code)
    fallback_body = resp.get("reason") if use_reason_key else resp.get("error")
    message = str(err_map.get("message") or fallback_body or fallback_message)
    raise _err(deps, code, message, status)


def _controllable_can_send(proj: Mapping[str, object]) -> bool:
    raw_ctrl = proj.get("controllability")
    return isinstance(raw_ctrl, Mapping) and bool(cast(Mapping[str, object], raw_ctrl).get("can_send_text"))


def handle_session_driver(deps: SessionDriverDeps, handler: object) -> None:
    driver_store = deps.ensure_driver_store()
    if driver_store is None or deps.parse_qualified_driver_session_id is None:
        deps.reply_error(handler, 503, "session_driver_unavailable", "Session driver runtime is unavailable.")
        return
    try:
        payload = deps.read_json_object(handler)
    except Exception:  # noqa: BLE001 - malformed request body returns 400
        deps.reply_error(handler, 400, "bad_json", "invalid JSON")
        return

    action = _text(payload.get("action")).lower()
    if action not in {
        "attach", "detach", "steer", "terminate_parent", "compile_context", "review_peer",
    }:
        deps.reply_error(
            handler,
            400,
            "invalid_action",
            "action must be attach, detach, steer, terminate_parent, compile_context, or review_peer",
        )
        return

    context = deps.begin_receipted_mutation(
        handler, receipt_scope=f"session_driver:{action}", action_kind=f"session_driver_{action}",
        material=payload, action_label=f"session driver {action}",
    )
    if context is None:
        return

    device_id = str(context["device_id"])
    status = 200
    error_code: str | None = None
    error_message: str | None = None
    response: dict[str, object]

    try:
        if action == "attach":
            raw_child = _text(payload.get("child_session_id"))
            canonical_child, _child_row, child_proj = deps.resolve_session_row_and_projection(
                handler, raw_child,
            )
            if child_proj is None:
                raise _err(deps, "child_session_not_found", f"Child session {raw_child} could not be found.", 404)
            if not _controllable_can_send(child_proj):
                raise _err(deps, "child_not_controllable", str(child_proj.get("control_reason") or "Child session cannot accept instructions right now."), 409)
            project = str(payload.get("project") or child_proj.get("project") or "").strip()
            if not project:
                raise _err(deps, "project_required", "Child session has no project directory.", 400)
            goal = _text(payload.get("goal"))
            raw_parent = _text(payload.get("parent_session_id"))
            spawned_parent = False
            if raw_parent:
                canonical_parent, _parent_row, parent_proj = deps.resolve_session_row_and_projection(
                    handler, raw_parent,
                )
                if parent_proj is None:
                    raise _err(deps, "parent_session_not_found", f"Parent session {raw_parent} could not be found.", 404)
                if not _controllable_can_send(parent_proj):
                    raise _err(deps, "parent_not_controllable", str(parent_proj.get("control_reason") or "Parent session cannot accept instructions right now."), 409)
            else:
                auth = cast(object, getattr(handler, "pairling_auth", None))
                raw_scopes = cast(Sequence[object] | frozenset[object] | None, getattr(auth, "scopes", None))
                if "session:spawn" not in (raw_scopes or ()):
                    raise _err(deps, "insufficient_scope", "Starting a new Antigravity parent requires session:spawn permission.", 403)
                spawn_backend = _text(payload.get("spawn_backend")) or None
                sp_status, sp_resp = deps.spawn_antigravity_parent(
                    handler, project, spawn_backend, device_id,
                )
                if not sp_resp.get("ok") or not sp_resp.get("session_id"):
                    _raise_subcall_error(
                        deps, sp_resp,
                        status=sp_status if sp_status >= 400 else 502,
                        fallback_code="parent_spawn_failed",
                        fallback_message="Could not start Antigravity parent session.",
                    )
                canonical_parent = str(sp_resp["session_id"])
                spawned_parent = True

            brief = deps.build_child_brief(handler, canonical_child, 0)
            raw_cursor = brief.get("cursor")
            cursor: Mapping[str, object] = (
                cast(Mapping[str, object], raw_cursor) if isinstance(raw_cursor, Mapping) else {}
            )
            link = driver_store.attach(
                child_session_id=canonical_child, parent_session_id=canonical_parent,
                project=project, goal=goal, initial_gen=_int_val(cursor.get("generation")),
                initial_seq=_int_val(cursor.get("to_seq")),
            )
            kickoff_text = deps.format_parent_kickoff_prompt(brief, goal=goal)

            def deliver_kickoff(parent_id: str, prompt_text: str, was_spawned: bool) -> None:
                try:
                    if was_spawned:
                        deps.sleep(1.2)
                    resolved_parent, _, _ = deps.resolve_session_row_and_projection(handler, parent_id)
                    _ = deps.send_text_internal(handler, resolved_parent, prompt_text, device_id)
                    deps.bump_catalog_epoch()
                finally:
                    if deps.close_all_current_thread_resources is not None:
                        deps.close_all_current_thread_resources()

            if spawned_parent:
                threading.Thread(
                    target=deliver_kickoff, args=(canonical_parent, kickoff_text, True),
                    name="pairling-driver-kickoff", daemon=True,
                ).start()
                kickoff_sent = True
            else:
                send_status, send_resp = deps.send_text_internal(
                    handler, canonical_parent, kickoff_text, device_id,
                )
                kickoff_sent = bool(send_resp.get("ok") or send_status < 300)

            deps.bump_catalog_epoch()
            response = {
                "ok": True, "action": "attach", "parent_session_id": canonical_parent,
                "child_session_id": canonical_child,
                "previous_parent_session_id": link.get("previous_parent_session_id"),
                "spawned_parent": spawned_parent, "kickoff_sent": kickoff_sent, "link": link,
            }

        elif action == "detach":
            raw_child = _text(payload.get("child_session_id"))
            canonical_child, _, _ = deps.resolve_session_row_and_projection(handler, raw_child)
            removed = driver_store.detach(canonical_child) or driver_store.detach(raw_child)
            deps.bump_catalog_epoch()
            response = {
                "ok": True, "action": "detach", "child_session_id": canonical_child,
                "detached": removed is not None,
                "previous_parent_session_id": removed["parent_session_id"] if removed else None,
            }

        elif action == "steer":
            raw_child = _text(payload.get("child_session_id"))
            text = _text(payload.get("text"))
            if not text:
                raise _err(deps, "empty_steering_note", "Steering note text cannot be empty.", 400)
            canonical_child, _, child_proj = deps.resolve_session_row_and_projection(handler, raw_child)
            link = driver_store.link_for_child(canonical_child) or driver_store.link_for_child(raw_child)
            if link is None:
                raise _err(deps, "driver_link_not_found", "This session is no longer attached to a parent controller.", 409)
            parent_id = str(link["parent_session_id"])
            resolved_parent, _, _ = deps.resolve_session_row_and_projection(handler, parent_id)
            steering_prompt = deps.format_parent_steering_prompt(
                child_session_id=canonical_child, provider=(child_proj or {}).get("provider"),
                model=(child_proj or {}).get("model"), text=text,
                cursor_gen=_int_val(link.get("last_delivered_gen")),
                cursor_seq=_int_val(link.get("last_delivered_seq")),
            )
            send_status, send_resp = deps.send_text_internal(
                handler, resolved_parent, steering_prompt, device_id,
            )
            if not send_resp.get("ok") and send_status >= 400:
                _raise_subcall_error(
                    deps, send_resp, status=send_status,
                    fallback_code="parent_steer_failed",
                    fallback_message="Could not send steering note to Antigravity parent.",
                    use_reason_key=True,
                )
            updated_link = driver_store.mark_state(canonical_child, "driving")
            deps.bump_catalog_epoch()
            response = {
                "ok": True, "action": "steer", "parent_session_id": resolved_parent,
                "child_session_id": canonical_child, "link": updated_link,
            }

        elif action == "compile_context":
            raw_source = str(
                payload.get("parent_session_id")
                or payload.get("source_session_id")
                or payload.get("child_session_id")
                or ""
            ).strip()
            if not raw_source:
                raise _err(deps, "source_required", "Source session ID is required.", 400)
            canonical_source, _src_row, src_proj = deps.resolve_session_row_and_projection(
                handler, raw_source,
            )
            if src_proj is None:
                raise _err(deps, "source_session_not_found", f"Session {raw_source} could not be found.", 404)
            src_provider, src_native = (
                deps.parse_agent_session_ref(canonical_source)
                if deps.parse_agent_session_ref is not None
                else ("", canonical_source)
            )
            src_project = str(
                src_proj.get("project")
                or (
                    deps.resolve_session_project_for_ref(handler, src_provider, src_native)
                    if deps.resolve_session_project_for_ref is not None
                    else ""
                )
                or ""
            ).strip()
            summary = (
                deps.extract_session_context_summary(
                    handler, src_provider, src_native, src_project, max_turns=8, max_chars=2200,
                )
                if deps.extract_session_context_summary is not None
                else ""
            )
            header = f"[Context from {src_provider} session {canonical_source}" + (
                f" in {src_project}]" if src_project else "]"
            )
            compiled_prompt = f"{header}\n{summary}\n\n" if summary else f"{header}\n\n"
            response = {
                "ok": True, "action": "compile_context", "parent_session_id": canonical_source,
                "compiled_prompt": compiled_prompt,
            }

        elif action == "review_peer":
            raw_reviewer = _text(payload.get("parent_session_id"))
            raw_target = _text(payload.get("child_session_id"))
            if not raw_reviewer or not raw_target:
                raise _err(deps, "sessions_required", "Both reviewer and target session IDs are required.", 400)
            canonical_reviewer, _rev_row, reviewer_proj = deps.resolve_session_row_and_projection(
                handler, raw_reviewer,
            )
            if reviewer_proj is None:
                raise _err(deps, "parent_session_not_found", f"Reviewer session {raw_reviewer} could not be found.", 404)
            if not _controllable_can_send(reviewer_proj):
                raise _err(
                    deps, "parent_not_controllable",
                    str(reviewer_proj.get("control_reason") or "Reviewer session cannot accept instructions right now."),
                    409,
                )
            canonical_target, _tgt_row, target_proj = deps.resolve_session_row_and_projection(
                handler, raw_target,
            )
            if target_proj is None:
                raise _err(deps, "child_session_not_found", f"Target session {raw_target} could not be found.", 404)
            if canonical_reviewer == canonical_target:
                raise _err(deps, "self_review_forbidden", "Choose two distinct sessions for peer review.", 400)
            tgt_provider, tgt_native = (
                deps.parse_agent_session_ref(canonical_target)
                if deps.parse_agent_session_ref is not None
                else ("", canonical_target)
            )
            tgt_project = str(
                target_proj.get("project")
                or (
                    deps.resolve_session_project_for_ref(handler, tgt_provider, tgt_native)
                    if deps.resolve_session_project_for_ref is not None
                    else ""
                )
                or ""
            ).strip()
            focus = str(payload.get("goal") or payload.get("text") or "").strip()
            summary = (
                deps.extract_session_context_summary(
                    handler, tgt_provider, tgt_native, tgt_project, max_turns=6, max_chars=1800,
                )
                if deps.extract_session_context_summary is not None
                else ""
            )
            brief_parts = [
                f"Independent read-only code review of {tgt_provider} session ({canonical_target})"
                + (f" in {tgt_project}." if tgt_project else "."),
                "IMPORTANT: Perform a read-only review. Do NOT modify files or run destructive commands. Inspect git diff and changed files in that workspace, and report concrete bugs, regressions, security issues, missing edge cases, and test gaps with file and line references.",
            ]
            if summary:
                brief_parts.append(summary)
            if focus:
                brief_parts.append(f"Review focus requested by the user:\n{focus}")
            review_prompt = "\n\n".join(brief_parts)[:3900]
            send_status, send_resp = deps.send_text_internal(
                handler, canonical_reviewer, review_prompt, device_id,
            )
            if not send_resp.get("ok") and send_status >= 400:
                _raise_subcall_error(
                    deps, send_resp, status=send_status,
                    fallback_code="peer_review_send_failed",
                    fallback_message="Could not send review brief to session.",
                    use_reason_key=True,
                )
            deps.bump_catalog_epoch()
            response = {
                "ok": True, "action": "review_peer", "parent_session_id": canonical_reviewer,
                "child_session_id": canonical_target,
            }

        else:  # terminate_parent
            raw_parent = _text(payload.get("parent_session_id"))
            terminate_children = bool(payload.get("terminate_children"))
            canonical_parent, _, _ = deps.resolve_session_row_and_projection(handler, raw_parent)
            detached = driver_store.detach_all_for_parent(canonical_parent)
            if not detached and canonical_parent != raw_parent:
                detached = driver_store.detach_all_for_parent(raw_parent)
            terminated_children: list[str] = []
            if terminate_children:
                for item in detached:
                    cid = str(item["child_session_id"])
                    sig_status, sig_resp = deps.signal_internal(
                        handler, cid, int(signal.SIGTERM), "SIGTERM", device_id,
                    )
                    if sig_resp.get("ok") or sig_status < 300:
                        terminated_children.append(cid)
            sig_status, sig_resp = deps.signal_internal(
                handler, canonical_parent, int(signal.SIGTERM), "SIGTERM", device_id,
            )
            if not sig_resp.get("ok") and sig_status >= 400:
                _raise_subcall_error(
                    deps, sig_resp, status=sig_status,
                    fallback_code="parent_terminate_failed",
                    fallback_message="Could not end Antigravity parent session.",
                )
            deps.bump_catalog_epoch()
            response = {
                "ok": True, "action": "terminate_parent", "parent_session_id": canonical_parent,
                "detached_children": [d["child_session_id"] for d in detached],
                "terminated_children": terminated_children,
            }
    except deps.driver_error_cls as exc:
        status, error_code, error_message = _driver_err_fields(exc)
        response = error_payload(error_code, error_message, {"action": action, "error_code": error_code})
    except Exception as exc:  # noqa: BLE001 - receipted mutation always records failure cleanly
        status = 500
        error_code = "session_driver_failed"
        error_message = f"Session driver operation failed: {type(exc).__name__}"
        response = error_payload(error_code, error_message, {"action": action, "error_code": error_code})

    state = "applied" if response.get("ok") else ("rejected" if status < 500 else "failed")
    receipt = deps.finalize_receipted_mutation(
        context, state=state, http_status=status, backend="session_driver",
        error_code=error_code, error_message=error_message,
        fields={k: v for k, v in response.items() if k not in {"receipt", "deduped"}},
        audit_action={"type": f"session_driver.{action}", "state": state, "error_code": error_code},
    )
    response["receipt"] = receipt
    response["deduped"] = False
    deps.send_json(handler, response, status=status)
