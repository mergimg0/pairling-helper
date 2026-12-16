"""Session driver local-loop HTTP handler (`POST /session-driver/local`)."""

from __future__ import annotations

import signal
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import Protocol, cast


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


def _float_val(raw: object, default: float = 0.0) -> float:
    if isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return float(raw)
    return default


class _DriverStoreLike(Protocol):
    def link_for_child(self, child_session_id: str) -> Mapping[str, object] | None: ...
    def mark_state(self, child_session_id: str, state: str, **kwargs: object) -> Mapping[str, object]: ...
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


class SessionDriverLocalDepsLike(Protocol):
    driver_error_cls: type[Exception]
    make_driver_error: Callable[..., Exception]
    ensure_driver_store: Callable[[], _DriverStoreLike | None]
    parse_qualified_driver_session_id: Callable[[str], tuple[str, str, str]] | None
    ensure_session_event_log: Callable[[], _EventLogLike | None]
    reply_error: Callable[..., None]
    read_json_object: Callable[[object], Mapping[str, object]]
    send_json: Callable[..., None]
    resolve_session_row_and_projection: Callable[
        [object, str], tuple[str, Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    build_child_brief: Callable[[object, str, int | None], Mapping[str, object]]
    send_text_internal: Callable[[object, str, str, str | None], tuple[int, Mapping[str, object]]]
    signal_internal: Callable[[object, str, int, str, str | None], tuple[int, Mapping[str, object]]]
    project_agent_activity: Callable[[object, Mapping[str, object]], object]
    answer_question: Callable[[str, str, str, Mapping[str, object]], dict[str, object]]
    alert_session_waiting: Callable[..., object]
    bump_catalog_epoch: Callable[[], None]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]


def _err(deps: SessionDriverLocalDepsLike, code: str, message: str, status: int = 400) -> Exception:
    return deps.make_driver_error(code, message, status=status)


def _driver_err_fields(exc: Exception) -> tuple[int, str, str]:
    raw_st = cast(object, getattr(exc, "status", 400))
    status = raw_st if isinstance(raw_st, int) else 400
    code = str(cast(object, getattr(exc, "code", "session_driver_error")))
    msg = str(cast(object, getattr(exc, "message", str(exc))))
    return status, code, msg


def _raise_subcall_error(
    deps: SessionDriverLocalDepsLike,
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


def handle_session_driver_local(deps: SessionDriverLocalDepsLike, handler: object) -> None:
    driver_store = deps.ensure_driver_store()
    if driver_store is None or deps.parse_qualified_driver_session_id is None:
        deps.reply_error(handler, 503, "session_driver_unavailable", "Session driver runtime is unavailable.")
        return
    try:
        payload = deps.read_json_object(handler)
    except Exception:  # noqa: BLE001 - malformed request body returns 400
        deps.reply_error(handler, 400, "bad_json", "invalid JSON")
        return

    op = _text(payload.get("op")).lower()
    raw_child = _text(payload.get("child_session_id"))
    try:
        canonical_child, reg_row, child_proj = deps.resolve_session_row_and_projection(handler, raw_child)
        link = driver_store.link_for_child(canonical_child) or driver_store.link_for_child(raw_child)

        if op == "status":
            release_lease_id = _text(payload.get("release_lease_id")) or None
            if release_lease_id:
                _ = driver_store.release_writer_lease(canonical_child, release_lease_id)
            since_val = payload.get("since_seq")
            since_seq = _int_val(since_val) if since_val is not None else None
            brief = deps.build_child_brief(handler, canonical_child, since_seq)
            deps.send_json(handler, brief, status=200)
            return

        if op == "release_lease":
            lease_id = _text(payload.get("lease_id")) or None
            _ = driver_store.release_writer_lease(canonical_child, lease_id)
            deps.send_json(handler, {"ok": True, "released": True}, status=200)
            return

        if op == "events":
            from_seq = max(1, _int_val(payload.get("from_seq"), 1) or 1)
            limit = max(1, min(_int_val(payload.get("limit"), 40) or 40, 200))
            if reg_row is not None:
                with suppress(Exception):
                    _ = deps.project_agent_activity(handler, reg_row)
            log = deps.ensure_session_event_log()
            if log is None:
                raise _err(deps, "event_log_unavailable", "Session event log unavailable.", 503)
            gen, rows, has_more = log.read_with_generation_bounded(
                canonical_child, since_seq=max(0, from_seq - 1), limit=limit,
                max_bytes=768 * 1024, include_raw=False,
            )
            deps.send_json(handler, {
                "ok": True, "child_session_id": canonical_child, "generation": gen,
                "from_seq": from_seq, "has_more": has_more, "events": rows,
            }, status=200)
            return

        if op == "send_turn":
            prompt = _text(payload.get("prompt"))
            if not prompt:
                raise _err(deps, "empty_prompt", "Prompt cannot be empty.", 400)
            if child_proj is None:
                raise _err(deps, "child_session_not_found", f"Child session {canonical_child} not found.", 404)
            project = str(child_proj.get("project") or (link or {}).get("project") or "")
            lease_id = _text(payload.get("lease_id"))
            _ = driver_store.try_claim_writer_lease(project, canonical_child, lease_id, ttl_seconds=45.0)
            log = deps.ensure_session_event_log()
            baseline_gen, baseline_seq = (0, 0)
            if log is not None:
                try:
                    baseline_gen, latest_rows, _ = log.read_with_generation_bounded(
                        canonical_child, since_seq=0, limit=5000, max_bytes=512 * 1024,
                        include_raw=False,
                    )
                    if latest_rows:
                        baseline_seq = max(_int_val(r.get("seq")) for r in latest_rows)
                    elif link is not None:
                        baseline_seq = _int_val(link.get("last_delivered_seq"))
                except Exception:  # noqa: BLE001 - fall back to link cursor when event log read fails
                    baseline_seq = _int_val((link or {}).get("last_delivered_seq"))
            if link is not None:
                _ = driver_store.mark_state(canonical_child, "driving")
                deps.bump_catalog_epoch()
            sent_at = deps.time_now()
            send_status, send_resp = deps.send_text_internal(handler, canonical_child, prompt, None)
            if not send_resp.get("ok") and send_status >= 400:
                _ = driver_store.release_writer_lease(canonical_child, lease_id)
                _raise_subcall_error(
                    deps, send_resp, status=send_status,
                    fallback_code="child_send_failed",
                    fallback_message="Failed to send prompt to child session.",
                    use_reason_key=True,
                )
            deps.send_json(handler, {
                "ok": True, "child_session_id": canonical_child,
                "baseline_generation": baseline_gen, "baseline_seq": baseline_seq,
                "sent_at": sent_at,
            }, status=200)
            return

        if op == "wait_turn":
            baseline_gen = _int_val(payload.get("baseline_generation"))
            baseline_seq = _int_val(payload.get("baseline_seq"))
            sent_at = _float_val(payload.get("sent_at"))
            lease_id = _text(payload.get("lease_id"))
            wait_seconds = max(0.5, min(_float_val(payload.get("wait_seconds"), 15.0) or 15.0, 25.0))
            project = str((child_proj or {}).get("project") or (link or {}).get("project") or "")
            _ = driver_store.renew_writer_lease(project, canonical_child, lease_id, ttl_seconds=45.0)

            deadline = deps.monotonic() + wait_seconds
            settled = False
            while True:
                canonical_child, reg_row, child_proj = deps.resolve_session_row_and_projection(
                    handler, canonical_child,
                )
                if reg_row is not None:
                    with suppress(Exception):
                        _ = deps.project_agent_activity(handler, reg_row)
                    _, reg_row, child_proj = deps.resolve_session_row_and_projection(
                        handler, canonical_child,
                    )
                raw_att = (child_proj or {}).get("terminal_attention")
                if isinstance(raw_att, Mapping) and cast(Mapping[str, object], raw_att).get("needs_input"):
                    settled = True
                    break
                if child_proj is None or bool(child_proj.get("is_terminal")):
                    settled = True
                    break
                log = deps.ensure_session_event_log()
                cur_gen = baseline_gen
                new_rows: list[Mapping[str, object]] = []
                if log is not None:
                    with suppress(Exception):
                        cur_gen, new_rows, _ = log.read_with_generation_bounded(
                            canonical_child, since_seq=baseline_seq, limit=50,
                            max_bytes=256 * 1024, include_raw=False,
                        )
                state_str = str((child_proj or {}).get("state") or "").lower()
                lifecycle_str = str((child_proj or {}).get("lifecycle_state") or "").lower()
                active_turn = (
                    state_str in {"thinking", "running_turn", "tool", "starting"}
                    or lifecycle_str in {"running_turn", "starting"}
                )
                has_progress = (cur_gen != baseline_gen) or bool(new_rows)
                elapsed = deps.time_now() - sent_at
                if not active_turn and (has_progress or elapsed >= 4.0) and elapsed >= 1.0:
                    settled = True
                    break
                if deps.monotonic() >= deadline:
                    break
                deps.sleep(0.4)

            if settled:
                _ = driver_store.release_writer_lease(canonical_child, lease_id)
                brief = deps.build_child_brief(handler, canonical_child, baseline_seq)
                raw_cursor = brief.get("cursor")
                cursor_map: Mapping[str, object] = (
                    cast(Mapping[str, object], raw_cursor) if isinstance(raw_cursor, Mapping) else {}
                )
                _ = driver_store.advance_cursor(
                    canonical_child,
                    _int_val(cursor_map.get("generation"), baseline_gen) or baseline_gen,
                    _int_val(cursor_map.get("to_seq"), baseline_seq) or baseline_seq,
                )
                deps.send_json(handler, {"ok": True, "settled": True, "brief": brief}, status=200)
            else:
                _ = driver_store.renew_writer_lease(project, canonical_child, lease_id, ttl_seconds=45.0)
                deps.send_json(handler, {
                    "ok": True, "settled": False, "state": (child_proj or {}).get("state"),
                }, status=200)
            return

        if op == "answer":
            call_id = _text(payload.get("call_id"))
            raw_answers = payload.get("answers")
            if not call_id or not isinstance(raw_answers, Mapping):
                raise _err(deps, "bad_request", "call_id and answers object required", 400)
            _, provider, native_id = deps.parse_qualified_driver_session_id(canonical_child)
            ans_resp = deps.answer_question(
                provider, native_id, call_id, cast(Mapping[str, object], raw_answers),
            )
            ans_status = _int_val(ans_resp.pop("status", 200), 200)
            if not ans_resp.get("ok"):
                raise _err(
                    deps,
                    str(ans_resp.get("code") or "answer_failed"),
                    str(ans_resp.get("message") or "Could not answer child question."),
                    ans_status,
                )
            deps.bump_catalog_epoch()
            deps.send_json(handler, {"ok": True, "child_session_id": canonical_child, **ans_resp}, status=200)
            return

        if op == "escalate":
            question = _text(payload.get("question"))
            if not question:
                raise _err(deps, "bad_request", "question is required", 400)
            updated = driver_store.mark_state(
                canonical_child, "needs_user", escalated_question=question,
            )
            parent_id = str(updated["parent_session_id"])
            _, parent_row, _parent_proj = deps.resolve_session_row_and_projection(handler, parent_id)
            _, p_prov, p_native = deps.parse_qualified_driver_session_id(parent_id)
            _ = deps.alert_session_waiting(
                p_prov, p_native, parent_row or {"project": updated.get("project") or ""},
                {"kind": "question", "prompt": question, "changed_at": deps.time_now()},
            )
            deps.bump_catalog_epoch()
            deps.send_json(handler, {
                "ok": True, "child_session_id": canonical_child,
                "parent_session_id": parent_id, "link": updated,
            }, status=200)
            return

        if op == "interrupt":
            sig_status, sig_resp = deps.signal_internal(
                handler, canonical_child, int(signal.SIGINT), "SIGINT", None,
            )
            _ = driver_store.release_writer_lease(canonical_child)
            deps.bump_catalog_epoch()
            deps.send_json(handler, sig_resp, status=sig_status if sig_status >= 400 else 200)
            return

        if op == "complete":
            summary = _text(payload.get("summary"))
            updated = driver_store.mark_state(canonical_child, "idle", summary=summary)
            _ = driver_store.release_writer_lease(canonical_child)
            deps.bump_catalog_epoch()
            deps.send_json(handler, {
                "ok": True, "child_session_id": canonical_child,
                "parent_session_id": updated["parent_session_id"], "link": updated,
            }, status=200)
            return

        raise _err(deps, "invalid_op", f"Unsupported local driver op '{op}'", 400)

    except deps.driver_error_cls as exc:
        st, code, msg = _driver_err_fields(exc)
        deps.reply_error(handler, st, code, msg, extra={"error_code": code})
    except Exception as exc:  # noqa: BLE001 - local driver route maps unexpected errors to 500 JSON
        deps.reply_error(
            handler, 500, "driver_local_failed", f"{type(exc).__name__}: {exc}",
            extra={"error_code": "driver_local_failed"},
        )
