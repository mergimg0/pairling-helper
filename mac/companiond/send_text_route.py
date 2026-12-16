"""Typed /send-text HTTP route handler and Claude direct/broker delivery."""

from __future__ import annotations

import json
from collections.abc import Mapping, MutableMapping, Sequence
from contextlib import suppress
from typing import cast

from daemon_infra import coerce_int
from daemon_types import ProviderId
from send_text_registry import SendTextDeps, text_str

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_ATTACHMENT_ERROR_MAP: Mapping[str, tuple[int, str]] = {
    "attachment_too_large": (413, "Attachment exceeds the size limit for this session."),
    "attachments_too_large": (413, "Combined attachments exceed the size limit for this session."),
    "too_many_attachments": (400, "At most 8 attachments are allowed."),
    "bad_attachment_records": (400, "Attachment metadata does not match the uploaded file."),
    "attachment_metadata_mismatch": (400, "Attachment metadata does not match the uploaded file."),
    "attachment_not_found": (404, "The attachment is no longer available for this session."),
    "not_found": (404, "The attachment is no longer available for this session."),
    "deleted": (404, "The attachment is no longer available for this session."),
    "missing_object": (404, "The attachment is no longer available for this session."),
}


def _send_claude_text(
    *,
    raw_session: str,
    public_session_id: str,
    text: str,
    receipt_context: _Row,
    deps: SendTextDeps,
) -> None:
    session_id = deps.claude_native_session_id(raw_session)
    if not session_id:
        deps.finish_send_text_failure(receipt_context, text, status=400, reason="session required")
        return

    raw_reg_row = receipt_context.get("registry_row")
    broker_registry_row: Mapping[str, object] | None = (
        cast(Mapping[str, object], raw_reg_row) if isinstance(raw_reg_row, Mapping) else None
    )
    if broker_registry_row is None:
        broker_registry_row = deps.registry_row_for_broker_id(
            "claude", deps.qualified_session_id("claude", session_id)
        )
    claude_record = deps.claude_session_record(session_id)
    if (
        (broker_registry_row or _EMPTY_MAP).get("closed_at") is not None
        or (claude_record or _EMPTY_MAP).get("closed_at") is not None
    ):
        deps.finish_send_text_failure(
            receipt_context,
            text,
            status=409,
            reason="Claude session is closed and its process identity is no longer verified.",
            backend="pty_broker" if broker_registry_row else "terminal_app",
            tty=str((broker_registry_row or _EMPTY_MAP).get("terminal_tty") or "") or None,
            pid=coerce_int((broker_registry_row or _EMPTY_MAP).get("pid")) or None,
            error_code="process_identity_unverified",
        )
        return
    durable_broker_id = deps.durable_broker_id_from_row(
        broker_registry_row, provider="claude", native_id=session_id
    )
    broker_found = deps.broker_session_for(deps.qualified_session_id("claude", session_id))
    if not broker_found and durable_broker_id:
        deps.finish_send_text_failure(
            receipt_context,
            text,
            status=503,
            reason="Claude terminal broker is temporarily unavailable. No text was sent.",
            state="failed",
            validated=True,
            backend="pty_broker",
            tty=str((broker_registry_row or _EMPTY_MAP).get("terminal_tty") or "") or None,
            pid=coerce_int((broker_registry_row or _EMPTY_MAP).get("pid")) or None,
            error_code="broker_unavailable",
            extra={"broker_id": durable_broker_id},
        )
        return

    if broker_found and deps.get_pty_broker() is not None:
        _public_id, broker_session = broker_found
        broker_id = deps.broker_session_id(broker_session)
        if not deps.broker_session_owns_identity(broker_session, "claude", session_id):
            deps.finish_send_text_failure(
                receipt_context,
                text,
                status=409,
                reason="Claude broker ownership changed; refresh before sending text",
                backend="pty_broker",
                tty=deps.broker_slave_tty(broker_session),
                pid=deps.broker_pid(broker_session),
                error_code="process_identity_unverified",
                extra={"broker_id": broker_id},
            )
            return
        deps.mark_send_text_running(
            receipt_context, provider_id="claude", binding_id=f"pty_broker:{broker_id}"
        )
        result, source_offset_after, source_offset_reason = deps.broker_send_text_with_truth(
            broker_id, text, public_session_id=public_session_id
        )
        deps.emit_send_text_write_result(
            provider="claude",
            native_id=session_id,
            public_session_id=public_session_id,
            text=text,
            receipt_context=receipt_context,
            result=result,
            backend="pty_broker",
            tty=deps.broker_slave_tty(broker_session),
            pid=deps.broker_pid(broker_session),
            source_offset_after=source_offset_after,
            source_offset_reason=source_offset_reason,
            broker_id=broker_id,
            include_byte_counts=True,
            raw_write_response=True,
        )
        return

    min_age_s = 3.0
    try:
        age = deps.lookup_session_age_seconds(session_id)
        if age is not None and age < min_age_s:
            deps.sleep_fn(min_age_s - age)
    except Exception:  # allow-swallow: freshness lookup is best-effort
        pass

    direct_native_id = deps.resolve_alias(
        "claude", str((broker_registry_row or _EMPTY_MAP).get("native_id") or session_id)
    )
    direct_registry_row = deps.registry_get("claude", direct_native_id)
    direct_pid = coerce_int((direct_registry_row or _EMPTY_MAP).get("pid")) or 0
    tty = str((direct_registry_row or _EMPTY_MAP).get("terminal_tty") or "")
    if (
        not direct_registry_row
        or direct_registry_row.get("closed_at") is not None
        or direct_pid <= 0
        or not deps.process_alive(direct_pid)
        or not deps.registry_process_birth_matches(direct_registry_row, direct_pid)
        or not deps.signal_target_verified(direct_registry_row, "claude", direct_pid)
        or not deps.direct_terminal_binding_verified(direct_registry_row, "claude", direct_pid)
    ):
        deps.finish_send_text_failure(
            receipt_context,
            text,
            status=409,
            reason=(
                "Claude terminal process or Terminal binding changed before "
                "text delivery. No text was sent."
            ),
            backend="terminal_app",
            tty=tty or None,
            pid=direct_pid or None,
            error_code="process_identity_unverified",
        )
        return
    receipt_context["registry_row"] = direct_registry_row

    deps.mark_send_text_running(
        receipt_context, provider_id="claude", binding_id=f"terminal_tty:{tty}"
    )
    result = deps.send_terminal_app_text_exact(tty, text)
    if (not result.get("ok")) and result.get("error_code") == "terminal_tab_not_found":
        deps.mark_session_closed(session_id)
        deps.finish_send_text_failure(
            receipt_context,
            text,
            status=410,
            reason="Terminal tab is gone — session marked closed.",
            validated=True,
            backend="terminal_app",
            tty=tty,
            extra={"gone": True},
        )
        return

    capture_path = deps.terminal_capture_for_tty(tty, deps.lookup_claude_project(session_id)) if tty else None
    source_offset_after = None
    source_offset_reason = "no_capture_log"
    with suppress(OSError):
        if capture_path and capture_path.is_file():
            source_offset_after = capture_path.stat().st_size
            source_offset_reason = None
    deps.emit_send_text_write_result(
        provider="claude",
        native_id=session_id,
        public_session_id=public_session_id,
        text=text,
        receipt_context=receipt_context,
        result=result,
        backend="terminal_app",
        tty=tty,
        pid=None,
        source_offset_after=source_offset_after,
        source_offset_reason=source_offset_reason,
        preserve_error_code_on_body=True,
        include_session_and_pid=False,
        raw_write_response=True,
    )


def handle_send_text(
    q: _Query,
    *,
    preloaded_text: str | None = None,
    preloaded_action_id: str | None = None,
    deps: SendTextDeps,
) -> None:
    raw_sessions = q.get("session", [""])
    raw_session = raw_sessions[0] if raw_sessions else ""
    if ":" not in raw_session:
        deps.reply_error(
            400,
            "provider_required",
            "session must be provider-qualified",
            extra={"error_code": "provider_required"},
        )
        return
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id or not deps.valid_provider_filter(provider, allow_all=False):
        deps.reply_error(
            400,
            "bad_session",
            "session must be provider-qualified",
            extra={"error_code": "bad_session"},
        )
        return
    if not deps.provider_supports(provider, "send_text"):
        deps.send_unsupported_provider(provider, "send_text")
        return

    attachment_records: list[Mapping[str, object]] = []
    raw_attachment_records = q.get("attachment", [])
    if len(raw_attachment_records) > 8:
        deps.reply_error(
            400,
            "too_many_attachments",
            "At most 8 attachments are allowed.",
            extra={"error_code": "too_many_attachments"},
        )
        return
    try:
        for raw_record in raw_attachment_records:
            decoded = cast(object, json.loads(raw_record))
            if not isinstance(decoded, dict):
                raise ValueError("attachment must be an object")
            attachment_records.append(cast(Mapping[str, object], decoded))
    except (TypeError, ValueError, json.JSONDecodeError):
        deps.reply_error(
            400,
            "bad_attachment_records",
            "Attachment metadata is invalid.",
            extra={"error_code": "bad_attachment_records"},
        )
        return

    text = str(preloaded_text) if preloaded_text is not None else deps.read_body().decode("utf-8", errors="replace")
    if not text:
        deps.reply_error(
            400,
            "empty_text",
            "terminal text cannot be empty",
            extra={"error_code": "empty_text"},
        )
        return

    text, sanitize_err = deps.sanitize_terminal_text_input(
        text, allow_newline=True, max_chars=deps.terminal_text_max_chars
    )
    if sanitize_err:
        status = coerce_int(sanitize_err.get("status")) or 400
        code = text_str(sanitize_err.get("code")) or "invalid_terminal_text"
        message = str(sanitize_err.get("message") or "terminal text was rejected")
        deps.reply_error(status, code, message, extra={"error_code": code})
        return

    public_session_id = deps.qualified_session_id(provider, native_id)
    receipt_session_id, registry_row = deps.session_mutation_receipt_identity(public_session_id)
    client_action_id = text_str(preloaded_action_id) or text_str(deps.get_header("X-Pairling-Action-Id"))
    if not deps.valid_client_action_id(client_action_id):
        deps.reply_error(
            400,
            "action_id_required",
            "A valid X-Pairling-Action-Id is required for terminal text.",
            extra={"error_code": "action_id_required"},
        )
        return

    auth = deps.get_auth()
    device_id = getattr(auth, "device_id", None) if auth is not None else None
    body_hash = deps.receipt_body_hash({
        "session_id": receipt_session_id,
        "text": text,
        "attachments": attachment_records,
    })
    receipt_context: _Row = {
        "client_action_id": client_action_id or None,
        "device_id": device_id,
        "session_id": receipt_session_id,
        "receipt_scope": receipt_session_id,
        "action_kind": "send_text",
        "public_session_id": public_session_id,
        "registry_row": registry_row,
        "body_hash": body_hash,
    }
    deduped_receipt, conflict = deps.receipt_duplicate_response(
        device_id, receipt_session_id, client_action_id, body_hash, action_kind="send_text"
    )
    if conflict:
        deps.store_action_receipt(
            device_id,
            receipt_session_id,
            client_action_id,
            body_hash,
            conflict["receipt"],
            action_kind="send_text",
            audit_action={"type": "send_text", "chars": len(text)},
            persist=False,
        )
        deps.send_json(conflict, status=coerce_int(conflict.get("status")) or 409)
        return
    if deduped_receipt:
        replay, replay_status = deps.receipt_replay_response(
            deduped_receipt,
            {"ok": deduped_receipt.get("state") == "applied", "session_id": public_session_id},
        )
        deps.send_json(replay, status=replay_status)
        return

    allowed, retry = deps.inject_rate_check(public_session_id)
    if not allowed:
        reason = f"rate limited, retry in {retry}s"
        receipt = deps.make_action_receipt(
            client_action_id=client_action_id,
            state="rejected",
            phases=deps.receipt_phases(validated=False, applied=False, pty_written=False),
        )
        deps.receipt_attach_response(
            receipt,
            http_status=429,
            error_code="rate_limited",
            error_message=reason,
            fields={"retry_after": retry},
        )
        deps.store_action_receipt(
            device_id,
            receipt_session_id,
            client_action_id,
            body_hash,
            receipt,
            action_kind="send_text",
            audit_action={"type": "send_text", "chars": len(text), "error": "rate_limited"},
        )
        deps.reply_error(
            429,
            "rate_limited",
            reason,
            extra={"error_code": "rate_limited", "retry_after": retry, "receipt": receipt},
        )
        return

    if attachment_records:
        try:
            prepared_attachments = deps.pairdrop_store().prepare_attachment_handles(
                attachment_records,
                session_id=receipt_session_id,
                source_device_id=str(getattr(auth, "device_id", "") or ""),
                source_install_id=str(getattr(auth, "install_id", "") or ""),
                binding_id=f"send-text:{receipt_session_id}:{client_action_id}",
                client_action_id=client_action_id,
                max_single_bytes=100 * 1024 * 1024,
                max_total_bytes=250 * 1024 * 1024,
            )
            attachment_lines: list[str] = []
            for attachment in prepared_attachments:
                local_path = attachment.materialize_local_path_for_send()
                attachment_lines.append(
                    "Attached file "
                    + json.dumps(attachment.display_name or "attachment")
                    + " is available to this local provider at "
                    + json.dumps(str(local_path))
                    + "."
                )
            text += "\n\n" + "\n".join(attachment_lines)
        except deps.pairdrop_store_error_type as exc:
            code = str(getattr(exc, "code", "") or "attachment_unavailable")
            status, reason = _ATTACHMENT_ERROR_MAP.get(
                code, (409, "The attachment is no longer available for this session.")
            )
            deps.finish_send_text_failure(
                receipt_context,
                text,
                status=status,
                reason=reason,
                state="rejected",
                validated=False,
                error_code=code,
            )
            return

    confirmation_boundary, boundary_error = deps.send_text_confirmation_boundary(
        provider, native_id, raw_session
    )
    if confirmation_boundary is None:
        deps.finish_send_text_failure(
            receipt_context,
            text,
            status=503,
            reason="Pairling could not establish the transcript proof boundary. No text was sent.",
            state="failed",
            validated=True,
            error_code="confirmation_boundary_unavailable",
            extra={"boundary_reason": boundary_error},
        )
        return
    receipt_context["confirmation_boundary"] = confirmation_boundary
    if deps.text_would_land_in_a_question(provider, native_id, receipt_context, text):
        return

    deps.set_last_human_activity_at(deps.time_fn())
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            deps.send_text_to_codex_registry(native_id, text, receipt_context)
        case ProviderId.OMP:
            deps.send_text_to_omp_registry(native_id, text, receipt_context)
        case ProviderId.ANTIGRAVITY:
            deps.send_text_to_antigravity_registry(native_id, text, receipt_context)
        case ProviderId.CLAUDE:
            _send_claude_text(
                raw_session=raw_session,
                public_session_id=public_session_id,
                text=text,
                receipt_context=receipt_context,
                deps=deps,
            )
        case None:
            deps.send_unsupported_provider(provider, "send_text")
