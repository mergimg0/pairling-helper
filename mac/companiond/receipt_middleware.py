"""Typed mutation receipt helpers powered by the MutationOutcome union.

Eliminates repeated 40-line inline receipt construction, write_outcome tagging,
attach-response, SQLite store, and HTTP serialization blocks across send_text,
terminal_input, spawn_session, and signal handlers.
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from typing import Protocol, assert_never

from daemon_types import (
    MutationApplied,
    MutationFailed,
    MutationIndeterminate,
    MutationOutcome,
    MutationRejected,
    mutation_receipt_state,
)


class SendTextReceiptCallbacks(Protocol):
    def make_receipt(  # allow-wire-dict
        self,
        receipt_context: dict[str, object],
        *,
        client_action_id: object,
        state: str,
        phases: dict[str, object],
        backend: str | None,
        tty: str | None,
        pid: int | None,
        source_offset_reason: str | None,
    ) -> dict[str, object]: ...

    def receipt_phases(  # allow-wire-dict
        self,
        *,
        validated: bool,
        applied: bool,
        pty_written: bool | None,
    ) -> dict[str, object]: ...

    def attach_response(  # allow-wire-dict
        self,
        receipt: dict[str, object],
        *,
        http_status: int,
        error_code: str | None = None,
        error_message: str | None = None,
        fields: dict[str, object] | None = None,
    ) -> None: ...

    def store_receipt(  # allow-wire-dict
        self,
        receipt_context: dict[str, object],
        receipt: dict[str, object],
        body_hash: str,
        client_action_id: object,
        audit_action: dict[str, object],
    ) -> None: ...

    def send_json(  # allow-wire-dict
        self,
        payload: dict[str, object],
        status: int = 200,
    ) -> None: ...


def outcome_from_write_result(  # allow-wire-dict
    result: dict[str, object],
    *,
    backend: str,
    tty: str | None,
    pid: int | None,
    source_offset_reason: str,
    default_error_code: str = "send_failed",
    default_error_message: str = "Failed to deliver text to terminal.",
    extra_fields: tuple[tuple[str, object], ...] = (),
) -> MutationOutcome:
    """Convert a raw terminal/broker write result dict into a MutationOutcome union."""
    ok = bool(result.get("ok"))
    indeterminate = bool(result.get("outcome_indeterminate"))
    raw_write_outcome = result.get("write_outcome")
    write_outcome = str(raw_write_outcome) if raw_write_outcome else None
    if "pty_written" in result:
        raw_pw = result.get("pty_written")
        pty_written: bool | None = raw_pw if isinstance(raw_pw, bool) or raw_pw is None else bool(raw_pw)
    else:
        pty_written = None if indeterminate else ok

    if ok:
        return MutationApplied(
            status=200,
            backend=backend,
            tty=tty,
            pid=pid,
            pty_written=pty_written,
            write_outcome=write_outcome,
            source_offset_reason=source_offset_reason,
            fields=extra_fields,
        )

    raw_status = result.get("status")
    status = raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) and raw_status else (504 if indeterminate else 502)
    err_obj = result.get("error")
    err_code = default_error_code
    err_msg = default_error_message
    if isinstance(err_obj, dict):
        c = err_obj.get("code")  # type: ignore[reportUnknownMemberType]
        m = err_obj.get("message")  # type: ignore[reportUnknownMemberType]
        if isinstance(c, str) and c.strip():
            err_code = c.strip()
        if isinstance(m, str) and m.strip():
            err_msg = m.strip()
    elif isinstance(result.get("error_code"), str) and str(result.get("error_code")).strip():
        err_code = str(result.get("error_code")).strip()
    if isinstance(result.get("reason"), str) and str(result.get("reason")).strip() and err_msg == default_error_message:
        err_msg = str(result.get("reason")).strip()

    if indeterminate:
        return MutationIndeterminate(
            status=status,
            code=err_code,
            message=err_msg,
            backend=backend,
            tty=tty,
            pid=pid,
            write_outcome=write_outcome,
            source_offset_reason=source_offset_reason,
            fields=extra_fields,
        )
    return MutationFailed(
        status=status,
        code=err_code,
        message=err_msg,
        backend=backend,
        tty=tty,
        pid=pid,
        pty_written=pty_written,
        write_outcome=write_outcome,
        source_offset_reason=source_offset_reason,
        fields=extra_fields,
    )


def finalize_send_text_outcome(  # allow-wire-dict
    cb: SendTextReceiptCallbacks,
    receipt_context: dict[str, object],
    outcome: MutationOutcome,
    *,
    body_hash: str,
    provider: str,
    native_id: str,
    public_session_id: str,
    extra_response: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build, store, and send the exact receipted HTTP response for a MutationOutcome."""
    state = mutation_receipt_state(outcome)
    client_action_id = receipt_context.get("client_action_id")
    match outcome:
        case MutationApplied() as applied:
            validated, is_applied, pty_written = True, True, applied.pty_written
            write_outcome = applied.write_outcome
            reason_tag = applied.source_offset_reason
            error_code: str | None = None
            error_message: str | None = None
            indeterminate_flag = False
        case MutationRejected() as rej:
            validated, is_applied, pty_written = rej.validated, False, False
            write_outcome = None
            reason_tag = None
            error_code = rej.code
            error_message = rej.message
            indeterminate_flag = False
        case MutationFailed() as failed:
            validated, is_applied, pty_written = failed.validated, False, failed.pty_written
            write_outcome = failed.write_outcome
            reason_tag = failed.source_offset_reason
            error_code = failed.code
            error_message = failed.message
            indeterminate_flag = False
        case MutationIndeterminate() as ind:
            validated, is_applied, pty_written = ind.validated, False, None
            write_outcome = ind.write_outcome
            reason_tag = ind.source_offset_reason
            error_code = ind.code
            error_message = ind.message
            indeterminate_flag = True
        case _:
            assert_never(outcome)

    phases = cb.receipt_phases(validated=validated, applied=is_applied, pty_written=pty_written)
    if write_outcome:
        phases["pty_write_state"] = write_outcome

    receipt = cb.make_receipt(
        receipt_context,
        client_action_id=client_action_id,
        state=state,
        phases=phases,
        backend=outcome.backend,
        tty=outcome.tty,
        pid=outcome.pid,
        source_offset_reason=reason_tag,
    )
    fields: dict[str, object] = {
        "session_id": public_session_id,
        "provider": provider,
        "backend": outcome.backend,
        "tty": outcome.tty,
        "pid": outcome.pid,
        "write_outcome": write_outcome,
    }
    for fk, fv in outcome.fields:
        fields[fk] = fv
    if indeterminate_flag:
        fields["outcome_indeterminate"] = True

    cb.attach_response(
        receipt,
        http_status=outcome.status,
        error_code=error_code,
        error_message=error_message,
        fields=fields,
    )
    audit_action: dict[str, object] = {
        "type": "send_text",
        "provider": provider,
        "native_id": native_id,
        "backend": outcome.backend,
        "state": state,
    }
    if error_code:
        audit_action["error"] = error_code
    cb.store_receipt(receipt_context, receipt, body_hash, client_action_id, audit_action)

    body: dict[str, object]
    if is_applied:
        body = {"ok": True, **fields, "receipt": receipt}
    else:
        body = {  # allow-error-dict
            "ok": False,
            "error": {"code": error_code or "send_failed", "message": error_message or ""},
            **fields,
            "receipt": receipt,
        }
    if extra_response:
        body.update(extra_response)
    cb.send_json(body, status=outcome.status)
    return receipt
