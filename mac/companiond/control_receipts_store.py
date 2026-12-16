"""Strictly typed durable control-receipt idempotency ledger transactions.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Owns reservation,
reclaim, proof-based recovery, indeterminate re-settlement, running-boundary
commits, and final durable receipt storage without touching daemon globals.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, MutableMapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Final, cast

import control_receipts_schema as _schema
from http_router import error_payload

_COMPACT_SEP: Final[tuple[str, str]] = (",", ":")
_SELECT_BY_KEY: Final[str] = (
    "SELECT * FROM control_action_receipts "
    "WHERE device_id=? AND session_id=? AND client_action_id=?"
)


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _row_val(row: sqlite3.Row, key: str) -> object:
    return cast(object, row[key])


def _fetch_receipt_row(
    conn: sqlite3.Connection, device_id: str, session_id: str, client_action_id: str,
) -> sqlite3.Row | None:
    return cast(
        sqlite3.Row | None,
        conn.execute(_SELECT_BY_KEY, (device_id, session_id, client_action_id)).fetchone(),
    )


@dataclass(frozen=True, slots=True)
class ControlReceiptLedgerDeps:
    """Explicit runtime dependencies injected by pairlingd into ledger operations."""

    connect: Callable[[], AbstractContextManager[sqlite3.Connection]]
    instance_id: str
    aliases_for_session: Callable[[str], set[str]]
    publish_live_event: Callable[[Mapping[str, object]], None]
    append_live_event: Callable[
        [str | None, str, str | None, str, Mapping[str, object], Mapping[str, object] | None],
        Mapping[str, object],
    ]
    append_audit: Callable[[Mapping[str, object]], None]
    track_reservation: Callable[[Mapping[str, object]], None]
    update_reservation: Callable[[str, Mapping[str, object]], None]
    untrack_reservation: Callable[[str], None]
    clock: Callable[[], float]


def _record_audit(
    deps: ControlReceiptLedgerDeps, *, device_id: str | None, session_id: object,
    client_action_id: str | None, action_kind: object, body_hash: object,
    action: Mapping[str, object] | None, persisted: bool, receipt: Mapping[str, object] | None = None,
    error: str | None = None, ts: float | None = None,
) -> None:
    entry: dict[str, object] = {
        "ts": deps.clock() if ts is None else ts, "device_id": device_id, "session_id": session_id,
        "client_action_id": client_action_id, "action_kind": action_kind, "body_hash": body_hash,
        "action": dict(action) if action is not None else None, "persisted": persisted,
    }
    if error is not None:
        entry["error"] = error
    if receipt is not None:
        entry["receipt"] = dict(receipt)
    deps.append_audit(entry)


def _track_queued(
    deps: ControlReceiptLedgerDeps, key: str, device_id: str | None, session_id: str,
    client_action_id: str, body_hash: str, action_kind: str,
) -> None:
    deps.track_reservation({
        "reservation_key": key, "device_id": device_id, "session_id": session_id,
        "client_action_id": client_action_id, "body_hash": body_hash,
        "action_kind": action_kind, "execution_state": "queued",
    })


def _maybe_insert_live(
    conn: sqlite3.Connection, deps: ControlReceiptLedgerDeps, *, device_id: str | None,
    session_id: str, client_action_id: str | None, action_kind: str,
    receipt: Mapping[str, object], audit_action: Mapping[str, object] | None,
    skip_terminal_input: bool = True,
) -> tuple[Mapping[str, object] | None, bool]:
    if (skip_terminal_input and action_kind == "terminal_input") or len(
        deps.aliases_for_session(session_id)
    ) != 1:
        return None, False
    return _schema.insert_session_live_receipt(
        conn, device_id=device_id, session_id=session_id, client_action_id=client_action_id,
        action_kind=action_kind, receipt=receipt, audit_action=audit_action,
        aliases_for_session=deps.aliases_for_session, now_ts=deps.clock(),
    )


def duplicate_response(  # allow-wire-dict
    deps: ControlReceiptLedgerDeps, device_id: str | None, session_id: str, client_action_id: str,
    body_hash: str, *, action_kind: str = "control_action",
    recover_uncertain: Callable[[Mapping[str, object]], object] | None = None,
    settle_indeterminate: Callable[[Mapping[str, object]], object] | None = None,
    reserve_missing: bool = True, defer_running: bool = False,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    """Reserve a new action idempotency row or return a duplicate replay / conflict."""
    if not client_action_id:
        return None, None
    norm_dev = _text(device_id)
    if not norm_dev:
        raise ValueError("authenticated device_id is required for mutation receipts")

    res_key = _schema.receipt_key(device_id, session_id, client_action_id) if reserve_missing else ""
    queued_receipt: dict[str, object] | None = None
    queued_json: str | None = None
    now: float | None = None
    if reserve_missing:
        now = deps.clock()
        queued_receipt = _schema.make_action_receipt(
            client_action_id=client_action_id, state="received", execution_state="queued",
            phases=_schema.receipt_phases(validated=False, applied=False, pty_written=False),
            now_ts=now,
        )
        queued_json = json.dumps(queued_receipt, sort_keys=True, separators=_COMPACT_SEP)

    inserted_res = False
    outbox_event: Mapping[str, object] | None = None
    outbox_inserted = False
    existing: sqlite3.Row | None = None
    try:
        with deps.connect() as conn:
            if reserve_missing:
                _ = conn.execute("BEGIN IMMEDIATE")
                ins = conn.execute(
                    "INSERT OR IGNORE INTO control_action_receipts "
                    "(device_id, session_id, client_action_id, body_hash, action_kind, state, "
                    "execution_state, receipt_json, owner_instance, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'in_progress', 'queued', ?, ?, ?, ?)",
                    (
                        norm_dev, session_id, client_action_id, body_hash, action_kind,
                        queued_json, deps.instance_id, now, now,
                    ),
                )
                if ins.rowcount == 1 and queued_receipt is not None:
                    inserted_res = True
                    outbox_event, outbox_inserted = _maybe_insert_live(
                        conn, deps, device_id=device_id, session_id=session_id,
                        client_action_id=client_action_id, action_kind=action_kind,
                        receipt=queued_receipt, audit_action={"type": "action_queued"},
                    )
            if not inserted_res:
                existing = _fetch_receipt_row(conn, norm_dev, session_id, client_action_id)
                if (
                    reserve_missing and existing is not None
                    and _row_val(existing, "execution_state") == "queued"
                    and _row_val(existing, "body_hash") == body_hash
                    and _row_val(existing, "action_kind") == action_kind
                    and _row_val(existing, "owner_instance") != deps.instance_id
                ):
                    reclaimed = conn.execute(
                        "UPDATE control_action_receipts SET owner_instance=?, receipt_json=?, "
                        "updated_at=? WHERE device_id=? AND session_id=? AND client_action_id=? "
                        "AND execution_state='queued' AND owner_instance IS ?",
                        (
                            deps.instance_id, queued_json, now, norm_dev, session_id,
                            client_action_id, _row_val(existing, "owner_instance"),
                        ),
                    )
                    if reclaimed.rowcount == 1:
                        inserted_res = True
                        existing = None
    except (OSError, sqlite3.Error) as exc:
        receipt = _schema.make_action_receipt(
            client_action_id=client_action_id, state="indeterminate",
            execution_state="indeterminate", deduped=True,
            phases=_schema.receipt_phases(validated=False, applied=False, pty_written=None),
            now_ts=deps.clock(),
        )
        return None, error_payload(
            "idempotency_unavailable", f"action ledger unavailable: {type(exc).__name__}",
            {"session_id": session_id, "receipt": receipt, "status": 503},
        )

    if outbox_inserted and outbox_event is not None:
        deps.publish_live_event(outbox_event)
    if inserted_res:
        _track_queued(deps, res_key, device_id, session_id, client_action_id, body_hash, action_kind)
        return None, None
    if existing is None:
        return None, None
    if _row_val(existing, "body_hash") != body_hash or _row_val(existing, "action_kind") != action_kind:
        mismatch = (
            "different content" if _row_val(existing, "body_hash") != body_hash else "a different action kind"
        )
        receipt = _schema.make_action_receipt(
            client_action_id=client_action_id, state="rejected", execution_state="failed",
            deduped=True,
            phases=_schema.receipt_phases(validated=False, applied=False, pty_written=False),
            now_ts=deps.clock(),
        )
        return None, error_payload(
            "idempotency_conflict", f"client_action_id was reused with {mismatch}",
            {"session_id": session_id, "receipt": receipt, "status": 409},
        )

    stored_receipt = dict(_schema.loads_json_dict(_row_val(existing, "receipt_json")))
    exec_state = str(
        _row_val(existing, "execution_state") or _schema.receipt_execution_state(stored_receipt)
    )
    if exec_state == "queued":
        if queued_receipt is None:
            queued_receipt = dict(stored_receipt) or _schema.make_action_receipt(
                client_action_id=client_action_id, state="received", execution_state="queued",
                phases=_schema.receipt_phases(validated=False, applied=False, pty_written=False),
                now_ts=deps.clock(),
            )
        queued_receipt["deduped"] = True
        return None, error_payload(
            "action_in_progress", "an identical action is queued",
            {"session_id": session_id, "receipt": queued_receipt, "status": 409},
        )
    if exec_state == "running":
        if defer_running:
            return None, None
        return _recover_running_receipt(
            deps, existing=existing, norm_dev=norm_dev, device_id=device_id, session_id=session_id,
            client_action_id=client_action_id, body_hash=body_hash, action_kind=action_kind,
            exec_state=exec_state, recover_uncertain=recover_uncertain,
        )
    if exec_state == "indeterminate" and settle_indeterminate is not None and reserve_missing:
        settled = _try_settle_indeterminate(
            deps, existing=existing, stored_receipt=stored_receipt, queued_json=queued_json,
            res_key=res_key, norm_dev=norm_dev, device_id=device_id, session_id=session_id,
            client_action_id=client_action_id, body_hash=body_hash, action_kind=action_kind,
            recover_uncertain=recover_uncertain, settle_indeterminate=settle_indeterminate,
            defer_running=defer_running,
        )
        if settled is not None:
            return settled

    stored_receipt["execution_state"] = exec_state
    stored_receipt["deduped"] = True
    return stored_receipt, None


def _unknown_outcome_receipt(
    client_action_id: str | None, *, now_ts: float, deduped: bool, message: str,
) -> dict[str, object]:  # allow-wire-dict
    receipt = _schema.make_action_receipt(
        client_action_id=client_action_id, state="indeterminate", execution_state="indeterminate",
        deduped=deduped,
        phases=_schema.receipt_phases(validated=True, applied=False, pty_written=None),
        now_ts=now_ts,
    )
    _ = _schema.receipt_attach_response(
        receipt, http_status=409, error_code="action_outcome_unknown", error_message=message,
    )
    return receipt


def _recover_running_receipt(  # allow-wire-dict
    deps: ControlReceiptLedgerDeps, *, existing: sqlite3.Row, norm_dev: str,
    device_id: str | None, session_id: str, client_action_id: str, body_hash: str,
    action_kind: str, exec_state: str,
    recover_uncertain: Callable[[Mapping[str, object]], object] | None,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    corr = _schema.loads_json_dict(_row_val(existing, "recovery_correlation_json"))
    cursor_val = _row_val(existing, "provider_cursor")
    recovery_context: dict[str, object] = {
        "device_id": norm_dev, "receipt_scope": session_id, "client_action_id": client_action_id,
        "action_kind": action_kind, "execution_state": exec_state,
        "provider_id": _row_val(existing, "provider_id"),
        "provider_version": _row_val(existing, "provider_version"),
        "provider_channel": _row_val(existing, "provider_channel"),
        "operation_id": _row_val(existing, "operation_id"),
        "binding_id": _row_val(existing, "binding_id"),
        "capability_generation": _row_val(existing, "capability_generation"),
        "recovery_correlation": {
            "provider_operation_id": (
                _row_val(existing, "provider_operation_id") or corr.get("provider_operation_id")
            ),
            "provider_cursor": cursor_val if cursor_val is not None else corr.get("provider_cursor"),
        },
    }
    recovered: object = None
    if recover_uncertain is not None:
        try:
            recovered = recover_uncertain(recovery_context)
        except Exception as exc:  # noqa: BLE001 - caller recovery hook may raise provider errors
            _record_audit(
                deps, device_id=norm_dev, session_id=session_id, client_action_id=client_action_id,
                action_kind=action_kind, body_hash=body_hash,
                action={"type": "action_recovery_proof_failed", "error": type(exc).__name__},
                persisted=False,
            )
    if isinstance(recovered, dict):
        recovered_map = cast(dict[str, object], recovered)
        if _schema.receipt_execution_state(recovered_map) not in {"succeeded", "failed"}:
            raise RuntimeError("proof-only recovery returned a non-conclusive outcome")
        store_action_receipt(
            deps, device_id, session_id, client_action_id, body_hash, recovered_map,
            action_kind=action_kind,
            audit_action={"type": "action_recovered_from_provider_proof"},
            allow_owner_takeover=True, recovery_only=True,
        )
        result = dict(recovered_map)
        result["deduped"] = True
        return result, None

    indeterminate = _unknown_outcome_receipt(
        client_action_id, now_ts=deps.clock(), deduped=True,
        message=(
            "the provider could not prove the outcome; check current "
            "state before starting a new attempt"
        ),
    )
    store_action_receipt(
        deps, device_id, session_id, client_action_id, body_hash, indeterminate,
        action_kind=action_kind, audit_action={"type": "action_recovery_proof_unavailable"},
        allow_owner_takeover=True, recovery_only=True,
    )
    return indeterminate, None


def _try_settle_indeterminate(  # allow-wire-dict
    deps: ControlReceiptLedgerDeps, *, existing: sqlite3.Row,
    stored_receipt: Mapping[str, object], queued_json: str | None, res_key: str,
    norm_dev: str, device_id: str | None, session_id: str, client_action_id: str,
    body_hash: str, action_kind: str,
    recover_uncertain: Callable[[Mapping[str, object]], object] | None,
    settle_indeterminate: Callable[[Mapping[str, object]], object], defer_running: bool,
) -> tuple[dict[str, object] | None, dict[str, object] | None] | None:
    try:
        settled = settle_indeterminate({
            "created_at": _row_val(existing, "created_at"),
            "updated_at": _row_val(existing, "updated_at"),
            "receipt": dict(stored_receipt),
        }) is True
    except Exception:  # noqa: BLE001 - caller proof predicate fails closed to unsettled
        settled = False
    if not settled:
        return None
    taken_at = deps.clock()
    try:
        with deps.connect() as conn:
            taken = conn.execute(
                "UPDATE control_action_receipts SET state='in_progress', execution_state='queued', "
                "receipt_json=?, owner_instance=?, created_at=?, updated_at=? WHERE device_id=? "
                "AND session_id=? AND client_action_id=? AND body_hash=? AND action_kind=? "
                "AND execution_state='indeterminate' AND updated_at=?",
                (
                    queued_json, deps.instance_id, taken_at, taken_at, norm_dev, session_id,
                    client_action_id, body_hash, action_kind, _row_val(existing, "updated_at"),
                ),
            ).rowcount
    except (OSError, sqlite3.Error):
        taken = 0
    if taken != 1:
        return duplicate_response(
            deps, device_id, session_id, client_action_id, body_hash, action_kind=action_kind,
            recover_uncertain=recover_uncertain, defer_running=defer_running,
        )
    _record_audit(
        deps, device_id=norm_dev, session_id=session_id, client_action_id=client_action_id,
        action_kind=action_kind, body_hash=body_hash, ts=taken_at, persisted=True,
        receipt=stored_receipt,
        action={
            "type": "indeterminate_action_run_again",
            "previous_created_at": _row_val(existing, "created_at"),
            "previous_updated_at": _row_val(existing, "updated_at"),
        },
    )
    _track_queued(deps, res_key, device_id, session_id, client_action_id, body_hash, action_kind)
    return None, None


def store_action_receipt(
    deps: ControlReceiptLedgerDeps | None, device_id: str | None, session_id: str,
    client_action_id: str | None, body_hash: str, receipt: object, *, action_kind: str,
    audit_action: Mapping[str, object] | None = None, persist: bool = True,
    allow_owner_takeover: bool = False, recovery_only: bool = False,
) -> None:
    """Persist a terminal receipt atomically and publish its live-receipt outbox event."""
    _ = recovery_only
    if not isinstance(receipt, dict):
        raise TypeError("receipt must be a dictionary")
    receipt_dict = cast(dict[str, object], receipt)
    next_exec = _schema.receipt_execution_state(receipt_dict)
    if persist and next_exec not in _schema.RECEIPT_TERMINAL_EXECUTION_STATES:
        raise RuntimeError("final receipt must have a terminal execution state")
    receipt_dict["execution_state"] = next_exec

    outbox_event: Mapping[str, object] | None = None
    outbox_inserted = False
    publish_live = bool(
        deps is not None
        and client_action_id
        and persist
        and len(deps.aliases_for_session(session_id)) == 1
    )
    if client_action_id and persist:
        if deps is None:
            raise ValueError("receipt ledger deps are required to persist a receipt")
        norm_dev = _text(device_id)
        if not norm_dev:
            raise ValueError("authenticated device_id is required for mutation receipts")
        now = deps.clock()
        res_key = _schema.receipt_key(device_id, session_id, client_action_id)
        stored_durably = False
        try:
            with deps.connect() as conn:
                _ = conn.execute("BEGIN IMMEDIATE")
                existing = _fetch_receipt_row(conn, norm_dev, session_id, client_action_id)
                if existing is None:
                    _ = conn.execute(
                        "INSERT INTO control_action_receipts "
                        "(device_id, session_id, client_action_id, body_hash, action_kind, state, "
                        "execution_state, receipt_json, owner_instance, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, 'final', ?, ?, ?, ?, ?)",
                        (
                            norm_dev, session_id, client_action_id, body_hash, action_kind,
                            next_exec, json.dumps(receipt_dict, sort_keys=True),
                            deps.instance_id, now, now,
                        ),
                    )
                else:
                    _schema.update_existing_receipt_row(
                        conn, existing=existing, norm_dev=norm_dev, session_id=session_id,
                        client_action_id=client_action_id, body_hash=body_hash,
                        action_kind=action_kind, next_exec=next_exec, receipt=receipt_dict,
                        instance_id=deps.instance_id, now=now,
                        allow_owner_takeover=allow_owner_takeover,
                    )
                if publish_live:
                    outbox_event, outbox_inserted = _maybe_insert_live(
                        conn, deps, device_id=device_id, session_id=session_id,
                        client_action_id=client_action_id, action_kind=action_kind,
                        receipt=receipt_dict, audit_action=audit_action, skip_terminal_input=False,
                    )
            stored_durably = True
        finally:
            if stored_durably:
                deps.untrack_reservation(res_key)

    if deps is not None:
        _record_audit(
            deps, device_id=device_id, session_id=session_id, client_action_id=client_action_id,
            action_kind=action_kind, body_hash=body_hash, action=audit_action,
            persisted=bool(client_action_id and persist), receipt=receipt_dict,
        )
        if publish_live and outbox_event is None:
            _ = deps.append_live_event(
                device_id, session_id, client_action_id, action_kind, receipt_dict, audit_action
            )
        elif outbox_inserted and outbox_event is not None:
            deps.publish_live_event(outbox_event)


def mark_receipted_mutation_running(  # allow-wire-dict
    deps: ControlReceiptLedgerDeps, context: MutableMapping[str, object], *, provider_id: str,
    provider_version: str, provider_channel: str, operation_id: str, binding_id: str,
    capability_generation: object, recovery_correlation: object,
) -> dict[str, object]:
    """Commit the exactly-once dispatch boundary before a driver call."""
    norm = {
        "provider_id": _text(provider_id).lower(), "provider_version": _text(provider_version),
        "provider_channel": _text(provider_channel), "operation_id": _text(operation_id),
        "binding_id": _text(binding_id),
    }
    if not all(norm.values()):
        raise ValueError("running receipt requires exact provider binding and operation")
    if not isinstance(capability_generation, int) or isinstance(capability_generation, bool) or capability_generation <= 0:
        raise ValueError("running receipt requires a positive capability generation")
    if not isinstance(recovery_correlation, Mapping):
        raise ValueError("running receipt requires safe recovery correlation")
    corr_map = cast(Mapping[str, object], recovery_correlation)
    prov_op_id = _text(corr_map.get("provider_operation_id"))
    cursor_val = corr_map.get("provider_cursor")
    prov_cursor = str(cursor_val).strip() if cursor_val is not None else None
    if not prov_op_id or len(prov_op_id) > 256:
        raise ValueError("running receipt requires a bounded provider operation ID")
    if prov_cursor is not None and len(prov_cursor) > 512:
        raise ValueError("provider recovery cursor is too large")
    safe_corr: dict[str, object] = {"provider_operation_id": prov_op_id, "provider_cursor": prov_cursor}

    raw_dev = context.get("device_id")
    device_id = raw_dev if isinstance(raw_dev, str) else None
    session_id, client_action_id = str(context.get("receipt_scope") or ""), str(context.get("client_action_id") or "")
    body_hash, action_kind = str(context.get("body_hash") or ""), str(context.get("action_kind") or "mutation")
    norm_dev = _text(device_id)
    if not norm_dev or not client_action_id:
        raise ValueError("running receipt requires a durable mutation identity")

    receipt = _schema.make_action_receipt(
        client_action_id=client_action_id, state="validated", execution_state="running",
        phases=_schema.receipt_phases(validated=True, applied=False, pty_written=False),
        now_ts=deps.clock(),
    )
    receipt["provider_operation_id"], receipt["provider_cursor"] = prov_op_id, prov_cursor
    _ = _schema.receipt_attach_response(
        receipt, http_status=409, error_code="action_in_progress",
        error_message="the provider operation is running",
    )
    outbox_event: Mapping[str, object] | None = None
    outbox_inserted = False
    now = deps.clock()
    with deps.connect() as conn:
        _ = conn.execute("BEGIN IMMEDIATE")
        existing = _fetch_receipt_row(conn, norm_dev, session_id, client_action_id)
        if existing is None:
            raise RuntimeError("running receipt has no queued reservation")
        if _row_val(existing, "body_hash") != body_hash or _row_val(existing, "action_kind") != action_kind:
            raise RuntimeError("running receipt identity does not match its reservation")
        if _row_val(existing, "owner_instance") != deps.instance_id:
            raise RuntimeError("running receipt is owned by another daemon instance")
        if _row_val(existing, "execution_state") != "queued":
            raise RuntimeError("only a queued receipt may cross the provider dispatch boundary")
        updated = conn.execute(
            "UPDATE control_action_receipts SET execution_state='running', receipt_json=?, "
            "provider_id=?, provider_version=?, provider_channel=?, operation_id=?, binding_id=?, "
            "capability_generation=?, provider_operation_id=?, provider_cursor=?, "
            "recovery_correlation_json=?, updated_at=? WHERE device_id=? AND session_id=? "
            "AND client_action_id=? AND execution_state='queued' AND owner_instance=?",
            (
                json.dumps(receipt, sort_keys=True, separators=_COMPACT_SEP), norm["provider_id"],
                norm["provider_version"], norm["provider_channel"], norm["operation_id"],
                norm["binding_id"], capability_generation, prov_op_id, prov_cursor,
                json.dumps(safe_corr, sort_keys=True, separators=_COMPACT_SEP), now, norm_dev,
                session_id, client_action_id, deps.instance_id,
            ),
        )
        if updated.rowcount != 1:
            raise RuntimeError("queued receipt ownership changed before dispatch")
        outbox_event, outbox_inserted = _maybe_insert_live(
            conn, deps, device_id=device_id, session_id=session_id,
            client_action_id=client_action_id, action_kind=action_kind, receipt=receipt,
            audit_action={"type": "action_running", "provider_id": norm["provider_id"], "operation_id": norm["operation_id"]},
        )
    res_key = _schema.receipt_key(device_id, session_id, client_action_id)
    context["running_committed"] = True
    context["execution_state"] = "running"
    deps.update_reservation(res_key, {"execution_state": "running", "running_committed": True})
    if outbox_inserted and outbox_event is not None:
        deps.publish_live_event(outbox_event)
    return receipt


def finalize_abandoned_request_receipts(
    deps: ControlReceiptLedgerDeps,
    reservations: MutableMapping[str, MutableMapping[str, object]],
) -> None:
    """Leave queued work reclaimable; fail closed once execution crossed running."""
    for res_key, context in list(reservations.items()):
        if str(context.get("execution_state") or "queued").strip().lower() == "queued":
            _ = reservations.pop(res_key, None)
            continue
        raw_cid, raw_did = context.get("client_action_id"), context.get("device_id")
        cid = raw_cid if isinstance(raw_cid, str) else None
        did = raw_did if isinstance(raw_did, str) else None
        receipt = _unknown_outcome_receipt(
            cid, now_ts=deps.clock(), deduped=False,
            message=(
                "execution started but the request stopped before its outcome "
                "was recorded; check current state before starting a new attempt"
            ),
        )
        try:
            store_action_receipt(
                deps, did, str(context.get("session_id") or ""), cid,
                str(context.get("body_hash") or ""), receipt,
                action_kind=str(context.get("action_kind") or "mutation"),
                audit_action={"type": "abandoned_running_action_reconciled"},
            )
        except Exception as exc:  # noqa: BLE001 - best-effort reconcile must not mask handler exit
            _record_audit(
                deps, device_id=did, session_id=context.get("session_id"), client_action_id=cid,
                action_kind=context.get("action_kind"), body_hash=context.get("body_hash"),
                action={"type": "abandoned_request_reconcile_failed"}, persisted=False,
                error=type(exc).__name__, receipt=receipt,
            )
        finally:
            _ = reservations.pop(res_key, None)
