"""Strictly typed control-receipt schema, state transitions, and payload builders.

Pure Python 3.12 stdlib module extracted from pairlingd.py.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time as _time
from collections.abc import Callable, Mapping, MutableMapping
from typing import Final, cast

RECEIPT_EXECUTION_STATES: Final[frozenset[str]] = frozenset(
    {"queued", "running", "succeeded", "failed", "indeterminate"}
)
RECEIPT_TERMINAL_EXECUTION_STATES: Final[frozenset[str]] = frozenset(
    {"succeeded", "failed", "indeterminate"}
)
RECEIPT_EXECUTION_TRANSITIONS: Final[Mapping[str, frozenset[str]]] = {
    "queued": frozenset({"running", "failed", "indeterminate"}),
    "running": frozenset({"succeeded", "failed", "indeterminate"}),
    "indeterminate": frozenset(),
    "succeeded": frozenset(),
    "failed": frozenset(),
}
_CURRENT_TO_EXECUTION: Final[Mapping[str, str]] = {
    "received": "queued",
    "validated": "running",
    "applied": "succeeded",
    "rejected": "failed",
    "failed": "failed",
    "indeterminate": "indeterminate",
}
_CLIENT_ACTION_ID_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_.:-]{8,128}")
_COMPACT_SEPARATORS: Final[tuple[str, str]] = (",", ":")

_CONTROL_COLUMN_MIGRATIONS: Final[Mapping[str, str]] = {
    "execution_state": (
        "TEXT CHECK (execution_state IN "
        "('queued', 'running', 'succeeded', 'failed', 'indeterminate'))"
    ),
    "provider_id": "TEXT",
    "provider_version": "TEXT",
    "provider_channel": "TEXT",
    "operation_id": "TEXT",
    "binding_id": "TEXT",
    "capability_generation": "INTEGER",
    "provider_operation_id": "TEXT",
    "provider_cursor": "TEXT",
    "recovery_correlation_json": "TEXT",
}


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def loads_json_dict(raw: object) -> MutableMapping[str, object]:
    """Parse a JSON object string/bytes safely into a mutable dict, or empty dict."""
    if not isinstance(raw, (str, bytes)) or not raw:
        return {}
    try:
        parsed = cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return cast(dict[str, object], parsed) if isinstance(parsed, dict) else {}


_loads_json_dict = loads_json_dict


def _loads_json_optional(raw: object) -> object:
    if not isinstance(raw, (str, bytes)) or not raw:
        return None
    try:
        return cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


def _row_val(row: sqlite3.Row, key: str) -> object:
    return cast(object, row[key])


def receipt_action_requires_running(action_kind: str) -> bool:
    """Return True if action_kind must cross the durable running boundary before succeeding."""
    normalized = _text(action_kind)
    return (
        normalized in {"send_text", "terminal_control"}
        or normalized.startswith("terminal_input_")
        or normalized.startswith("provider_control:")
        or normalized.startswith("provider_operation:")
    )


def receipt_execution_state(receipt: Mapping[str, object] | None) -> str:
    """Read durable execution_state from a receipt, failing closed to indeterminate."""
    if not isinstance(receipt, Mapping):
        return "indeterminate"
    explicit = _text(receipt.get("execution_state")).lower()
    return explicit if explicit in RECEIPT_EXECUTION_STATES else "indeterminate"


def execution_state_for_current_receipt_state(state: str) -> str:
    """Map legacy receipt state labels onto durable execution_state values."""
    normalized = _text(state).lower()
    mapped = _CURRENT_TO_EXECUTION.get(normalized)
    if mapped is None:
        raise ValueError(f"unsupported receipt state: {state}")
    return mapped


def receipt_transition_allowed(current: str, next_state: str) -> bool:
    """Return True if current -> next_state is a valid monotonic execution transition."""
    return current == next_state or next_state in RECEIPT_EXECUTION_TRANSITIONS.get(
        current, frozenset()
    )


def receipt_body_hash(material: object) -> str:
    """Compute canonical SHA-256 hex digest of an idempotency payload."""
    if isinstance(material, bytes):
        data = material
    elif isinstance(material, str):
        data = material.encode()
    else:
        data = json.dumps(material, sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def receipt_key(device_id: str | None, session_id: str, client_action_id: str) -> str:
    """Build composite reservation key requiring an authenticated device_id."""
    normalized_device_id = _text(device_id)
    if not normalized_device_id:
        raise ValueError("authenticated device_id is required for mutation receipts")
    return "|".join([normalized_device_id, session_id, client_action_id])


def valid_client_action_id(value: object) -> bool:
    """Validate bounded safe syntax for X-Pairling-Action-Id."""
    return _CLIENT_ACTION_ID_RE.fullmatch(str(value or "")) is not None


def receipt_phases(  # allow-wire-dict
    *, validated: bool, applied: bool, pty_written: bool | None,
) -> dict[str, object]:
    """Construct the standard wire phases dictionary for a mutation receipt."""
    phases: dict[str, object] = {
        "received": True,
        "validated": bool(validated),
        "applied": bool(applied),
    }
    if pty_written is None:
        phases["pty_written"] = None
        phases["pty_write_state"] = "unknown"
    else:
        phases["pty_written"] = bool(pty_written)
    return phases


def make_action_receipt(  # allow-wire-dict
    *,
    client_action_id: str | None,
    state: str,
    execution_state: str | None = None,
    deduped: bool = False,
    idempotent: bool | None = None,
    phases: Mapping[str, object] | None = None,
    backend: str | None = None,
    tty: str | None = None,
    pid: int | None = None,
    source_offset_after: int | None = None,
    source_offset_reason: str | None = None,
    now_ts: float | None = None,
) -> dict[str, object]:
    """Construct a wire-JSON action receipt dict omitting None optional fields."""
    resolved_idempotent = bool(client_action_id) if idempotent is None else bool(idempotent)
    resolved_exec = (
        execution_state_for_current_receipt_state(state)
        if execution_state is None
        else execution_state
    )
    if resolved_exec not in RECEIPT_EXECUTION_STATES:
        raise ValueError(f"unsupported receipt execution state: {resolved_exec}")
    receipt: dict[str, object] = {
        "client_action_id": client_action_id,
        "state": state,
        "execution_state": resolved_exec,
        "deduped": bool(deduped),
        "idempotent": resolved_idempotent,
        "phases": dict(phases)
        if phases is not None
        else receipt_phases(validated=False, applied=False, pty_written=False),
        "backend": backend,
        "tty": tty,
        "pid": pid,
        "source_offset_after": source_offset_after,
        "source_offset_reason": source_offset_reason,
        "server_ts": _time.time() if now_ts is None else now_ts,
    }
    return {k: v for k, v in receipt.items() if v is not None}


def receipt_attach_response(  # allow-wire-dict
    receipt: MutableMapping[str, object],
    *,
    http_status: int,
    error_code: str | None = None,
    error_message: str | None = None,
    fields: Mapping[str, object] | None = None,
) -> MutableMapping[str, object]:
    """Attach HTTP response replay metadata onto a receipt dictionary in-place."""
    receipt["http_status"] = int(http_status)
    if error_code:
        receipt["error_code"] = str(error_code)
    if error_message:
        receipt["error_message"] = str(error_message)
    if fields:
        receipt["response_fields"] = {k: v for k, v in fields.items() if v is not None}
    return receipt


def make_send_text_receipt(  # allow-wire-dict
    receipt_context: Mapping[str, object],
    *,
    receipt: MutableMapping[str, object],
) -> MutableMapping[str, object]:
    """Attach a validated confirmation_boundary onto a send_text receipt when present."""
    raw_boundary = receipt_context.get("confirmation_boundary")
    if isinstance(raw_boundary, Mapping):
        boundary = cast(Mapping[str, object], raw_boundary)
        transcript_offset = boundary.get("transcript_offset")
        log_seq = boundary.get("log_seq")
        log_generation = boundary.get("log_generation")
        if (
            isinstance(transcript_offset, int)
            and not isinstance(transcript_offset, bool)
            and isinstance(log_seq, int)
            and not isinstance(log_seq, bool)
            and isinstance(log_generation, int)
            and not isinstance(log_generation, bool)
            and log_generation > 0
        ):
            receipt["confirmation_boundary"] = {
                "transcript_offset": max(0, transcript_offset),
                "log_seq": max(0, log_seq),
                "log_generation": log_generation,
            }
    return receipt


def receipt_replay_response(  # allow-wire-dict
    receipt: Mapping[str, object],
    base: Mapping[str, object],
) -> tuple[dict[str, object], int]:
    """Reconstruct HTTP body and status code from a persisted final receipt."""
    body: dict[str, object] = dict(base)
    body["receipt"] = dict(receipt)
    raw_status = receipt.get("http_status")
    status = int(raw_status) if isinstance(raw_status, int) and not isinstance(raw_status, bool) else 200
    error_code = _text(receipt.get("error_code"))
    error_message = _text(receipt.get("error_message"))
    if error_code:
        body["error_code"] = error_code
        body["error"] = {
            "code": error_code,
            "message": error_message or error_code.replace("_", " "),
        }
    raw_fields = receipt.get("response_fields")
    if isinstance(raw_fields, Mapping):
        body.update(cast(Mapping[str, object], raw_fields))
    return body, status


def bootstrap_control_receipt_schema(conn: sqlite3.Connection) -> None:
    """Create and migrate control_action_receipts and session_live_receipts tables."""
    _ = conn.execute(
        """
        CREATE TABLE IF NOT EXISTS control_action_receipts (
            device_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            client_action_id TEXT NOT NULL,
            body_hash TEXT NOT NULL,
            action_kind TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('in_progress', 'final')),
            execution_state TEXT CHECK (
                execution_state IN (
                    'queued', 'running', 'succeeded', 'failed', 'indeterminate'
                )
            ),
            provider_id TEXT,
            provider_version TEXT,
            provider_channel TEXT,
            operation_id TEXT,
            binding_id TEXT,
            capability_generation INTEGER,
            provider_operation_id TEXT,
            provider_cursor TEXT,
            recovery_correlation_json TEXT,
            receipt_json TEXT,
            owner_instance TEXT NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY (device_id, session_id, client_action_id)
        )
        """
    )
    control_columns = {
        str(cast(object, row[1]))
        for row in cast(list[sqlite3.Row], conn.execute("PRAGMA table_info(control_action_receipts)").fetchall())
    }
    for column, declaration in _CONTROL_COLUMN_MIGRATIONS.items():
        if column not in control_columns:
            _ = conn.execute(
                f"ALTER TABLE control_action_receipts ADD COLUMN {column} {declaration}"
            )

    legacy_rows = cast(
        list[sqlite3.Row],
        conn.execute("SELECT * FROM control_action_receipts WHERE execution_state IS NULL").fetchall(),
    )
    for row in legacy_rows:
        updated_raw = _row_val(row, "updated_at")
        updated_at = float(updated_raw) if isinstance(updated_raw, (int, float)) else 0.0
        legacy_receipt: dict[str, object] = {
            "client_action_id": str(_row_val(row, "client_action_id")),
            "state": "indeterminate",
            "execution_state": "indeterminate",
            "deduped": False,
            "idempotent": True,
            "phases": {
                "received": True,
                "validated": False,
                "applied": False,
                "pty_written": None,
                "pty_write_state": "unknown",
            },
            "server_ts": updated_at,
            "http_status": 409,
            "error_code": "action_outcome_unknown",
            "error_message": (
                "this legacy receipt did not record durable execution proof; "
                "check current state before starting a new attempt"
            ),
        }
        _ = conn.execute(
            "UPDATE control_action_receipts SET state=?, execution_state=?, "
            "receipt_json=? WHERE device_id=? AND session_id=? AND client_action_id=?",
            (
                "final",
                "indeterminate",
                json.dumps(legacy_receipt, sort_keys=True, separators=_COMPACT_SEPARATORS),
                str(_row_val(row, "device_id")),
                str(_row_val(row, "session_id")),
                str(_row_val(row, "client_action_id")),
            ),
        )

    _ = conn.execute(
        """
        CREATE TABLE IF NOT EXISTS session_live_receipts (
            receipt_seq INTEGER PRIMARY KEY AUTOINCREMENT,
            receipt_revision INTEGER NOT NULL CHECK (receipt_revision >= 1),
            observed_at REAL NOT NULL,
            device_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            client_action_id TEXT NOT NULL,
            action_kind TEXT NOT NULL,
            action_json TEXT,
            receipt_json TEXT NOT NULL,
            UNIQUE (
                device_id,
                session_id,
                client_action_id,
                action_kind,
                receipt_revision
            )
        )
        """
    )
    receipt_columns = {
        str(cast(object, row[1]))
        for row in cast(list[sqlite3.Row], conn.execute("PRAGMA table_info(session_live_receipts)").fetchall())
    }
    if "receipt_revision" not in receipt_columns:
        _ = conn.execute("DROP TABLE IF EXISTS session_live_receipts_migrating")
        _ = conn.execute(
            """
            CREATE TABLE session_live_receipts_migrating (
                receipt_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                receipt_revision INTEGER NOT NULL CHECK (receipt_revision >= 1),
                observed_at REAL NOT NULL,
                device_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                client_action_id TEXT NOT NULL,
                action_kind TEXT NOT NULL,
                action_json TEXT,
                receipt_json TEXT NOT NULL,
                UNIQUE (
                    device_id,
                    session_id,
                    client_action_id,
                    action_kind,
                    receipt_revision
                )
            )
            """
        )
        _ = conn.execute(
            """
            INSERT INTO session_live_receipts_migrating (
                receipt_seq, receipt_revision, observed_at, device_id, session_id,
                client_action_id, action_kind, action_json, receipt_json
            )
            SELECT
                receipt_seq, 1, observed_at, device_id, session_id,
                client_action_id, action_kind, action_json, receipt_json
            FROM session_live_receipts
            ORDER BY receipt_seq ASC
            """
        )
        _ = conn.execute("DROP TABLE session_live_receipts")
        _ = conn.execute("ALTER TABLE session_live_receipts_migrating RENAME TO session_live_receipts")
    _ = conn.execute(
        "CREATE INDEX IF NOT EXISTS session_live_receipts_session_seq "
        "ON session_live_receipts (session_id, receipt_seq)"
    )


def session_live_receipt_event_from_row(row: sqlite3.Row) -> dict[str, object]:  # allow-wire-dict
    """Deserialize one session_live_receipts SQLite row into its SSE/JSON event dict."""
    seq_val = _row_val(row, "receipt_seq")
    rev_val = _row_val(row, "receipt_revision")
    obs_val = _row_val(row, "observed_at")
    return {
        "receipt_seq": int(seq_val) if isinstance(seq_val, int) else 0,
        "receipt_revision": int(rev_val) if isinstance(rev_val, int) else 1,
        "observed_at": float(obs_val) if isinstance(obs_val, (int, float)) else 0.0,
        "device_id": str(_row_val(row, "device_id") or "") or None,
        "session_id": str(_row_val(row, "session_id")),
        "client_action_id": str(_row_val(row, "client_action_id") or "") or None,
        "action_kind": str(_row_val(row, "action_kind")),
        "action": _loads_json_optional(_row_val(row, "action_json")),
        "receipt": _loads_json_dict(_row_val(row, "receipt_json")),
    }


def insert_session_live_receipt(  # allow-wire-dict
    conn: sqlite3.Connection,
    *,
    device_id: str | None,
    session_id: str,
    client_action_id: str | None,
    action_kind: str,
    receipt: Mapping[str, object],
    audit_action: Mapping[str, object] | None,
    aliases_for_session: Callable[[str], set[str]],
    now_ts: float,
) -> tuple[dict[str, object], bool]:
    """Append a monotonically increasing session_live_receipts revision inside an open txn."""
    aliases = aliases_for_session(session_id)
    if len(aliases) != 1:
        raise ValueError("session live receipt requires a provider-qualified session")
    canonical_session_id = next(iter(aliases))
    normalized_device_id = str(device_id or "")
    normalized_action_id = str(client_action_id or "")
    action_json = (
        json.dumps(dict(audit_action), sort_keys=True, separators=_COMPACT_SEPARATORS)
        if audit_action is not None
        else None
    )
    receipt_json = json.dumps(dict(receipt), sort_keys=True, separators=_COMPACT_SEPARATORS)
    latest = cast(
        sqlite3.Row | None,
        conn.execute(
            "SELECT * FROM session_live_receipts "
            "WHERE device_id=? AND session_id=? AND client_action_id=? AND action_kind=? "
            "ORDER BY receipt_revision DESC, receipt_seq DESC LIMIT 1",
            (normalized_device_id, canonical_session_id, normalized_action_id, action_kind),
        ).fetchone(),
    )
    next_revision = 1
    if latest is not None:
        latest_receipt = _loads_json_dict(_row_val(latest, "receipt_json"))
        latest_exec = receipt_execution_state(latest_receipt)
        next_exec = receipt_execution_state(receipt)
        if latest_exec == next_exec:
            return session_live_receipt_event_from_row(latest), False
        valid_transition = receipt_transition_allowed(latest_exec, next_exec)
        if (
            action_kind == "first_prompt_delivery"
            and latest_exec == "indeterminate"
            and next_exec in {"succeeded", "failed"}
        ):
            valid_transition = True
        if not valid_transition:
            return session_live_receipt_event_from_row(latest), False
        latest_rev = _row_val(latest, "receipt_revision")
        next_revision = (int(latest_rev) if isinstance(latest_rev, int) else 0) + 1

    inserted = conn.execute(
        "INSERT INTO session_live_receipts "
        "(receipt_revision, observed_at, device_id, session_id, client_action_id, "
        "action_kind, action_json, receipt_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            next_revision,
            now_ts,
            normalized_device_id,
            canonical_session_id,
            normalized_action_id,
            action_kind,
            action_json,
            receipt_json,
        ),
    )
    row = cast(
        sqlite3.Row | None,
        conn.execute(
            "SELECT * FROM session_live_receipts WHERE receipt_seq=?",
            (int(inserted.lastrowid or 0),),
        ).fetchone(),
    )
    if row is None:
        raise sqlite3.DatabaseError("session live receipt insert was not readable")
    return session_live_receipt_event_from_row(row), True


def update_existing_receipt_row(
    conn: sqlite3.Connection, *, existing: sqlite3.Row, norm_dev: str, session_id: str,
    client_action_id: str, body_hash: str, action_kind: str, next_exec: str,
    receipt: Mapping[str, object], instance_id: str, now: float, allow_owner_takeover: bool,
) -> None:
    """Validate ownership/transition invariants and finalize an existing receipt row."""
    if _row_val(existing, "body_hash") != body_hash:
        raise RuntimeError("refusing to overwrite an idempotency receipt with different content")
    if _row_val(existing, "action_kind") != action_kind:
        raise RuntimeError("refusing to finalize an idempotency receipt with a different action kind")
    if _row_val(existing, "owner_instance") != instance_id and not allow_owner_takeover:
        raise RuntimeError("refusing to finalize an action reserved by another daemon instance")
    try:
        parsed = cast(object, json.loads(str(_row_val(existing, "receipt_json") or "{}")))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("refusing to trust an unreadable idempotency receipt") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("refusing to trust a malformed idempotency receipt")
    stored_receipt = cast(dict[str, object], parsed)
    cur_exec = str(_row_val(existing, "execution_state") or receipt_execution_state(stored_receipt))
    if cur_exec in RECEIPT_TERMINAL_EXECUTION_STATES:
        if cur_exec != next_exec or stored_receipt != dict(receipt):
            raise RuntimeError("refusing to replace a final idempotency receipt with a different outcome")
        return
    allowed = receipt_transition_allowed(cur_exec, next_exec) or (
        cur_exec == "queued" and next_exec == "succeeded"
        and not receipt_action_requires_running(action_kind)
    )
    if not allowed:
        raise RuntimeError(f"refusing invalid receipt transition {cur_exec}->{next_exec}")
    _ = conn.execute(
        "UPDATE control_action_receipts SET state='final', execution_state=?, receipt_json=?, "
        "action_kind=?, owner_instance=?, updated_at=? WHERE device_id=? AND session_id=? "
        "AND client_action_id=?",
        (
            next_exec, json.dumps(dict(receipt), sort_keys=True), action_kind, instance_id, now,
            norm_dev, session_id, client_action_id,
        ),
    )
