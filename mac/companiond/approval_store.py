"""Strictly typed pending-approval screen proofs, CAS transitions, and decision flow.

Pure Python 3.12 stdlib module extracted from pairlingd.py.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Final, Literal, TypedDict, cast

from http_router import error_payload

_WS_RE: Final[re.Pattern[str]] = re.compile(r"\s+")
_FILE_EDIT_TOOLS: Final[frozenset[str]] = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
_OPEN_STATES: Final[frozenset[str]] = frozenset({"pending", "attention"})
_UNVERIFIED_SCREEN_STATES: Final[frozenset[str]] = frozenset(
    {"screen_proof_unavailable", "screen_state_unknown"}
)


class ScreenProof(TypedDict):
    screen_hash: str
    generation: int
    nonce: str


class PermissionDecisionSpec(TypedDict):
    in_flight: str
    final: str
    key: str
    noun: str


PERMISSION_DECISIONS: Final[Mapping[str, PermissionDecisionSpec]] = {
    "allow": {"in_flight": "allowed", "final": "released", "key": "enter", "noun": "approval"},
    "deny": {"in_flight": "denying", "final": "denied", "key": "escape", "noun": "denial"},
}
PERMISSION_IN_FLIGHT_NOUNS: Final[Mapping[str, str]] = {
    "allowed": "approval",
    "denying": "denial",
}


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _loads_json_dict(raw: object) -> Mapping[str, object]:
    if not isinstance(raw, (str, bytes)) or not raw:
        return {}
    try:
        parsed = cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}


def approval_snapshot_proof(snapshot: object) -> ScreenProof | None:
    """Return the exact broker frame proof required for a permission write."""
    if not isinstance(snapshot, Mapping):
        return None
    snap = cast(Mapping[str, object], snapshot)
    screen_hash = _text(snap.get("screen_hash"))
    nonce = _text(snap.get("nonce"))
    raw_gen = snap.get("generation")
    if isinstance(raw_gen, bool) or not isinstance(raw_gen, (int, float, str)):
        return None
    try:
        generation = int(raw_gen)
    except ValueError:
        return None
    if not screen_hash or not nonce or generation < 0:
        return None
    return {"screen_hash": screen_hash, "generation": generation, "nonce": nonce}


def approval_row_screen_proof(row: object) -> ScreenProof | None:
    """Extract the stored ScreenProof from a pending_approvals database row."""
    if not isinstance(row, Mapping):
        return None
    rmap = cast(Mapping[str, object], row)
    return approval_snapshot_proof({
        "screen_hash": rmap.get("screen_hash"),
        "generation": rmap.get("screen_generation"),
        "nonce": rmap.get("screen_nonce"),
    })


def approval_proof_matches(
    expected: Mapping[str, object] | None, current: Mapping[str, object] | None,
) -> bool:
    """Return True iff expected and current screen proofs agree on hash, generation, and nonce."""
    return bool(
        expected
        and current
        and all(expected.get(key) == current.get(key) for key in ("screen_hash", "generation", "nonce"))
    )


def approval_normalize_terminal_text(value: object) -> str:
    """Collapse whitespace and casefold terminal text for semantic dialog matching."""
    return _WS_RE.sub(" ", str(value or "")).strip().casefold()


def approval_snapshot_matches_request(
    row: Mapping[str, object],
    snapshot: object,
    *,
    rows_from_snapshot: Callable[[Mapping[str, object]], Sequence[str]],
) -> bool:
    """Prove that the rendered broker selector corresponds to the pending approval row."""
    if not isinstance(snapshot, Mapping):
        return False
    snap = cast(Mapping[str, object], snapshot)
    raw_pending = snap.get("pending_input")
    if not isinstance(raw_pending, Mapping):
        return False
    pending = cast(Mapping[str, object], raw_pending)
    state = str(pending.get("state") or "")
    if state not in {"awaiting_selection", "awaiting_confirmation"}:
        return False
    if state == "awaiting_selection":
        raw_choices = pending.get("choices")
        if not isinstance(raw_choices, list) or not raw_choices:
            return False
        first_raw = cast(list[object], raw_choices)[0]
        first: Mapping[str, object] = (
            cast(Mapping[str, object], first_raw) if isinstance(first_raw, Mapping) else {}
        )
        if str(first.get("id") or "") != "1" or not bool(first.get("selected")):
            return False

    rows_text = approval_normalize_terminal_text("\n".join(rows_from_snapshot(snap)))
    if not rows_text:
        return False
    tool_input = _loads_json_dict(row.get("tool_input_json"))
    tool_name = _text(row.get("tool_name"))
    if tool_name == "Bash":
        command = approval_normalize_terminal_text(tool_input.get("command"))
        return bool(command and command in rows_text)
    if tool_name in _FILE_EDIT_TOOLS:
        file_path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "").strip()
        base = approval_normalize_terminal_text(os.path.basename(file_path))
        return bool(base and base in rows_text and approval_normalize_terminal_text(tool_name) in rows_text)
    preview = approval_normalize_terminal_text(row.get("command_preview"))
    if preview and preview in rows_text:
        return True
    tool_marker = approval_normalize_terminal_text(tool_name)
    return bool(tool_marker and tool_marker in rows_text)


def permission_in_flight_response(state: str) -> dict[str, object]:  # allow-wire-dict
    """Build 409 conflict body when the approval decision is already being injected."""
    noun = PERMISSION_IN_FLIGHT_NOUNS[state]
    return error_payload(f"{noun}_in_progress", f"permission {noun} is already being injected", {"state": state})


def permission_stale_screen_response(  # allow-wire-dict
    *, state: str, broker_id: str, code: str, message: str,
    current_proof: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Build 409 stale-screen body optionally carrying current_screen proof."""
    payload = error_payload(
        code, message,
        {"state": state, "broker_id": broker_id, "injected": {"ok": False, "reason": code, "pty_written": False}},
    )
    if current_proof:
        payload["current_screen"] = dict(current_proof)
    return payload


@dataclass(frozen=True, slots=True)
class ApprovalDecisionOutcome:
    """Structured HTTP outcome from executing an allow/deny lock-screen decision."""

    status: int
    body: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class ApprovalDecisionDeps:
    """Explicit runtime dependencies injected into execute_push_permission_decision."""

    get_approval: Callable[[str], Mapping[str, object] | None]
    cas_state: Callable[[str, str, str], bool]
    refresh_screen: Callable[[str, str, str, Mapping[str, object]], bool]
    snapshot_matches_request: Callable[[Mapping[str, object], object], bool]
    resolve_session: Callable[[str, str], tuple[str, str, str]]
    resolve_fallback_broker_id: Callable[[str, str], str]
    atomic_control_context: Callable[[str, str], Mapping[str, object] | None]
    broker_control: Callable[[str, Mapping[str, object]], Mapping[str, object]]
    broker_available: bool
    outcome_unknown_error_type: type[Exception]


def _terminal_state_outcome(state: str, broker_id: str) -> ApprovalDecisionOutcome:
    if state == "outcome_unknown":
        return ApprovalDecisionOutcome(
            502,
            error_payload(
                "approval_apply_outcome_unknown",
                "Pairling still cannot confirm whether this permission decision reached the terminal. Inspect the session on the Mac before acting again.",
                {"state": state, "broker_id": broker_id, "already_resolved": False},
            ),
        )
    if state in _UNVERIFIED_SCREEN_STATES:
        return ApprovalDecisionOutcome(
            409,
            error_payload(
                "approval_screen_unverified",
                "Pairling cannot prove the current permission screen. Decide on the Mac.",
                {"state": state, "broker_id": broker_id, "already_resolved": False},
            ),
        )
    return ApprovalDecisionOutcome(200, {"ok": True, "state": state, "already_resolved": True})


def _stale_screen_outcome(
    deps: ApprovalDecisionDeps, *, request_nonce: str, spec: PermissionDecisionSpec,
    current_state: str, broker_id: str, row: Mapping[str, object], snapshot: object,
    fallback_code: str = "approval_screen_changed",
) -> ApprovalDecisionOutcome:
    current_proof = approval_snapshot_proof(snapshot)
    if not isinstance(snapshot, Mapping) or not isinstance(
        cast(Mapping[str, object], snapshot).get("pending_input"), Mapping
    ):
        final_state, code = "resolved_local", "approval_no_longer_pending"
        message = "the permission dialog was already resolved on the Mac"
        _ = deps.cas_state(request_nonce, spec["in_flight"], final_state)
    elif not deps.snapshot_matches_request(row, cast(object, snapshot)):
        final_state, code = "superseded", "approval_replaced"
        message = "a different terminal prompt replaced this permission dialog"
        _ = deps.cas_state(request_nonce, spec["in_flight"], final_state)
    elif deps.refresh_screen(
        request_nonce, spec["in_flight"], current_state, cast(Mapping[str, object], snapshot)
    ):
        final_state, code = current_state, fallback_code
        message = "the permission dialog changed; review the refreshed card before deciding"
    else:
        final_state, code = "screen_state_unknown", "approval_screen_state_unknown"
        message = "the current permission dialog could not be proven"
        _ = deps.cas_state(request_nonce, spec["in_flight"], final_state)
    return ApprovalDecisionOutcome(
        409,
        permission_stale_screen_response(
            state=final_state, broker_id=broker_id, code=code, message=message,
            current_proof=current_proof,
        ),
    )


def execute_push_permission_decision(
    deps: ApprovalDecisionDeps,
    *,
    decision: Literal["allow", "deny"],
    request_nonce: str,
) -> ApprovalDecisionOutcome:
    """Execute one idempotent, screen-proof-verified allow/deny decision."""
    spec = PERMISSION_DECISIONS[decision]
    if not request_nonce:
        return ApprovalDecisionOutcome(400, error_payload("bad_request", "request_nonce required"))
    row = deps.get_approval(request_nonce)
    if not row:
        return ApprovalDecisionOutcome(404, error_payload("not_found", "unknown request_nonce"))
    current_state = str(row.get("state") or "")
    broker_id = str(row.get("broker_id") or "")

    if current_state in PERMISSION_IN_FLIGHT_NOUNS:
        return ApprovalDecisionOutcome(409, permission_in_flight_response(current_state))
    if current_state not in _OPEN_STATES:
        return _terminal_state_outcome(current_state, broker_id)
    if not deps.cas_state(request_nonce, current_state, spec["in_flight"]):
        latest = deps.get_approval(request_nonce) or {}
        latest_state = str(latest.get("state") or "")
        if latest_state in PERMISSION_IN_FLIGHT_NOUNS:
            return ApprovalDecisionOutcome(409, permission_in_flight_response(latest_state))
        return _terminal_state_outcome(latest_state, broker_id)

    provider = str(row.get("provider") or "claude")
    expected_proof = approval_row_screen_proof(row)
    if not expected_proof:
        _ = deps.cas_state(request_nonce, spec["in_flight"], "screen_proof_unavailable")
        return ApprovalDecisionOutcome(
            409,
            permission_stale_screen_response(
                state="screen_proof_unavailable", broker_id=broker_id,
                code="approval_screen_unverified",
                message="this permission card has no exact terminal screen proof; decide on the Mac",
            ),
        )

    if not broker_id:
        native_id = str(row.get("native_id") or "")
        if not native_id:
            native_id, _resolved_broker, _tty = deps.resolve_session(
                provider, str(row.get("session_id") or "")
            )
        if native_id and deps.broker_available:
            broker_id = deps.resolve_fallback_broker_id(provider, native_id)

    if not broker_id or not deps.broker_available:
        _ = deps.cas_state(request_nonce, spec["in_flight"], current_state)
        return ApprovalDecisionOutcome(
            409,
            error_payload(
                "injection_failed",
                f"permission {spec['noun']} could not be delivered to the broker PTY",
                {
                    "state": current_state, "broker_id": broker_id,
                    "injected": {"ok": False, "reason": "no broker session", "pty_written": False},
                },
            ),
        )

    public_sid = str(row.get("session_id") or broker_id)
    context = deps.atomic_control_context(broker_id, public_sid)
    if context is None:
        _ = deps.cas_state(request_nonce, spec["in_flight"], current_state)
        return ApprovalDecisionOutcome(
            409,
            error_payload(
                "approval_requires_current_broker",
                "This permission decision needs the current atomic terminal broker; decide on the Mac or update the helper.",
                {
                    "state": current_state, "broker_id": broker_id,
                    "injected": {
                        "ok": False, "reason": "approval_requires_current_broker", "pty_written": False,
                    },
                },
            ),
        )
    current_snapshot = context.get("v2")
    current_proof = approval_snapshot_proof(current_snapshot)
    if not approval_proof_matches(expected_proof, current_proof) or not deps.snapshot_matches_request(
        row, current_snapshot
    ):
        return _stale_screen_outcome(
            deps, request_nonce=request_nonce, spec=spec, current_state=current_state,
            broker_id=broker_id, row=row, snapshot=current_snapshot,
        )

    raw_ctrl_proof = context.get("control_proof")
    ctrl_proof: Mapping[str, object] = (
        cast(Mapping[str, object], raw_ctrl_proof) if isinstance(raw_ctrl_proof, Mapping) else {}
    )
    action: dict[str, object] = {
        "type": "key",
        "key": spec["key"],
        "require_screen_proof": True,
        "expected_screen_hash": ctrl_proof.get("screen_hash"),
        "expected_generation": ctrl_proof.get("generation"),
        "expected_nonce": ctrl_proof.get("nonce"),
    }
    try:
        injected: Mapping[str, object] = deps.broker_control(broker_id, action)
    except Exception as exc:  # noqa: BLE001 - broker IPC failure maps to unknown or failed injection
        if isinstance(exc, deps.outcome_unknown_error_type):
            _ = deps.cas_state(request_nonce, spec["in_flight"], "outcome_unknown")
            return ApprovalDecisionOutcome(
                502,
                error_payload(
                    "approval_apply_outcome_unknown",
                    "The broker response was lost, so Pairling cannot confirm whether the permission decision reached the terminal.",
                    {
                        "state": "outcome_unknown",
                        "broker_id": broker_id,
                        "injected": {
                            "ok": False, "reason": "approval_apply_outcome_unknown",
                            "pty_written": None, "write_outcome": "unknown",
                            "outcome_indeterminate": True,
                        },
                    },
                    error_fields={"detail": f"{type(exc).__name__}: {str(exc)[:120]}"},
                ),
            )
        injected = {
            "ok": False, "reason": f"{type(exc).__name__}: {str(exc)[:120]}",
            "pty_written": False, "write_outcome": "none",
        }

    if not injected.get("ok") and injected.get("reason") == "stale_screen":
        latest_ctx = deps.atomic_control_context(broker_id, public_sid)
        latest_snap = latest_ctx.get("v2") if latest_ctx is not None else None
        return _stale_screen_outcome(
            deps, request_nonce=request_nonce, spec=spec, current_state=current_state,
            broker_id=broker_id, row=row, snapshot=latest_snap,
        )
    if not injected.get("ok"):
        if injected.get("outcome_indeterminate"):
            _ = deps.cas_state(request_nonce, spec["in_flight"], "outcome_unknown")
            return ApprovalDecisionOutcome(
                502,
                error_payload(
                    "approval_apply_outcome_unknown",
                    "Pairling cannot confirm how much of the permission decision reached the terminal.",
                    {"state": "outcome_unknown", "broker_id": broker_id, "injected": dict(injected)},
                ),
            )
        _ = deps.cas_state(request_nonce, spec["in_flight"], current_state)
        latest = deps.get_approval(request_nonce) or {}
        return ApprovalDecisionOutcome(
            409,
            error_payload(
                "injection_failed",
                f"permission {spec['noun']} could not be delivered to the broker PTY",
                {
                    "state": str(latest.get("state") or current_state),
                    "broker_id": broker_id, "injected": dict(injected),
                },
            ),
        )
    if not deps.cas_state(request_nonce, spec["in_flight"], spec["final"]):
        latest = deps.get_approval(request_nonce) or {}
        latest_state = str(latest.get("state") or "")
        if latest_state == spec["final"]:
            return ApprovalDecisionOutcome(
                200, {"ok": True, "state": spec["final"], "broker_id": broker_id, "injected": dict(injected)}
            )
        return ApprovalDecisionOutcome(
            409,
            error_payload(
                "release_state_failed",
                f"permission {spec['noun']} was injected but the state transition did not complete",
                {"state": latest_state or spec["in_flight"], "broker_id": broker_id, "injected": dict(injected)},
            ),
        )
    return ApprovalDecisionOutcome(
        200, {"ok": True, "state": spec["final"], "broker_id": broker_id, "injected": dict(injected)}
    )


def query_live_pending_approval(  # allow-wire-dict
    connect: Callable[[], AbstractContextManager[sqlite3.Connection]],
    *,
    provider: str,
    ordered_identities: Sequence[str],
) -> dict[str, object] | None:
    """Query the oldest open pending approval matching any identity alias for a session."""
    if not ordered_identities:
        return None
    placeholders = ", ".join("?" for _ in ordered_identities)
    try:
        with connect() as conn:
            row = cast(
                sqlite3.Row | None,
                conn.execute(
                    "SELECT * FROM pending_approvals "
                    "WHERE provider=? AND state IN ('pending', 'attention') "
                    f"AND (native_id IN ({placeholders}) OR session_id IN ({placeholders})) "
                    "ORDER BY created_at ASC LIMIT 1",
                    (provider, *ordered_identities, *ordered_identities),
                ).fetchone(),
            )
    except (sqlite3.Error, OSError):
        return None
    if row is None:
        return None
    approval = cast(dict[str, object], dict(row))
    tool_input = dict(_loads_json_dict(approval.get("tool_input_json")))
    return {
        "request_nonce": approval.get("request_nonce"),
        "provider": approval.get("provider"),
        "tool_name": approval.get("tool_name"),
        "tool_input": tool_input,
        "command_preview": approval.get("command_preview"),
        "permission_mode": approval.get("permission_mode"),
        "state": approval.get("state"),
        "created_at": approval.get("created_at"),
    }
