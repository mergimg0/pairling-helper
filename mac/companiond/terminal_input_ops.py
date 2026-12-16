"""Typed terminal-input and terminal-control domain helpers.

Provides pure Python 3.12 stdlib data models (discriminated backend unions,
typed failure classifications, proof/lease validation, and exception mapping)
used by Handler._execute_terminal_input and Handler._handle_terminal_control.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol, TypedDict, cast


class PublicScreenProof(TypedDict):
    current_screen_hash: str
    current_nonce: str
    current_generation: int


class BrokerControlErrorResult(TypedDict, total=False):
    ok: bool
    reason: str
    error_code: str
    error: str
    status: int
    pty_written: bool
    write_outcome: str
    outcome_indeterminate: bool


@dataclass(frozen=True, slots=True)
class BrokerTerminalBackend:
    broker_id: str
    pid: int
    tty: str | None
    source: str
    kind: Literal["pty_broker"] = "pty_broker"


@dataclass(frozen=True, slots=True)
class TerminalAppBackend:
    identity: Mapping[str, object]
    kind: Literal["terminal_app"] = "terminal_app"


@dataclass(frozen=True, slots=True)
class UnsupportedTerminalBackend:
    code: str = "type_mode_unavailable"
    message: str = "This live terminal does not expose an input transport."
    status: int = 409
    kind: Literal["unsupported"] = "unsupported"


type TerminalInputBackend = (
    BrokerTerminalBackend | TerminalAppBackend | UnsupportedTerminalBackend
)


@dataclass(frozen=True, slots=True)
class BrokerInputFailure:
    code: str
    message: str
    status: int
    receipt_state: Literal["rejected", "failed", "indeterminate"]
    pty_written: bool | None
    write_outcome: str | None
    include_pid: bool
    body_fields: dict[str, object]
    receipt_fields: dict[str, object]


def strict_int(value: object) -> int | None:
    """Return int only when value is an actual int (excluding bool)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def parse_json_object_body(
    raw: bytes,
) -> tuple[dict[str, object], tuple[str, str] | None]:
    """Decode a JSON object body, returning (payload, optional (code, message))."""
    try:
        decoded = cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        return {}, ("bad_json", str(exc)[:200] or "invalid JSON")
    if not isinstance(decoded, dict):
        return {}, ("invalid_body", "body must be a JSON object")
    return cast(dict[str, object], decoded), None


def compute_input_epoch(
    device_id: object,
    session_key: str,
    client_action_id: str,
) -> str:
    """Compute the deterministic 32-hex type-mode epoch token."""
    raw = f"{device_id or 'device'}\0{session_key}\0{client_action_id}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def decode_input_bytes(
    b64: str,
    *,
    max_bytes: int = 1024,
) -> tuple[bytes | None, tuple[str, str, int] | None]:
    """Validate and decode base64 terminal input bytes."""
    try:
        decoded = base64.b64decode(b64, validate=True)
    except (ValueError, TypeError):
        return None, ("bad_input_encoding", "b64 must be valid base64", 400)
    if not decoded or len(decoded) > max_bytes:
        return None, ("input_size", f"input must be 1..{max_bytes} bytes", 400)
    return decoded, None


def extract_error_spec(err: Mapping[str, object]) -> tuple[str, str, int]:
    """Extract (code, message, status) from a standard terminal control error dict."""
    raw_error = err.get("error")
    error_obj: Mapping[str, object] = (
        cast(Mapping[str, object], raw_error) if isinstance(raw_error, Mapping) else {}
    )
    code = str(error_obj.get("code") or "terminal_control_failed")
    message = str(error_obj.get("message") or "Terminal control failed.")
    status = strict_int(err.get("status"))
    return code, message, status if status is not None else 400


def map_terminal_target_exception(
    exc: Exception,
    *,
    drift_type: type[BaseException],
) -> tuple[str, str, int]:
    """Map target-resolution exceptions to (error_code, message, http_status)."""
    if isinstance(exc, drift_type):
        return ("process_identity_unverified", str(exc), 409)
    if isinstance(exc, ValueError):
        return ("bad_session", str(exc), 400)
    if isinstance(exc, PermissionError):
        return ("invalid_tty", str(exc), 403)
    if isinstance(exc, FileNotFoundError):
        return ("terminal_not_found", str(exc), 404)
    return ("surface_unavailable", str(exc)[:200], 502)


def resolve_input_backend(
    target: Mapping[str, object],
    *,
    identity_resolver: Callable[[Mapping[str, object]], Mapping[str, object] | None],
) -> TerminalInputBackend | None:
    """Classify a resolved terminal target into a typed input backend union."""
    source = str(target.get("source") or "")
    broker_id = str(target.get("broker_id") or "")
    if source == "broker_vt" and broker_id:
        pid = strict_int(target.get("pid")) or 0
        raw_tty = target.get("tty")
        tty = str(raw_tty) if raw_tty is not None else None
        return BrokerTerminalBackend(
            broker_id=broker_id,
            pid=pid,
            tty=tty,
            source=source,
        )
    if source == "terminal_app_contents":
        identity = identity_resolver(target)
        if identity is None:
            return None
        return TerminalAppBackend(identity=identity)
    return UnsupportedTerminalBackend()


def check_type_mode_identity(
    state: object,
    *,
    device_id: object,
    target_backend: str,
    target: Mapping[str, object],
    terminal_identity: Mapping[str, object] | None,
) -> tuple[str, str, bool]:
    """Validate that an active type-mode lease still matches phone + terminal identity."""
    if not isinstance(state, Mapping):
        return "", "", True
    mapping = cast(Mapping[str, object], state)
    state_device_id = mapping.get("device_id")
    state_backend = str(mapping.get("backend") or "")
    if not state_backend and mapping.get("broker_id"):
        state_backend = "pty_broker"
    state_input_epoch = str(mapping.get("input_epoch") or "")
    changed = state_device_id != device_id or state_backend != target_backend
    if state_backend == "pty_broker":
        state_pid = strict_int(mapping.get("broker_pid")) or 0
        target_pid = strict_int(target.get("pid")) or 0
        changed = changed or (
            str(mapping.get("broker_id") or "") != str(target.get("broker_id") or "")
            or state_pid != target_pid
        )
    elif state_backend == "terminal_app":
        changed = changed or (mapping.get("terminal_identity") != terminal_identity)
    else:
        changed = True
    return state_backend, state_input_epoch, changed


def classify_broker_input_failure(
    result: Mapping[str, object],
    *,
    raw_session: str,
) -> BrokerInputFailure:
    """Classify a failed broker input write into receipt and response metadata."""
    reason = str(result.get("reason") or "terminal_input_failed")
    if reason == "stale_generation":
        body_fields: dict[str, object] = {
            "generation": result.get("generation"),
            "input_epoch": result.get("input_epoch"),
            "input_sequence": result.get("input_sequence"),
            "next_sequence": result.get("next_sequence"),
        }
        return BrokerInputFailure(
            code="stale_generation",
            message="The screen was replaced; input dropped.",
            status=409,
            receipt_state="rejected",
            pty_written=False,
            write_outcome=None,
            include_pid=False,
            body_fields=body_fields,
            receipt_fields={"session_id": raw_session, **body_fields},
        )
    status = 400 if reason in {"bad_input_encoding", "input_size", "bad_generation"} else 502
    outcome_indeterminate = bool(result.get("outcome_indeterminate"))
    pty_written = (
        bool(result.get("pty_written"))
        if "pty_written" in result
        else (None if outcome_indeterminate else False)
    )
    raw_write_outcome = result.get("write_outcome")
    write_outcome = str(raw_write_outcome) if raw_write_outcome else None
    body_fields = {
        "outcome_indeterminate": outcome_indeterminate,
        "bytes_written": result.get("bytes_written"),
        "bytes_expected": result.get("bytes_expected"),
        "input_epoch": result.get("input_epoch"),
        "input_sequence": result.get("input_sequence"),
        "next_sequence": result.get("next_sequence"),
    }
    return BrokerInputFailure(
        code=reason,
        message=reason.replace("_", " "),
        status=status,
        receipt_state="indeterminate" if outcome_indeterminate else "failed",
        pty_written=pty_written,
        write_outcome=write_outcome,
        include_pid=True,
        body_fields=body_fields,
        receipt_fields={"session_id": raw_session, **body_fields},
    )


def broker_outcome_unknown_result(exc: BaseException) -> BrokerControlErrorResult:
    """Structured indeterminate result when a broker socket disconnects mid-apply."""
    return {
        "ok": False,
        "reason": "broker_apply_outcome_unknown",
        "error_code": "broker_apply_outcome_unknown",
        "error": f"{type(exc).__name__}: {str(exc)[:160]}",
        "status": 502,
        "write_outcome": "unknown",
        "outcome_indeterminate": True,
    }


def broker_unavailable_result(exc: BaseException | None = None) -> BrokerControlErrorResult:
    """Structured 503 result when the PTY broker cannot be reached."""
    payload: BrokerControlErrorResult = {
        "ok": False,
        "reason": "broker_unavailable",
        "error_code": "broker_unavailable",
        "status": 503,
        "pty_written": False,
        "write_outcome": "none",
    }
    if exc is not None:
        payload["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        payload["outcome_indeterminate"] = False
    return payload


def build_broker_control_action(  # allow-wire-dict
    action: Mapping[str, object],
    proof: Mapping[str, object],
) -> dict[str, object]:
    """Attach v2 atomic screen proof fields to a broker control action dict."""
    return {
        **dict(action),
        "require_screen_proof": True,
        "expected_screen_hash": proof["screen_hash"],
        "expected_nonce": proof["nonce"],
        "expected_generation": proof["generation"],
    }


def extract_public_proof(pair: object) -> PublicScreenProof | None:
    """Extract public stale-screen proof fields from a broker surface pair snapshot."""
    if not isinstance(pair, Mapping):
        return None
    pair_map = cast(Mapping[str, object], pair)
    raw_v2 = pair_map.get("v2")
    if not isinstance(raw_v2, Mapping):
        return None
    v2 = cast(Mapping[str, object], raw_v2)
    screen_hash = str(v2.get("screen_hash") or "")
    nonce = str(v2.get("nonce") or "")
    generation = strict_int(v2.get("generation"))
    if not screen_hash or not nonce or generation is None:
        return None
    return {
        "current_screen_hash": screen_hash,
        "current_nonce": nonce,
        "current_generation": generation,
    }


def resolve_pty_written(
    result: Mapping[str, object],
    *,
    ok: bool,
    outcome_indeterminate: bool,
) -> bool | None:
    """Derive receipt pty_written tri-state from broker control result."""
    if "pty_written" in result:
        return bool(result.get("pty_written"))
    if outcome_indeterminate:
        return None
    return bool(ok)


_TTY_EXACT_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")
_HELPER_400_CODES = frozenset({
    "invalid_request", "invalid_tty", "text_too_large", "unsupported_special_key",
})
_HELPER_409_CODES = frozenset({
    "mac_permissions_needed",
    "accessibility_not_granted",
    "automation_not_determined",
    "automation_denied",
    "terminal_probe_failed",
    "terminal_tab_not_found",
    "terminal_tab_ambiguous",
    "ownership_mismatch",
})
TERMINAL_APP_TYPED_KEYS: tuple[tuple[str, str], ...] = (
    ("\x1b[A", "up"),
    ("\x1b[B", "down"),
    ("\x1b[C", "right"),
    ("\x1b[D", "left"),
    ("\x1b", "escape"),
    ("\x03", "ctrl_c"),
    ("\x7f", "backspace"),
)


class AutomationHelperClientLike(Protocol):
    def send_text(
        self, tty: str, text: str, *, bracketed_paste: bool, timeout_ms: int,
    ) -> Mapping[str, object]: ...
    def type_segments(
        self, tty: str, segments: Sequence[tuple[str, str]], *, timeout_ms: int,
    ) -> Mapping[str, object]: ...


def automation_helper_response(
    response: Mapping[str, object], *, mutation: bool,
) -> dict[str, object]:  # allow-wire-dict
    """Translate the helper's typed result into the daemon's safe response shape."""
    helper = response.get("helper")
    result = response.get("result")
    outcome = response.get("mutationOutcome")
    if response.get("ok") is True:
        payload: dict[str, object] = {
            "ok": True, "helper": helper, "mutation_outcome": outcome,
        }
        if isinstance(result, Mapping):
            payload.update(cast(Mapping[str, object], result))
        return payload

    raw_err = response.get("error")
    error: Mapping[str, object] = (
        cast(Mapping[str, object], raw_err) if isinstance(raw_err, Mapping) else {}
    )
    code = str(error.get("code") or "automation_helper_unavailable")
    safe_message = str(error.get("safeMessage") or "Pairling automation helper is unavailable.")
    status = 400 if code in _HELPER_400_CODES else (409 if code in _HELPER_409_CODES else 503)
    return {
        "ok": False,
        "reason": safe_message,
        "status": status,
        "error_code": code,
        "helper": helper,
        "mutation_outcome": outcome,
        "outcome_indeterminate": mutation and outcome == "outcome_unknown",
    }


def automation_helper_failure(
    exc: Exception,
    *,
    mutation: bool,
    indeterminate_exc_cls: type[Exception],
) -> dict[str, object]:  # allow-wire-dict
    code = str(cast(object, getattr(exc, "code", "")) or "automation_helper_unavailable")
    reason = str(
        cast(object, getattr(exc, "safe_message", ""))
        or "Pairling automation helper is unavailable."
    )
    outcome_indeterminate = mutation and isinstance(exc, indeterminate_exc_cls)
    return {
        "ok": False,
        "reason": reason,
        "status": 409 if code == "mac_permissions_needed" else 503,
        "error_code": code,
        "mutation_outcome": "outcome_unknown" if outcome_indeterminate else "failed_before_mutation",
        "outcome_indeterminate": outcome_indeterminate,
    }


def terminal_app_type_segments(text: str) -> list[tuple[str, str]] | None:
    """Split typed input into literal text and named keys, in order."""
    segments: list[tuple[str, str]] = []
    literal = ""
    index = 0
    while index < len(text):
        for sequence, key in TERMINAL_APP_TYPED_KEYS:
            if text.startswith(sequence, index):
                if literal:
                    segments.append(("text", literal))
                    literal = ""
                segments.append(("key", key))
                index += len(sequence)
                break
        else:
            character = text[index]
            if (ord(character) < 0x20 and character not in "\r\n\t") or ord(character) == 0x7F:
                return None
            literal += character
            index += 1
    if literal:
        segments.append(("text", literal))
    return segments


@dataclass(frozen=True, slots=True)
class TerminalAppInputDeps:
    client_factory: Callable[[], AutomationHelperClientLike]
    indeterminate_exc_cls: type[Exception]
    unavailable_exc_cls: type[Exception]
    sanitize_text: Callable[[str], tuple[str | None, Mapping[str, object] | None]]
    is_direct_slash_invocation: Callable[[str], bool]


def send_terminal_app_text_exact(
    deps: TerminalAppInputDeps, tty: str, text: str,
) -> dict[str, object]:  # allow-wire-dict
    """Submit validated text to one Terminal tab through Pairling.app."""
    sanitized, sanitize_error = deps.sanitize_text(text)
    if sanitize_error is not None or sanitized is None:
        err: Mapping[str, object] = sanitize_error or {
            "code": "invalid_text", "message": "terminal text is invalid", "status": 400,
        }
        raw_status = err.get("status", 400)
        err_status = raw_status if isinstance(raw_status, int) else 400
        return {
            "ok": False,
            "reason": str(err["message"]),
            "code": str(err["code"]),
            "status": err_status,
        }
    if not _TTY_EXACT_RE.match(str(tty or "")):
        return {"ok": False, "reason": "invalid terminal tty", "status": 400}
    bracketed_paste = not deps.is_direct_slash_invocation(sanitized)
    try:
        response = deps.client_factory().send_text(
            tty, sanitized, bracketed_paste=bracketed_paste, timeout_ms=3_000,
        )
    except (deps.indeterminate_exc_cls, deps.unavailable_exc_cls) as exc:
        return automation_helper_failure(
            exc, mutation=True, indeterminate_exc_cls=deps.indeterminate_exc_cls,
        )
    return automation_helper_response(response, mutation=True)


def type_terminal_app_segments_exact(
    deps: TerminalAppInputDeps, tty: str, segments: Sequence[tuple[str, str]],
) -> dict[str, object]:  # allow-wire-dict
    """Deliver typed text and named keys to one Terminal tab, in order."""
    refusal: dict[str, object] = {
        "ok": False,
        "status": 400,
        "mutation_outcome": "failed_before_mutation",
        "outcome_indeterminate": False,
    }
    if not _TTY_EXACT_RE.fullmatch(str(tty or "")):
        return {**refusal, "reason": "invalid terminal tty", "error_code": "invalid_tty"}
    typed_bytes = sum(len(value.encode("utf-8")) for kind, value in segments if kind == "text")
    if not segments or typed_bytes > 1024:
        return {
            **refusal,
            "reason": "terminal input must be 1..1024 UTF-8 bytes",
            "error_code": "input_size",
        }
    try:
        response = deps.client_factory().type_segments(tty, segments, timeout_ms=3_000)
    except (deps.indeterminate_exc_cls, deps.unavailable_exc_cls) as exc:
        return automation_helper_failure(
            exc, mutation=True, indeterminate_exc_cls=deps.indeterminate_exc_cls,
        )
    delivery = automation_helper_response(response, mutation=True)
    result = response.get("result")
    completed = (
        cast(Mapping[str, object], result).get("completed_segments")
        if isinstance(result, Mapping)
        else None
    )
    if delivery.get("ok"):
        settled = completed == len(segments)
    else:
        settled = delivery.get("mutation_outcome") == "failed_before_mutation" and not completed
    if not settled:
        delivery = {
            **delivery,
            "ok": False,
            "mutation_outcome": "outcome_unknown",
            "outcome_indeterminate": True,
        }
    return delivery
