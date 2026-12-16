"""Provider control confirmation store, public JSON redaction, driver cache, and target truth."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from http_router import error_payload

PROVIDER_CONTROL_SCHEMA_VERSION = 1
PROVIDER_CONTROL_STREAM_SECONDS = 600.0
PROVIDER_CONTROL_STREAM_POLL_SECONDS = 1.0
PROVIDER_CONTROL_STREAM_KEEPALIVE_SECONDS = 20.0
PROVIDER_CONTROL_DRIVER_CACHE_MAX = 128
PROVIDER_CONTROL_DRIVER_CACHE_LOCK = threading.Lock()
PROVIDER_CONTROL_DRIVER_CACHE: dict[tuple[str, str], object] = {}
PROVIDER_CONTROL_DRIVER_OWNERS: dict[str, tuple[str, str]] = {}

PROVIDER_CONTROL_CONFIRMATION_TTL_SECONDS = 90.0
PROVIDER_CONTROL_CONFIRMATION_MAX = 512
PROVIDER_CONTROL_CONFIRMATION_PER_DEVICE_MAX = 16
PROVIDER_CONTROL_CONFIRMATION_LOCK = threading.Lock()
PROVIDER_CONTROL_CONFIRMATIONS: dict[str, dict[str, object]] = {}

PROVIDER_CONTROL_SENSITIVE_KEY = re.compile(
    r"(?i)(?:authorization|cookie|credential|password|secret|token|api[_-]?key|"
    r"raw(?:_provider)?_payload|provider_raw|request_headers|response_headers|"
    r"environment|env|file_path|local_path|absolute_path)"
)
PROVIDER_CONTROL_SECRET_VALUE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"\bsk-[A-Za-z0-9_-]{8,}|"
    r"\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*\S+)"
)
_CONFIRMATION_ARTIFACT_RE = re.compile(r"[A-Za-z0-9_-]{43,128}")
_PROTOCOL_SESSION_ID_RE = re.compile(r"ses_[A-Za-z0-9_-]{16,128}")
_BOUND_CONFIRMATION_FIELDS = (
    "device_id", "profile_install_id", "provider_id", "session_id", "binding_id",
    "capability_generation", "operation_id", "input_hash", "client_action_id",
)
_OPERATION_TITLES: dict[str, str] = {
    "session.prompt.send": "Send Prompt",
    "session.turn.steer": "Steer Turn",
    "session.turn.interrupt": "Interrupt Turn",
    "session.terminate": "Terminate Session",
    "session.resume": "Resume Session",
    "session.fork": "Fork Session",
    "session.compact": "Compact Context",
    "session.rewind": "Rewind Session",
    "session.model.set": "Change Model",
    "session.reasoning.set": "Change Reasoning",
    "session.permissions.set": "Change Permissions",
    "session.collaboration_mode.set": "Change Collaboration Mode",
    "session.approval.decide": "Decide Provider Approval",
    "session.question.answer": "Answer Provider Questions",
    "session.review.start": "Start Review",
    "session.plan.start": "Start Plan",
    "provider.mcp.reload": "Reload MCP Server",
    "provider.mcp.reconnect": "Reconnect MCP Server",
    "provider.mcp.set_enabled": "Change MCP Server",
}
_ALLOW_DECISIONS = frozenset({"allow", "accept", "once", "session", "always", "proceed_once"})
_DENY_DECISIONS = frozenset({"deny", "decline", "reject"})
_MALFORMED_ATTACHMENT_CODES = frozenset({
    "bad_attachment_records", "too_many_attachments", "attachment_too_large",
    "attachments_too_large", "bad_attachment_handle",
})
_MISSING_ATTACHMENT_CODES = frozenset({"attachment_not_found", "attachment_deleted", "missing_object"})


def _text(value: object) -> str:
    return str(value or "").strip()


class ProviderControlRouteError(RuntimeError):
    code: str
    message: str
    status: int

    def __init__(self, code: str, message: str, *, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = int(status)


def confirmation_clear() -> None:
    with PROVIDER_CONTROL_CONFIRMATION_LOCK:
        PROVIDER_CONTROL_CONFIRMATIONS.clear()


def confirmation_prune_locked(now: float) -> None:
    for digest, row in tuple(PROVIDER_CONTROL_CONFIRMATIONS.items()):
        raw_exp = row.get("expires_at")
        exp = float(raw_exp) if isinstance(raw_exp, (int, float)) else 0.0
        if now >= exp:
            _ = PROVIDER_CONTROL_CONFIRMATIONS.pop(digest, None)


def confirmation_issue(
    binding: Mapping[str, object],
    *,
    prepared_attachments: tuple[object, ...],
    time_now: Callable[[], float],
    now: float | None = None,
) -> tuple[str, float]:
    current = time_now() if now is None else float(now)
    if not math.isfinite(current):
        raise ProviderControlRouteError(
            "confirmation_challenge_unavailable",
            "provider confirmation is temporarily unavailable",
            status=503,
        )
    expires_at = current + PROVIDER_CONTROL_CONFIRMATION_TTL_SECONDS
    with PROVIDER_CONTROL_CONFIRMATION_LOCK:
        confirmation_prune_locked(current)
        if len(PROVIDER_CONTROL_CONFIRMATIONS) >= PROVIDER_CONTROL_CONFIRMATION_MAX:
            raise ProviderControlRouteError(
                "confirmation_challenge_unavailable",
                "too many provider confirmations are pending",
                status=503,
            )
        device_pending = sum(
            1
            for row in PROVIDER_CONTROL_CONFIRMATIONS.values()
            if row.get("device_id") == binding.get("device_id")
            and row.get("profile_install_id") == binding.get("profile_install_id")
        )
        if device_pending >= PROVIDER_CONTROL_CONFIRMATION_PER_DEVICE_MAX:
            raise ProviderControlRouteError(
                "confirmation_challenge_rate_limited",
                "too many provider confirmations are pending for this device",
                status=429,
            )
        while True:
            artifact = secrets.token_urlsafe(32)
            digest = hashlib.sha256(artifact.encode("ascii")).hexdigest()
            if digest not in PROVIDER_CONTROL_CONFIRMATIONS:
                break
        PROVIDER_CONTROL_CONFIRMATIONS[digest] = {
            **dict(binding),
            "expires_at": expires_at,
            "prepared_attachments": tuple(prepared_attachments),
        }
    return artifact, expires_at


def confirmation_consume(
    artifact: object,
    expected: Mapping[str, object],
    *,
    time_now: Callable[[], float],
    now: float | None = None,
) -> tuple[object, ...]:
    value = str(artifact or "")
    if not _CONFIRMATION_ARTIFACT_RE.fullmatch(value):
        raise ProviderControlRouteError(
            "confirmation_challenge_invalid",
            "provider confirmation challenge is invalid or already used",
            status=409,
        )
    current = time_now() if now is None else float(now)
    digest = hashlib.sha256(value.encode("ascii")).hexdigest()
    with PROVIDER_CONTROL_CONFIRMATION_LOCK:
        row = PROVIDER_CONTROL_CONFIRMATIONS.pop(digest, None)
        if row is None:
            raise ProviderControlRouteError(
                "confirmation_challenge_invalid",
                "provider confirmation challenge is invalid or already used",
                status=409,
            )
        raw_exp = row.get("expires_at")
        exp = float(raw_exp) if isinstance(raw_exp, (int, float)) else 0.0
        if not math.isfinite(current) or current >= exp:
            raise ProviderControlRouteError(
                "confirmation_challenge_expired",
                "provider confirmation challenge expired",
                status=409,
            )
        if any(row.get(field) != expected.get(field) for field in _BOUND_CONFIRMATION_FIELDS):
            raise ProviderControlRouteError(
                "confirmation_challenge_mismatch",
                "provider confirmation challenge does not match this action",
                status=409,
            )
        return tuple(cast(Sequence[object], row.get("prepared_attachments") or ()))


def confirmation_identity(handler: object) -> tuple[str, str]:
    auth = cast(object, getattr(handler, "pairling_auth", None))
    device_id = _text(getattr(auth, "device_id", ""))
    profile_install_id = _text(getattr(auth, "install_id", ""))
    if not device_id or not profile_install_id:
        raise ProviderControlRouteError(
            "confirmation_identity_unavailable",
            "an authenticated device and install profile are required",
            status=401,
        )
    return device_id, profile_install_id


def canonical_input_hash(normalized_input: Mapping[str, object]) -> str:
    try:
        canonical = json.dumps(
            normalized_input, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ProviderControlRouteError(
            "invalid_operation_input",
            "operation input cannot be bound for confirmation",
            status=400,
        ) from exc
    return hashlib.sha256(canonical).hexdigest()


def confirmation_action(
    _target: Mapping[str, object], definition: object, normalized_input: Mapping[str, object],
) -> dict[str, object]:  # allow-wire-dict
    operation_id = str(cast(object, getattr(definition, "operation_id", "")))
    raw_risk = cast(object, getattr(definition, "risk", ""))
    risk = str(cast(object, getattr(raw_risk, "value", raw_risk)))
    raw_req = cast(object, getattr(definition, "confirmation_requirement", ""))
    requirement = str(cast(object, getattr(raw_req, "value", raw_req)))

    def exact_label(value: object) -> str:
        return json.dumps(str(value or ""), ensure_ascii=True)

    session_label = "this provider session"
    provider_label = "this provider"
    title = _OPERATION_TITLES.get(operation_id, "Confirm Provider Action")
    button = title
    message = f"{title} for {session_label}."
    if operation_id == "session.terminate":
        message = (
            f"Terminate {session_label}. "
            "This ends the exact provider session currently shown."
        )
    elif operation_id == "session.resume":
        message = f"Resume the selected archived provider session using {session_label}."
    elif operation_id == "session.rewind":
        message = f"Rewind {session_label} to the selected reviewed turn."
    elif operation_id == "session.permissions.set":
        permissions_label = exact_label(normalized_input.get("permissions"))
        title = button = "Set Provider Permissions"
        message = f"Set permissions for {session_label} to {permissions_label}."
    elif operation_id == "session.approval.decide":
        decision = _text(normalized_input.get("decision")).lower()
        if decision in _ALLOW_DECISIONS:
            title = button = "Allow Provider Request"
            message = (
                f"Allow the pending provider request for {session_label} "
                f"with reviewed decision {exact_label(decision)}."
            )
        elif decision in _DENY_DECISIONS:
            title = button = "Deny Provider Request"
            message = (
                f"Deny the pending provider request for {session_label} "
                f"with reviewed decision {exact_label(decision)}."
            )
        elif decision == "cancel":
            title = button = "Cancel Provider Request"
            message = f"Cancel the pending provider request for {session_label}."
        else:
            raise ProviderControlRouteError(
                "confirmation_action_unavailable",
                "provider approval decision cannot be rendered safely",
                status=409,
            )
    elif operation_id == "session.question.answer":
        answers = normalized_input.get("answers")
        answer_count = len(cast(list[object], answers)) if isinstance(answers, list) else 0
        title = button = "Submit Provider Answers"
        message = (
            f"Submit {answer_count} reviewed answer"
            f"{'' if answer_count == 1 else 's'} to {session_label}."
        )
    elif operation_id in {"provider.mcp.reload", "provider.mcp.reconnect", "provider.mcp.set_enabled"}:
        server_label = exact_label(normalized_input.get("server_id"))
        if operation_id == "provider.mcp.reload":
            title = button = "Reload MCP Server"
            message = f"Reload MCP server {server_label} for {provider_label}."
        elif operation_id == "provider.mcp.reconnect":
            title = button = "Reconnect MCP Server"
            message = f"Reconnect MCP server {server_label} for {session_label}."
        else:
            verb = "Enable" if normalized_input.get("enabled") is True else "Disable"
            title = button = f"{verb} MCP Server"
            message = f"{verb} MCP server {server_label} for {session_label}."
    if len(title) > 200 or len(message) > 500 or len(button) > 200:
        raise ProviderControlRouteError(
            "confirmation_action_unavailable",
            "provider confirmation action cannot be rendered safely",
            status=409,
        )
    return {
        "title": title,
        "message": message,
        "confirm_button_label": button,
        "risk": risk,
        "confirmation_requirement": requirement,
    }


def exact_session_id(
    raw_session: object,
    *,
    parse_agent_session_ref: Callable[[str], tuple[str, str]],
    safe_agent_native_id: Callable[[str], bool],
    qualified_session_id: Callable[[str, str], str],
) -> tuple[str, str, str]:
    value = _text(raw_session)
    if ":" not in value:
        raise ProviderControlRouteError(
            "provider_qualified_session_required",
            "session_id must be provider-qualified",
            status=400,
        )
    provider, native_id = parse_agent_session_ref(value)
    if (
        not provider
        or not native_id
        or not safe_agent_native_id(native_id)
        or value != qualified_session_id(provider, native_id)
    ):
        raise ProviderControlRouteError(
            "bad_session_id",
            "session_id is not a valid provider-qualified session",
            status=400,
        )
    return value, provider, native_id


def public_json(value: object, *, depth: int = 0) -> object:
    """Return bounded public JSON while dropping provider-owned secret fields."""
    if depth > 8:
        raise ProviderControlRouteError(
            "provider_payload_invalid",
            "provider result exceeds the public nesting limit",
            status=502,
        )
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        bounded = value[:65536]
        return "[redacted]" if PROVIDER_CONTROL_SECRET_VALUE.search(bounded) else bounded
    if isinstance(value, Mapping):
        vmap = cast(Mapping[object, object], value)
        if len(vmap) > 128:
            raise ProviderControlRouteError(
                "provider_payload_invalid",
                "provider result contains too many fields",
                status=502,
            )
        public: dict[str, object] = {}
        for raw_key, item in vmap.items():
            key = str(raw_key)
            if len(key) > 160 or PROVIDER_CONTROL_SENSITIVE_KEY.search(key):
                continue
            public[key] = public_json(item, depth=depth + 1)
        return public
    if isinstance(value, (list, tuple)):
        vseq = cast(Sequence[object], value)
        if len(vseq) > 256:
            raise ProviderControlRouteError(
                "provider_payload_invalid",
                "provider result contains too many items",
                status=502,
            )
        return [public_json(item, depth=depth + 1) for item in vseq]
    raise ProviderControlRouteError(
        "provider_payload_invalid", "provider result is not public JSON", status=502,
    )


def instance_id(
    provider: str,
    native_id: str,
    row: Mapping[str, object],
    *,
    registry_metadata: Callable[[Mapping[str, object]], Mapping[str, object]],
) -> str:
    metadata = registry_metadata(row)
    material: dict[str, object] = {
        "provider_id": provider,
        "native_id": native_id,
        "started_at": row.get("started_at"),
        "pid": row.get("pid") or row.get("claude_pid"),
        "process_start": (
            metadata.get("process_start")
            or metadata.get("process_started_at")
            or metadata.get("process_birth")
        ),
    }
    digest = hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode(),
    ).hexdigest()
    return f"{provider}:{native_id}:{digest[:24]}"


def binding_cache_key(binding: object) -> tuple[str, str]:
    return (
        str(cast(object, getattr(binding, "provider_id", ""))),
        str(cast(object, getattr(binding, "binding_id", ""))),
    )


def close_driver(driver: object) -> None:
    close = cast(Callable[[], object] | None, getattr(driver, "close", None))
    if callable(close):
        with suppress(Exception):
            _ = close()


def cached_driver(
    binding: object,
    *,
    owner_id: str,
    home: Path,
    get_control_driver: Callable[..., object] | None,
) -> object:
    """Own one stateful driver per provider binding and stable session owner."""
    if get_control_driver is None:
        return None
    cache_key = binding_cache_key(binding)
    stale_driver: object = None
    with PROVIDER_CONTROL_DRIVER_CACHE_LOCK:
        previous_key = PROVIDER_CONTROL_DRIVER_OWNERS.get(owner_id)
        if previous_key is not None and previous_key != cache_key:
            stale_driver = PROVIDER_CONTROL_DRIVER_CACHE.pop(previous_key, None)
            _ = PROVIDER_CONTROL_DRIVER_OWNERS.pop(owner_id, None)
        cached = PROVIDER_CONTROL_DRIVER_CACHE.get(cache_key)
        if cached is not None:
            PROVIDER_CONTROL_DRIVER_OWNERS[owner_id] = cache_key
    if stale_driver is not None:
        close_driver(stale_driver)
    if cached is not None:
        return cached
    driver = get_control_driver(binding, home=home)
    if driver is None:
        return None
    stale_driver = None
    with PROVIDER_CONTROL_DRIVER_CACHE_LOCK:
        existing = PROVIDER_CONTROL_DRIVER_CACHE.get(cache_key)
        if existing is not None:
            PROVIDER_CONTROL_DRIVER_OWNERS[owner_id] = cache_key
            winner = existing
        else:
            if len(PROVIDER_CONTROL_DRIVER_CACHE) >= PROVIDER_CONTROL_DRIVER_CACHE_MAX:
                evicted_key, stale_driver = next(iter(PROVIDER_CONTROL_DRIVER_CACHE.items()))
                _ = PROVIDER_CONTROL_DRIVER_CACHE.pop(evicted_key, None)
                for stale_owner, stale_key in tuple(PROVIDER_CONTROL_DRIVER_OWNERS.items()):
                    if stale_key == evicted_key:
                        _ = PROVIDER_CONTROL_DRIVER_OWNERS.pop(stale_owner, None)
            PROVIDER_CONTROL_DRIVER_CACHE[cache_key] = driver
            PROVIDER_CONTROL_DRIVER_OWNERS[owner_id] = cache_key
            winner = driver
    if winner is not driver:
        close_driver(driver)
    if stale_driver is not None:
        close_driver(stale_driver)
    return winner


def advertised_operation_id(value: object) -> str | None:
    if not isinstance(value, Mapping):
        return None
    op_id = cast(Mapping[str, object], value).get("operation_id")
    return op_id if isinstance(op_id, str) and op_id else None


def content_hash(
    session_id: str, protocol_session_id: str | None, status: Mapping[str, object],
) -> str:
    stable_status = dict(status)
    _ = stable_status.pop("observed_at", None)
    _ = stable_status.pop("valid_until", None)
    material = {
        "schema_version": PROVIDER_CONTROL_SCHEMA_VERSION,
        "session_id": session_id,
        "protocol_session_id": protocol_session_id,
        "status": stable_status,
    }
    return hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode(),
    ).hexdigest()


def snapshot_renewal_at(envelope: Mapping[str, object]) -> float:
    status = cast(Mapping[str, object], envelope["status"])
    observed_at = float(cast(float, status["observed_at"]))
    valid_until = float(cast(float, status["valid_until"]))
    return observed_at + ((valid_until - observed_at) / 2.0)


def attachment_error(exc: Exception) -> dict[str, object]:  # allow-wire-dict
    code = str(cast(object, getattr(exc, "code", None)) or "attachment_proof_invalid")
    status = 400 if code in _MALFORMED_ATTACHMENT_CODES else (
        404 if code in _MISSING_ATTACHMENT_CODES else 409
    )
    return {
        "code": code,
        "message": "attachment resource proof could not be validated",
        "status": status,
    }


@dataclass(frozen=True, slots=True)
class SnapshotEnvelopeDeps:
    control_service: object
    service_error_cls: type[Exception]
    manifest_payload_fn: Callable[[], object] | None


def snapshot_envelope(
    deps: SnapshotEnvelopeDeps, target: Mapping[str, object], *, now: float | None = None,
) -> dict[str, object]:  # allow-wire-dict
    if deps.control_service is None or deps.manifest_payload_fn is None:
        raise ProviderControlRouteError(
            "provider_controls_unavailable",
            "provider control contracts are unavailable",
            status=503,
        )
    snap_fn = cast(Callable[..., Mapping[str, object]], getattr(deps.control_service, "snapshot_status"))
    try:
        status = snap_fn(target, now=now)
    except deps.service_error_cls as exc:
        raw_st = cast(object, getattr(exc, "status", 400))
        raise ProviderControlRouteError(
            str(cast(object, getattr(exc, "code", "error"))),
            str(cast(object, getattr(exc, "message", str(exc)))),
            status=raw_st if isinstance(raw_st, int) else 400,
        ) from exc
    public_status = cast(Mapping[str, object], public_json(status))
    raw_truth = target.get("session_truth")
    truth_map: Mapping[str, object] = (
        cast(Mapping[str, object], raw_truth) if isinstance(raw_truth, Mapping) else {}
    )
    raw_proto = truth_map.get("protocol_session_id")
    protocol_session_id = (
        raw_proto if isinstance(raw_proto, str) and _PROTOCOL_SESSION_ID_RE.fullmatch(raw_proto) else None
    )
    if target.get("managed") and protocol_session_id is None:
        raise ProviderControlRouteError(
            "managed_session_identity_invalid",
            "managed session lacks its durable protocol identity",
            status=409,
        )
    session_id = str(target["session_id"])
    return {
        "ok": True,
        "schema_version": PROVIDER_CONTROL_SCHEMA_VERSION,
        "session_id": session_id,
        "protocol_session_id": protocol_session_id,
        "operation_catalog": deps.manifest_payload_fn(),
        "status": public_status,
        "content_hash": content_hash(session_id, protocol_session_id, public_status),
    }


def send_error(
    handler: object,
    error: object,
    *,
    redact_public_diagnostic: Callable[[str], str],
) -> None:
    send_fn = cast(Callable[..., None], getattr(handler, "_send_json"))
    code = str(cast(object, getattr(error, "code", "error")))
    msg = str(cast(object, getattr(error, "message", str(error))))
    raw_st = cast(object, getattr(error, "status", 500))
    status = raw_st if isinstance(raw_st, int) else 500
    send_fn(error_payload(code, redact_public_diagnostic(msg)), status=status)
