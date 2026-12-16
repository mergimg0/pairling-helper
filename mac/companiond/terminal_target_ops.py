"""Typed process-truth and terminal control-target resolution."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Collection, Mapping, MutableMapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import cast

from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}
_TTY_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")


def _parse_int_or_zero(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        return int(value) if value else 0
    return int(str(value)) if value else 0


def _process_state(
    *,
    closed_at: object,
    identity_verified: bool,
    pid: int,
    process_alive: bool,
    empty_state: str,
) -> str:
    if closed_at:
        return "closed"
    if identity_verified:
        return "alive"
    if pid and process_alive:
        return "identity_unverified"
    if pid:
        return "stale_pid"
    return empty_state


@dataclass(frozen=True, slots=True)
class ProcessTruthDeps:
    resolve_alias: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    process_alive: Callable[[int], bool]
    signal_target_verified: Callable[[Mapping[str, object], str, int], bool]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object | None]
    broker_pid: Callable[[object], int]
    broker_slave_tty: Callable[[object], str]
    broker_value: Callable[[object, str, object], object]
    claude_session_record: Callable[[str], Mapping[str, object] | None]


def _registry_process_truth(
    provider: str,
    native_id: str,
    *,
    require_broker_match: bool,
    deps: ProcessTruthDeps,
) -> _Row:
    resolved_id = deps.resolve_alias(provider, native_id)
    reg = deps.registry_get(provider, resolved_id)
    if not reg:
        return {
            "state": "unknown",
            "source": "agent_registry",
            "reason": "registry_row_missing",
        }
    pid = coerce_int(reg.get("pid")) or 0
    closed_at = reg.get("closed_at")
    process_alive = bool(pid and deps.process_alive(pid))
    direct_verified = bool(
        pid and process_alive and deps.signal_target_verified(reg, provider, pid)
    )
    broker_session = (
        deps.registry_owned_broker_session(provider, resolved_id, reg)
        if pid and process_alive and not direct_verified
        else None
    )
    if require_broker_match:
        broker_verified = bool(
            broker_session is not None
            and deps.broker_pid(broker_session) == pid
            and deps.broker_slave_tty(broker_session) == str(reg.get("terminal_tty") or "")
            and os.path.realpath(str(deps.broker_value(broker_session, "project", "") or ""))
            == os.path.realpath(str(reg.get("project") or ""))
        )
    else:
        broker_verified = broker_session is not None
    identity_verified = bool(direct_verified or broker_verified)
    state = _process_state(
        closed_at=closed_at,
        identity_verified=identity_verified,
        pid=pid,
        process_alive=process_alive,
        empty_state="registry_only",
    )
    return {
        "state": state,
        "source": "agent_registry",
        "pid": pid or None,
        "process_alive": process_alive if pid else None,
        "identity_verified": identity_verified if pid else None,
        "registry_state": reg.get("state"),
        "last_heartbeat": reg.get("last_heartbeat"),
        "closed_at": closed_at,
        "terminal_tty": reg.get("terminal_tty") or None,
    }


def _claude_process_truth(native_id: str, *, deps: ProcessTruthDeps) -> _Row:
    resolved_id = deps.resolve_alias("claude", native_id)
    try:
        raw_record = deps.registry_get("claude", resolved_id)
        if raw_record is None:
            raw_record = deps.claude_session_record(resolved_id)
        record: dict[str, object] = dict(raw_record or _EMPTY_MAP)
        _ = record.setdefault("provider", "claude")
        pid = _parse_int_or_zero(record.get("pid") or record.get("claude_pid") or 0)
    except Exception as exc:  # allow-swallow: claude pid lookup returns structured unknown truth
        return {
            "state": "unknown",
            "source": "claude_sessions",
            "reason": f"pid_lookup_failed:{type(exc).__name__}",
        }
    closed_at = record.get("closed_at")
    process_alive = bool(pid and deps.process_alive(pid))
    identity_verified = bool(
        pid and process_alive and deps.signal_target_verified(record, "claude", pid)
    )
    state = _process_state(
        closed_at=closed_at,
        identity_verified=identity_verified,
        pid=pid,
        process_alive=process_alive,
        empty_state="session_only",
    )
    return {
        "state": state,
        "source": "claude_sessions",
        "pid": pid or None,
        "process_alive": process_alive if pid else None,
        "identity_verified": identity_verified if pid else None,
        "closed_at": closed_at,
        "terminal_tty": record.get("terminal_tty") or None,
    }


def process_truth_for_session(
    provider: str,
    native_id: str,
    *,
    deps: ProcessTruthDeps,
) -> _Row:
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            return _registry_process_truth("codex", native_id, require_broker_match=True, deps=deps)
        case ProviderId.CLAUDE:
            return _claude_process_truth(native_id, deps=deps)
        case ProviderId.OMP | ProviderId.ANTIGRAVITY:
            return _registry_process_truth(
                provider, native_id, require_broker_match=False, deps=deps
            )
        case None:
            return {
                "state": "unknown",
                "source": "unverified",
                "reason": "process_truth_not_implemented_for_provider",
            }


@dataclass(frozen=True, slots=True)
class TerminalControlTargetDeps:
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    valid_provider_filter: Callable[..., bool]
    agent_provider_ids: Callable[[], Collection[str]]
    ambient_session_providers: Collection[str]
    resolve_alias: Callable[[str, str], str]
    broker_session_for: Callable[[str], tuple[str, object] | None]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_session_id: Callable[[object], str]
    broker_slave_tty: Callable[[object], str]
    broker_pid: Callable[[object], int]
    claude_native_session_id: Callable[[str], str]
    lookup_terminal_tty: Callable[[str], str | None]
    lookup_claude_pid: Callable[[str], int | None]
    qualified_session_id: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    promote_codex: Callable[[str, str, float], Mapping[str, object] | None]
    fast_verify_enabled: Callable[[], bool]
    process_alive: Callable[[int], bool]
    surface_read_process_verified: Callable[[Mapping[str, object], str, int], bool]
    verified_session_signal_target: Callable[..., tuple[Mapping[str, object] | None, int, str | None]]
    input_identity_cache_lock: AbstractContextManager[object]
    input_identity_cache: Mapping[tuple[str, str, str, int], tuple[float, object]]
    surface_read_proof_seconds: float
    monotonic_fn: Callable[[], float]
    codex_tty_candidates: Callable[[Mapping[str, object]], list[str]]
    direct_terminal_binding_verified: Callable[[Mapping[str, object], str, int], bool]
    drift_error_type: type[Exception]


def _broker_generation(session: object) -> int | None:
    raw = (
        cast(Mapping[str, object], session).get("generation")
        if isinstance(session, Mapping)
        else getattr(session, "generation", None)
    )
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return None


def _resolve_tty_candidates(
    *,
    provider: str,
    native_id: str,
    reg: Mapping[str, object],
    current: Mapping[str, object],
    pid: int,
    tty: str,
    fast_verified: bool,
    deps: TerminalControlTargetDeps,
) -> list[str]:
    if fast_verified and _TTY_RE.match(tty):
        with deps.input_identity_cache_lock:
            cached_id = deps.input_identity_cache.get((provider, native_id, tty, pid))
        if (
            cached_id is not None
            and deps.monotonic_fn() - cached_id[0] < deps.surface_read_proof_seconds
        ):
            return [tty]
    if provider == "codex":
        return deps.codex_tty_candidates({**reg, "pid": pid, "terminal_tty": tty})
    return [tty] if deps.direct_terminal_binding_verified(current, provider, pid) else []


def terminal_control_target(raw_session: str, *, deps: TerminalControlTargetDeps) -> _Row:
    if ":" not in raw_session:
        raise ValueError("provider-qualified session_id required")
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        raise ValueError("provider-qualified session_id required")
    if not deps.valid_provider_filter(provider, allow_all=False):
        raise ValueError(f"unknown provider: {provider}")
    if provider not in deps.agent_provider_ids() and provider not in deps.ambient_session_providers:
        raise ValueError(f"unsupported provider: {provider}")
    requested_native_id = native_id
    native_id = deps.resolve_alias(provider, native_id)
    broker_found = deps.broker_session_for(raw_session)
    if broker_found:
        public_session_id, session = broker_found
        if not deps.broker_session_owns_identity(session, provider, requested_native_id):
            raise deps.drift_error_type("broker ownership changed; refresh before sending control")
        slave_tty = deps.broker_slave_tty(session)
        return {
            "source": "broker_vt",
            "provider": provider,
            "native_id": native_id,
            "session_id": public_session_id,
            "broker_id": deps.broker_session_id(session),
            "tty": slave_tty,
            "tty_candidates": [slave_tty] if slave_tty else [],
            "pid": deps.broker_pid(session),
            "broker_generation": _broker_generation(session),
        }

    if provider == "claude":
        session_id = deps.claude_native_session_id(raw_session)
        if not session_id:
            raise ValueError("session required")
        tty = deps.lookup_terminal_tty(session_id)
        if not tty:
            raise FileNotFoundError("no terminal_tty for session")
        if not _TTY_RE.match(tty):
            raise PermissionError("invalid terminal_tty")
        return {
            "provider": "claude",
            "source": "terminal_app_contents",
            "native_id": session_id,
            "session_id": deps.qualified_session_id("claude", session_id),
            "tty": tty,
            "tty_candidates": [tty],
            "pid": deps.lookup_claude_pid(session_id) or 0,
        }

    reg = deps.registry_get(provider, native_id)
    if not reg:
        raise FileNotFoundError(f"no {provider} control registry row for session")
    if reg.get("closed_at") is not None:
        raise deps.drift_error_type(
            f"{provider.title()} session is closed; refresh before sending control"
        )
    if provider == "codex":
        reg = (
            deps.promote_codex(
                native_id,
                str(reg.get("project") or ""),
                coerce_float(reg.get("started_at")) or 0.0,
            )
            or reg
        )
        promoted_native_id = str(reg.get("native_id") or "")
        if promoted_native_id:
            native_id = promoted_native_id
    pid = coerce_int(reg.get("pid") or reg.get("claude_pid")) or 0
    fast_verified = False
    if (
        deps.fast_verify_enabled()
        and pid > 0
        and deps.process_alive(pid)
        and deps.surface_read_process_verified(reg, provider, pid)
    ):
        current: Mapping[str, object] | None = reg
        verified_pid = pid
        verification_error: str | None = None
        fast_verified = True
    else:
        current, verified_pid, verification_error = deps.verified_session_signal_target(
            provider, native_id, expected_pid=pid
        )
    if verification_error or current is None or verified_pid != pid:
        raise deps.drift_error_type(
            f"{provider.title()} process identity changed; refresh before sending control"
        )
    tty = str(current.get("terminal_tty") or reg.get("terminal_tty") or "")
    tty_candidates = _resolve_tty_candidates(
        provider=provider,
        native_id=native_id,
        reg=reg,
        current=current,
        pid=pid,
        tty=tty,
        fast_verified=fast_verified,
        deps=deps,
    )
    if not tty_candidates:
        raise deps.drift_error_type(f"{provider.title()} Terminal tab identity could not be verified")
    tty = tty_candidates[0]
    if not _TTY_RE.match(tty):
        raise PermissionError("invalid terminal_tty")
    return {
        "provider": provider,
        "source": "terminal_app_contents",
        "native_id": native_id,
        "session_id": deps.qualified_session_id(provider, native_id),
        "tty": tty,
        "tty_candidates": tty_candidates,
        "pid": pid,
        "verified_row": current,
    }
