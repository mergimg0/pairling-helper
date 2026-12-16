"""Typed per-session runtime truth projection, broker lookup, and Terminal.app snapshot."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}
_TTY_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")


class _PtyBrokerLike(Protocol):
    def get(self, key: str) -> object | None: ...
    def get_by_tty(self, tty: str) -> object | None: ...
    def register_alias(self, alias: str, target_id: str) -> object: ...


class _AutomationClientLike(Protocol):
    def read_tab(self, tty: str, *, timeout_ms: int) -> object: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SessionRuntimeProjectionDeps:
    resolve_session_transcript_path: Callable[[str, str, str], Path | None]
    broker_session_for: Callable[[str], tuple[str, object] | None]
    turn_state_summary: Callable[[str], Mapping[str, object]]
    target_registry_row_for_session: Callable[..., tuple[_Row | None, Path | None]]
    registry_row_has_verified_control: Callable[..., bool]
    registry_truth_projection: Callable[..., _Row]
    unknown_registry_truth: Callable[[], _Row]
    transcript_truth_for_session: Callable[..., Mapping[str, object]]
    broker_surface_pair_snapshot: Callable[[str], Mapping[str, object] | None]
    terminal_app_surface_snapshot: Callable[..., Mapping[str, object]]
    registry_truth_for_session: Callable[..., Mapping[str, object]]
    turn_truth_for_session: Callable[[str, str], Mapping[str, object]]
    terminal_stream_truth_for_session: Callable[..., Mapping[str, object]]
    process_truth_for_session: Callable[[str, str], Mapping[str, object]]
    terminal_surface_tty: Callable[[str], tuple[str, str, str]]
    lookup_terminal_tty: Callable[[str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    claude_session_record: Callable[[str], Mapping[str, object] | None]
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    codex_first_prompt: Callable[[Path, str, Mapping[str, str]], str | None]
    iso_to_epoch: Callable[[object], float | None]
    qualified_session_id: Callable[[str, str], str]
    antigravity_conversation_facts: Callable[..., Mapping[str, object] | None]
    antigravity_first_prompt: Callable[[str], object] | None
    broker_session_owns_identity: Callable[[object, str, str], bool]
    session_has_verified_provider_process: Callable[[Mapping[str, object], str], bool]
    codex_turn_state_payload: Callable[..., Mapping[str, object] | None]
    encode_project_dir: Callable[[str], str]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    resolve_alias: Callable[[str, str], str]
    filter_tombstoned_session_rows: Callable[
        [Sequence[Mapping[str, object]]], Sequence[Mapping[str, object]]
    ]
    managed_turn_state_payload: Callable[..., Mapping[str, object] | None]
    lookup_claude_uuid_for_session: Callable[[str], str]
    terminal_surface_source: Callable[[str], Mapping[str, object]]
    managed_session_runtime_truth: Callable[..., _Row | None]
    provider_supports: Callable[[str, str], bool]
    terminal_surface_v2_from_text_snapshot: Callable[..., Mapping[str, object]]
    terminal_surface_v2_unavailable: Callable[..., Mapping[str, object]]
    session_runtime_truth_from_parts: Callable[..., _Row]
    runtime_freshness_truth: Callable[..., Mapping[str, object]]
    pty_broker_available_for_read: Callable[[], bool]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    broker_session_id: Callable[[object], str]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    claude_native_session_id: Callable[[str], str]
    process_alive: Callable[[int], bool]
    registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    surface_read_process_is_verified: Callable[[Mapping[str, object], str, int], bool]
    direct_terminal_binding_is_verified: Callable[[Mapping[str, object], str, int], bool]
    automation_helper_client: Callable[[], _AutomationClientLike]
    automation_helper_response: Callable[..., Mapping[str, object]]
    automation_helper_unavailable_error_type: type[Exception]
    terminal_surface_snapshot_from_text: Callable[..., _Row]
    terminal_app_snapshot_timeout_seconds: float
    home: Path
    time_fn: Callable[[], float]


def target_registry_row_for_session(
    provider: str,
    native_id: str,
    *,
    transcript_path: Path | None = None,
    transcript_path_is_resolved: bool = False,
    deps: SessionRuntimeProjectionDeps,
) -> tuple[_Row | None, Path | None]:
    row = deps.registry_get(provider, native_id)
    match ProviderId.parse(provider):
        case ProviderId.CLAUDE:
            if row is None:
                try:
                    row = deps.claude_session_record(native_id)
                except Exception:  # allow-swallow: fallback lookup misses cleanly
                    row = None
        case ProviderId.CODEX:
            if not transcript_path_is_resolved:
                transcript_path = deps.resolve_codex_transcript(native_id)
            if row is None and transcript_path is not None:
                try:
                    st = transcript_path.stat()
                    meta = deps.codex_rollout_meta(transcript_path)
                except OSError:
                    st = None
                    meta = None
                if (
                    st is not None
                    and meta is not None
                    and meta.get("id") == native_id
                    and st.st_mtime >= deps.time_fn() - (14 * 24 * 60 * 60)
                ):
                    first_prompt = deps.codex_first_prompt(transcript_path, native_id, {})
                    row = {
                        "provider": "codex", "native_id": native_id,
                        "project": meta.get("cwd") or "", "working_on": first_prompt,
                        "started_at": int(deps.iso_to_epoch(meta.get("timestamp")) or st.st_mtime),
                        "last_heartbeat": int(st.st_mtime), "closed_at": None, "state": None,
                        "pid": 0, "terminal_tty": "", "source_freshness": "transcript_live",
                        "virtual_transcript_record": True,
                    }
        case ProviderId.ANTIGRAVITY:
            if not transcript_path_is_resolved:
                transcript_path = deps.resolve_session_transcript_path(
                    "antigravity", native_id, deps.qualified_session_id("antigravity", native_id)
                )
            if row is None and transcript_path is not None:
                try:
                    st = transcript_path.stat()
                except OSError:
                    st = None
                if st is not None:
                    facts = deps.antigravity_conversation_facts(native_id, home=deps.home) or _EMPTY_MAP
                    title = str(facts.get("title") or "")
                    if not title and deps.antigravity_first_prompt is not None:
                        title = str(deps.antigravity_first_prompt(str(transcript_path)) or "")
                    row = {
                        "provider": "antigravity", "native_id": native_id,
                        "project": str(facts.get("project") or ""), "working_on": title,
                        "started_at": int(st.st_mtime), "last_heartbeat": int(st.st_mtime),
                        "closed_at": int(st.st_mtime), "state": "idle", "pid": 0,
                        "terminal_tty": "", "source_freshness": "transcript_archived",
                        "virtual_transcript_record": True,
                    }
        case ProviderId.OMP | None:
            pass
    if row is None:
        return None, transcript_path
    resolved = dict(row)
    _ = resolved.setdefault("provider", provider)
    _ = resolved.setdefault("native_id", native_id)
    _ = resolved.setdefault("closed_at", None)
    return resolved, transcript_path


def registry_row_has_verified_control(
    row: Mapping[str, object], *, provider: str, native_id: str, deps: SessionRuntimeProjectionDeps
) -> bool:
    if row.get("closed_at") is not None:
        return False
    try:
        broker_found = deps.broker_session_for(deps.qualified_session_id(provider, native_id))
    except Exception:  # allow-swallow: broker probe errors fall through to process check
        broker_found = None
    if broker_found:
        _public_id, broker_session = broker_found
        if deps.broker_session_owns_identity(broker_session, provider, native_id):
            return True
    try:
        return deps.session_has_verified_provider_process(row, provider)
    except Exception:  # allow-swallow: unverified process fails closed
        return False


def registry_truth_projection(
    row: Mapping[str, object],
    *,
    provider: str,
    native_id: str,
    transcript_path: Path | None,
    deps: SessionRuntimeProjectionDeps,
) -> _Row:
    now = deps.time_fn()
    original_heartbeat = coerce_float(row.get("last_heartbeat")) or 0.0
    observed_heartbeat = original_heartbeat
    state = row.get("state")
    closed_at = row.get("closed_at")
    has_live_control = deps.registry_row_has_verified_control(
        row, provider=provider, native_id=native_id
    )
    if not closed_at and has_live_control:
        match ProviderId.parse(provider):
            case ProviderId.CODEX:
                try:
                    turn = deps.codex_turn_state_payload(native_id, apply_boundary=False) or _EMPTY_MAP
                except Exception:  # allow-swallow: turn state fallback is empty
                    turn = _EMPTY_MAP
                if turn.get("state"):
                    state = turn.get("state")
                observed_heartbeat = max(
                    observed_heartbeat,
                    coerce_float(turn.get("last_update") or turn.get("turn_state_updated_at")) or 0.0,
                )
            case ProviderId.CLAUDE:
                claude_uuid = str(row.get("claude_uuid") or "")
                try:
                    turn = deps.turn_state_summary(claude_uuid) if claude_uuid else _EMPTY_MAP
                except Exception:  # allow-swallow: turn state fallback is empty
                    turn = _EMPTY_MAP
                if turn.get("state"):
                    state = turn.get("state")
                observed_heartbeat = max(
                    observed_heartbeat,
                    coerce_float(turn.get("last_update") or turn.get("turn_state_updated_at")) or 0.0,
                )
                if transcript_path is None and row.get("project") and claude_uuid:
                    transcript_path = (
                        deps.home
                        / ".claude"
                        / "projects"
                        / deps.encode_project_dir(str(row["project"]))
                        / f"{claude_uuid}.jsonl"
                    )
            case ProviderId.OMP | ProviderId.ANTIGRAVITY | None:
                pass
    transcript_available = False
    if transcript_path is not None:
        try:
            st = transcript_path.stat()
            transcript_available = transcript_path.is_file()
            if has_live_control:
                observed_heartbeat = max(observed_heartbeat, float(st.st_mtime))
        except OSError:
            transcript_available = False
    stale_seconds = max(0, int(now - observed_heartbeat)) if observed_heartbeat else 0
    if closed_at:
        readable_state = "closed"
    elif has_live_control or stale_seconds <= 60 * 60:
        readable_state = "live"
    elif stale_seconds <= 60 * 24 * 60:
        readable_state = "stale"
    else:
        readable_state = "offline"
    if has_live_control:
        control_state = "controllable"
    elif readable_state == "closed" or transcript_available:
        control_state = "read_only"
    else:
        control_state = "unavailable"
    source_freshness = str(row.get("source_freshness") or "")
    if closed_at:
        source_freshness = "registry_closed"
    elif observed_heartbeat > original_heartbeat:
        source_freshness = "provider_observed_live"
    elif not source_freshness:
        source_freshness = "registry_live"
    return {
        "state": "terminated" if closed_at else state, "readable_state": readable_state,
        "control_state": control_state, "working_on": row.get("working_on"),
        "stale_seconds": stale_seconds, "source_freshness": source_freshness,
        "last_seen_at": observed_heartbeat or None, "project": row.get("project"),
    }


def registry_truth_for_session(
    raw_session: str,
    *,
    transcript_path: Path | None = None,
    transcript_path_is_resolved: bool = False,
    deps: SessionRuntimeProjectionDeps,
) -> _Row:
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    registry_native_id = deps.resolve_alias(provider, native_id)
    with suppress(Exception):
        row, resolved_path = deps.target_registry_row_for_session(
            provider,
            registry_native_id,
            transcript_path=transcript_path,
            transcript_path_is_resolved=transcript_path_is_resolved,
        )
        visible = deps.filter_tombstoned_session_rows([row]) if row is not None else ()
        if visible:
            return deps.registry_truth_projection(
                visible[0],
                provider=provider,
                native_id=registry_native_id,
                transcript_path=resolved_path,
            )
    return deps.unknown_registry_truth()


def turn_truth_for_session(
    provider: str, native_id: str, *, deps: SessionRuntimeProjectionDeps
) -> _Row:
    try:
        payload = deps.managed_turn_state_payload(provider, native_id, apply_boundary=False) or _EMPTY_MAP
        if not payload and provider == "claude":
            payload = deps.turn_state_summary(deps.lookup_claude_uuid_for_session(native_id)) or _EMPTY_MAP
        observed = payload.get("last_update") or payload.get("turn_state_updated_at")
        observed_f = coerce_float(observed, default=deps.time_fn())
        return {
            "state": payload.get("state"),
            "source": "turn-state-stream" if payload else "unavailable",
            "observed_at": observed,
            "age_seconds": max(0.0, deps.time_fn() - observed_f) if payload else None,
        }
    except Exception:  # allow-swallow: degraded turn truth reported explicitly
        return {"state": "unknown", "source": "error"}


def terminal_stream_truth_for_session(
    raw_session: str,
    *,
    transcript_truth: Mapping[str, object] | None = None,
    deps: SessionRuntimeProjectionDeps,
) -> _Row:
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    try:
        source = deps.terminal_surface_source(raw_session)
    except Exception as exc:  # allow-swallow: surface source probe fails closed to unavailable
        source = {
            "available": False,
            "source": "unavailable",
            "reason": str(exc)[:160] or "terminal_surface_source_failed",
        }
    backend = source.get("source")
    byte_stream_available = bool(source.get("available")) and backend in {
        "broker_vt",
        "script_capture",
    }
    if transcript_truth is None:
        try:
            transcript_truth = deps.transcript_truth_for_session(provider, native_id, raw_session)
        except Exception:  # allow-swallow: transcript probe fallback is unknown
            transcript_truth = {"state": "unknown", "path": None}
    transcript_stream_available = bool(
        transcript_truth.get("state") in {"live", "archived", "stale"}
        and transcript_truth.get("path")
    )
    return {
        "byte_stream_available": bool(byte_stream_available),
        "surface_stream_available": bool(source.get("available")),
        "transcript_stream_available": transcript_stream_available,
        "source": backend, "backend": backend, "broker_id": source.get("broker_id"),
        "tty": source.get("tty"), "terminal_log": source.get("terminal_log"),
        "can_control": bool(source.get("can_control")),
        "can_send_text": bool(source.get("can_send_text")),
        "can_interrupt": bool(source.get("can_interrupt")),
        "can_terminate": bool(source.get("can_terminate")),
        "control_profile": source.get("control_profile"), "last_chunk_at": None,
        "capacity_state": str(source.get("capacity_state") or "unknown"),
        "capacity_verified": "capacity_state" in source,
        "fallback_reason": None if source.get("available") else source.get("reason"),
    }


def session_runtime_truth(
    raw_session: str,
    expected_source_revision: str | None = None,
    *,
    deps: SessionRuntimeProjectionDeps,
) -> _Row:
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        raise ValueError("session required")
    session_id = deps.qualified_session_id(provider, native_id)
    managed_truth = deps.managed_session_runtime_truth(
        session_id, expected_source_revision=expected_source_revision
    )
    if managed_truth is not None:
        return managed_truth
    if not deps.provider_supports(provider, "terminal_surface"):
        raise ValueError(f"unsupported provider: {provider}")
    try:
        transcript_path = deps.resolve_session_transcript_path(provider, native_id, session_id)
    except Exception:  # allow-swallow: unresolved transcript still projects runtime truth
        transcript_path = None
    transcript_truth = deps.transcript_truth_for_session(
        provider, native_id, session_id, resolved_path=transcript_path, path_is_resolved=True
    )
    v1: Mapping[str, object] | None = None
    v2: Mapping[str, object] | None = None
    terminal_probe_error: str | None = None
    try:
        pair = deps.broker_surface_pair_snapshot(session_id)
    except Exception as exc:  # allow-swallow: broker probe falls back to Terminal.app
        terminal_probe_error = str(exc)[:160]
        pair = None
    if isinstance(pair, Mapping):
        pair_v1 = pair.get("v1")
        pair_v2 = pair.get("v2")
        if isinstance(pair_v1, Mapping) and isinstance(pair_v2, Mapping):
            v1 = cast(Mapping[str, object], pair_v1)
            v2 = cast(Mapping[str, object], pair_v2)
        else:
            terminal_probe_error = "atomic broker surface pair was incomplete"
    if v1 is not None:
        if v2 is None:
            v2 = deps.terminal_surface_v2_from_text_snapshot(
                v1, provider=provider, native_id=native_id
            )
    else:
        try:
            v1 = deps.terminal_app_surface_snapshot(
                session_id, automation_timeout=deps.terminal_app_snapshot_timeout_seconds
            )
            v2 = deps.terminal_surface_v2_from_text_snapshot(
                v1, provider=provider, native_id=native_id
            )
        except Exception as exc:  # allow-swallow: unavailable surface projected explicitly
            terminal_probe_error = str(exc)[:160]
            v1 = None
            v2 = deps.terminal_surface_v2_unavailable(
                provider=provider,
                native_id=native_id,
                reason=terminal_probe_error or "terminal surface unavailable",
            )
    registry_truth = deps.registry_truth_for_session(
        session_id, transcript_path=transcript_path, transcript_path_is_resolved=True
    )
    return deps.session_runtime_truth_from_parts(
        session_id=session_id, registry=registry_truth,
        turn=deps.turn_truth_for_session(provider, native_id),
        transcript=transcript_truth, v1_surface=v1, v2_surface=v2,
        runtime=deps.runtime_freshness_truth(expected_source_revision=expected_source_revision),
        stream=deps.terminal_stream_truth_for_session(session_id, transcript_truth=transcript_truth),
        process=deps.process_truth_for_session(provider, native_id),
    )


def _match_broker_candidate(
    broker: _PtyBrokerLike,
    candidate: object | None,
    *,
    provider: str,
    owner_id: str,
    alias_id: str,
    deps: SessionRuntimeProjectionDeps,
) -> tuple[str, object] | None:
    if candidate is None or not deps.broker_session_owns_identity(candidate, provider, owner_id):
        return None
    with suppress(Exception):
        _ = broker.register_alias(alias_id, deps.broker_session_id(candidate))
    return alias_id, candidate


def broker_session_for(
    raw_session: str, *, deps: SessionRuntimeProjectionDeps
) -> tuple[str, object] | None:
    if not deps.pty_broker_available_for_read():
        return None
    broker = deps.get_pty_broker()
    if broker is None:
        return None
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        return None
    qualified = deps.qualified_session_id(provider, native_id)
    try:
        direct_session = broker.get(qualified)
    except Exception:  # allow-swallow: broker read error falls through to fallback lookup
        direct_session = None
    if direct_session is not None and deps.broker_session_owns_identity(
        direct_session, provider, native_id
    ):
        return qualified, direct_session

    pid_enum = ProviderId.parse(provider)
    if pid_enum is None:
        return None
    owner_id = deps.claude_native_session_id(raw_session) if pid_enum is ProviderId.CLAUDE else native_id
    if not owner_id:
        return None
    reg = deps.registry_get(provider, deps.resolve_alias(provider, owner_id)) or _EMPTY_MAP
    if pid_enum in (ProviderId.CODEX, ProviderId.CLAUDE):
        try:
            meta = _as_map(cast(object, json.loads(str(reg.get("metadata_json") or "{}"))))
        except Exception:  # allow-swallow: malformed metadata_json falls back to empty
            meta = _EMPTY_MAP
    else:
        meta = deps.registry_metadata_from_row(reg)
    broker_id = _text(meta.get("broker_id"))
    if broker_id:
        try:
            by_id = broker.get(broker_id)
        except Exception:  # allow-swallow: broker read error falls through to tty lookup
            by_id = None
        matched = _match_broker_candidate(
            broker, by_id, provider=provider, owner_id=owner_id, alias_id=qualified, deps=deps
        )
        if matched is not None:
            return matched
    if pid_enum is ProviderId.OMP:
        return None
    tty = (
        deps.lookup_terminal_tty(owner_id)
        if pid_enum is ProviderId.CLAUDE
        else _text(reg.get("terminal_tty"))
    )
    if not tty:
        return None
    try:
        by_tty = broker.get_by_tty(tty)
    except Exception:  # allow-swallow: broker tty read error returns None
        by_tty = None
    alias = (
        deps.qualified_session_id("claude", owner_id) if pid_enum is ProviderId.CLAUDE else qualified
    )
    return _match_broker_candidate(
        broker, by_tty, provider=provider, owner_id=owner_id, alias_id=alias, deps=deps
    )


def terminal_surface_tty(
    raw_session: str, *, deps: SessionRuntimeProjectionDeps
) -> tuple[str, str, str]:
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    if not native_id:
        return provider, "", ""
    if ProviderId.parse(provider) is not None:
        session_id = deps.claude_native_session_id(raw_session) if provider == "claude" else native_id
        reg = deps.registry_get(provider, deps.resolve_alias(provider, session_id)) or _EMPTY_MAP
        pid = coerce_int(reg.get("pid") or reg.get("claude_pid")) or 0
        tty = str(reg.get("terminal_tty") or "")
        if (
            reg.get("closed_at") is not None
            or pid <= 0
            or not deps.process_alive(pid)
            or not deps.registry_process_birth_matches(reg, pid)
            or not deps.surface_read_process_is_verified(reg, provider, pid)
            or not deps.direct_terminal_binding_is_verified(reg, provider, pid)
        ):
            return provider, session_id, ""
        return provider, session_id, tty
    return provider, native_id, ""


def terminal_app_surface_snapshot(
    raw_session: str, *, automation_timeout: float = 15.0, deps: SessionRuntimeProjectionDeps
) -> _Row:
    provider, native_id, tty = deps.terminal_surface_tty(raw_session)
    if not native_id:
        raise ValueError("session required")
    if not tty:
        raise FileNotFoundError("no terminal_tty for session")
    if not _TTY_RE.match(tty):
        raise PermissionError("invalid terminal_tty")
    timeout_ms = max(250, min(15_000, round(automation_timeout * 1_000)))
    try:
        raw_result = deps.automation_helper_client().read_tab(tty, timeout_ms=timeout_ms)
    except deps.automation_helper_unavailable_error_type as exc:
        raise RuntimeError(str(exc) or "terminal contents unavailable") from exc
    result = deps.automation_helper_response(raw_result, mutation=False)
    if not result.get("ok"):
        if result.get("error_code") == "terminal_tab_not_found":
            raise FileNotFoundError("matching Terminal tab not found")
        if result.get("error_code") == "mac_permissions_needed":
            raise PermissionError("Pairling needs Mac permission before it can read Terminal.")
        raise RuntimeError(str(result.get("reason") or "terminal contents unavailable"))
    text = result.get("history")
    if not isinstance(text, str):
        raise RuntimeError("malformed terminal contents response")
    raw_rows = result.get("rows")
    raw_cols = result.get("columns")
    if isinstance(raw_rows, (int, str)) and isinstance(raw_cols, (int, str)):
        try:
            rows, columns = int(raw_rows), int(raw_cols)
        except ValueError:
            rows, columns = 24, 80
    else:
        rows, columns = 24, 80
    return deps.terminal_surface_snapshot_from_text(
        session_id=deps.qualified_session_id(provider, native_id),
        source="terminal_app_contents",
        text=text,
        columns=columns,
        rows=rows,
    )
