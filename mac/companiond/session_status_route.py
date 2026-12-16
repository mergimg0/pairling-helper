"""Typed /status hybrid session status route handler."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import provider_runtime_adapters as _provider_adapters
import status_routes as _status_routes
from daemon_infra import coerce_float, coerce_int
from daemon_types import GitWorkspaceStatus, ProviderId

type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


class _SavedOmpSessionLike(Protocol):
    session_id: str
    project: str | None
    session_path: str


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text else None


@dataclass(frozen=True, slots=True)
class SessionStatusDeps:
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    write_json_bytes: Callable[[int, bytes], None]
    send_unknown_provider: Callable[[str], None]
    lookup_claude_field: Callable[[str, str], str | None]
    lookup_terminal_tty: Callable[[str], str | None]
    resolve_transcript: Callable[[str], Path | None]
    read_settings_json: Callable[[], Mapping[str, object]]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    claude_native_session_id: Callable[[str], str]
    valid_provider_filter: Callable[..., bool]
    resolve_alias: Callable[[str, str], str]
    safe_agent_native_id: Callable[[str], bool]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_get_by_tty: Callable[[str, str | None], Mapping[str, object] | None]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    session_launch_context_from_metadata: Callable[
        [Mapping[str, object]], Mapping[str, object] | None
    ]
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    last_meaningful_transcript_turn_at: Callable[[Path, str, str], float | None]
    codex_project_for_session: Callable[[str], str | None]
    codex_first_prompt: Callable[[Path, str, Mapping[str, str]], str | None]
    codex_history_map: Callable[[], Mapping[str, str]]
    git_workspace_status: Callable[..., GitWorkspaceStatus]
    git_usable: Callable[[str], bool]
    process_alive: Callable[[int], bool]
    extract_latest_codex_usage: Callable[[Path], Mapping[str, object] | None]
    tail_lines: Callable[..., Sequence[str]]
    omp_saved_sessions: Callable[..., Sequence[_SavedOmpSessionLike]] | None
    transcript_stats_max_scan_bytes: int
    home: Path
    time_fn: Callable[[], float]


def _handle_codex_status(native_id: str, *, deps: SessionStatusDeps) -> None:
    if not native_id:
        deps.send_error(400, "session required")
        return
    native_id = deps.resolve_alias("codex", native_id)
    if not deps.safe_agent_native_id(native_id):
        deps.send_error(400, "bad Codex session id")
        return
    reg = deps.registry_get("codex", native_id) or _EMPTY_MAP
    metadata = deps.registry_metadata_from_row(reg)
    launch_context = deps.session_launch_context_from_metadata(metadata)
    transcript_path = deps.resolve_codex_transcript(native_id)
    meta = deps.codex_rollout_meta(transcript_path) if transcript_path else None
    last_response_at = (
        deps.last_meaningful_transcript_turn_at(transcript_path, "codex", native_id)
        if transcript_path
        else None
    )
    cwd = (
        _opt_str(reg.get("project"))
        or _opt_str((meta or _EMPTY_MAP).get("cwd"))
        or deps.codex_project_for_session(native_id)
        or None
    )
    working_on = _opt_str(metadata.get("working_on"))
    if not working_on and transcript_path:
        working_on = deps.codex_first_prompt(transcript_path, native_id, deps.codex_history_map())

    gs = deps.git_workspace_status(cwd, git_usable=deps.git_usable)
    pid = coerce_int(reg.get("pid")) or 0
    alive = deps.process_alive(pid) if pid else False
    model = _opt_str(metadata.get("model")) or _opt_str((meta or _EMPTY_MAP).get("model"))
    effort = _opt_str(metadata.get("effort"))
    state = _opt_str(metadata.get("state")) or _opt_str(reg.get("state")) or ("running" if alive else "idle")
    tool = _opt_str(metadata.get("tool"))
    tty = _opt_str(reg.get("terminal_tty"))
    codex_usage = deps.extract_latest_codex_usage(transcript_path) if transcript_path else None
    in_tokens = coerce_int((codex_usage or _EMPTY_MAP).get("input_tokens")) or 0
    cached_in = coerce_int((codex_usage or _EMPTY_MAP).get("cached_input_tokens")) or 0
    out_tokens = coerce_int((codex_usage or _EMPTY_MAP).get("output_tokens")) or 0
    total_tokens = coerce_int((codex_usage or _EMPTY_MAP).get("total_tokens")) or (
        in_tokens + out_tokens
    )
    context_window = coerce_int((codex_usage or _EMPTY_MAP).get("context_window")) or 200_000
    context_pct = _status_routes.compute_context_pct(total_tokens, context_window)
    cost_usd = (
        _provider_adapters.CODEX_SPEC.pricing.estimate_usd(
            input_tokens=in_tokens, cached_input_tokens=cached_in, output_tokens=out_tokens
        )
        if total_tokens > 0
        else None
    )
    perm_mode = (
        _opt_str(metadata.get("permissions_mode"))
        or _opt_str((meta or _EMPTY_MAP).get("sandbox_policy"))
        or _opt_str((meta or _EMPTY_MAP).get("approval_policy"))
    )
    stop_reason: str | None = None
    system_anomaly: dict[str, object] | None = None
    if transcript_path and transcript_path.exists():
        tail_lines: Sequence[str]
        try:
            tail_lines = deps.tail_lines(transcript_path, max_lines=200, max_bytes=128 * 1024)
        except OSError:
            tail_lines = []
        for raw in reversed(tail_lines):
            if not raw.strip():
                continue
            try:
                decoded = cast(object, json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                continue
            obj = _as_map(decoded)
            payload_obj = obj.get("payload")
            if not isinstance(payload_obj, Mapping):
                continue
            p_map = cast(Mapping[str, object], payload_obj)
            if not perm_mode and obj.get("type") == "turn_context":
                approval = p_map.get("approval_policy")
                sandbox = p_map.get("sandbox_policy")
                if isinstance(sandbox, Mapping):
                    s_map = cast(Mapping[str, object], sandbox)
                    sandbox = s_map.get("mode") or s_map.get("type")
                parts = [str(p) for p in (approval, sandbox) if p]
                if parts:
                    perm_mode = " · ".join(parts)
                if not effort and p_map.get("effort"):
                    effort = str(p_map.get("effort"))
                if not model and p_map.get("model"):
                    model = str(p_map.get("model"))
            if system_anomaly is None and p_map.get("type") in {"error", "turn_aborted"}:
                stop_reason = str(p_map.get("type"))
                system_anomaly = {
                    "type": "error",
                    "subtype": stop_reason,
                    "content": str(p_map.get("message") or p_map.get("reason") or "")[:600],
                }
    turn_started_at = metadata.get("turn_started_at") or metadata.get("state_updated_at")
    turn_duration_seconds = _status_routes.compute_turn_duration(turn_started_at, state, deps.time_fn())
    status_text = "Codex"
    if launch_context and launch_context.get("strategy") == "aperture_cli":
        status_text += " · Aperture CLI"
    if model:
        status_text += f" · {model}"
    if tty:
        status_text += f" · {tty}"
    deps.send_json(
        _status_routes.SessionStatusPayload(
            session_id=deps.qualified_session_id("codex", native_id),
            provider="codex",
            native_id=native_id,
            cwd=cwd,
            branch=gs.branch,
            dirty_count=gs.dirty_count,
            model=model,
            effort=effort,
            tool=tool,
            state=state,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            total_tokens=total_tokens,
            context_window=context_window,
            context_pct=context_pct,
            cost_usd=cost_usd,
            working_on=working_on,
            last_response_at=last_response_at,
            turn_duration_seconds=turn_duration_seconds,
            text=status_text,
            text_raw=status_text,
            permissions_mode=perm_mode,
            stop_reason=stop_reason,
            system_anomaly=system_anomaly,
            launch_context=dict(launch_context) if launch_context is not None else None,
        ).to_payload()
    )


def _handle_other_provider_status(
    provider: str, native_id: str, *, deps: SessionStatusDeps
) -> None:
    if not native_id:
        deps.send_error(400, "session required")
        return
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    native_id = deps.resolve_alias(provider, native_id)
    reg = deps.registry_get(provider, native_id) or _EMPTY_MAP
    metadata = deps.registry_metadata_from_row(reg)
    launch_context = deps.session_launch_context_from_metadata(metadata)
    cwd = _opt_str(reg.get("project")) or _opt_str(metadata.get("project"))
    omp_path: Path | None = None
    if provider == "omp" and deps.omp_saved_sessions is not None:
        for saved in deps.omp_saved_sessions(limit=200):
            if saved.session_id == native_id:
                cwd = cwd or saved.project
                omp_path = Path(saved.session_path)
                break
    gs = deps.git_workspace_status(cwd, git_usable=deps.git_usable)
    model = _opt_str(metadata.get("model"))
    effort = _opt_str(metadata.get("effort"))
    state = _opt_str(metadata.get("state")) or _opt_str(reg.get("state")) or "idle"
    tool = _opt_str(metadata.get("tool"))
    working_on = _opt_str(metadata.get("working_on")) or _opt_str(metadata.get("title"))
    in_tokens = 0
    out_tokens = 0
    total_tokens = 0
    context_window = 200_000
    cost_usd: float | None = None
    if omp_path is not None and omp_path.is_file():
        with suppress(OSError, ValueError, json.JSONDecodeError):
            for raw in reversed(deps.tail_lines(omp_path, max_lines=300, max_bytes=192 * 1024)):
                if not raw.strip():
                    continue
                obj = _as_map(cast(object, json.loads(raw)))
                msg = obj.get("message")
                if not isinstance(msg, Mapping):
                    continue
                msg_map = cast(Mapping[str, object], msg)
                if not model and msg_map.get("model"):
                    model = str(msg_map.get("model"))
                usage = msg_map.get("usage")
                if isinstance(usage, Mapping) and total_tokens == 0:
                    u_map = cast(Mapping[str, object], usage)
                    in_tokens = (
                        (coerce_int(u_map.get("input") or u_map.get("input_tokens")) or 0)
                        + (coerce_int(u_map.get("cacheRead")) or 0)
                        + (coerce_int(u_map.get("cacheWrite")) or 0)
                    )
                    out_tokens = coerce_int(u_map.get("output") or u_map.get("output_tokens")) or 0
                    total_tokens = coerce_int(u_map.get("totalTokens")) or (in_tokens + out_tokens)
                    cost_obj = u_map.get("cost")
                    if isinstance(cost_obj, Mapping):
                        total_cost = cast(Mapping[str, object], cost_obj).get("total")
                        if isinstance(total_cost, (int, float)) and not isinstance(total_cost, bool):
                            cost_usd = round(float(total_cost), 4)
                    break
    context_pct = _status_routes.compute_context_pct(total_tokens, context_window)
    turn_started_at = metadata.get("turn_started_at") or metadata.get("state_updated_at")
    turn_duration_seconds = _status_routes.compute_turn_duration(turn_started_at, state, deps.time_fn())
    status_text = provider.upper() if provider == "omp" else provider.capitalize()
    if model:
        status_text += f" · {model}"
    if gs.branch:
        status_text += f" · {gs.branch}"
    deps.send_json(
        _status_routes.SessionStatusPayload(
            session_id=deps.qualified_session_id(provider, native_id),
            provider=provider,
            native_id=native_id,
            cwd=cwd,
            branch=gs.branch,
            dirty_count=gs.dirty_count,
            model=model,
            effort=effort,
            tool=tool,
            state=state,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            total_tokens=total_tokens,
            context_window=context_window,
            context_pct=context_pct,
            cost_usd=cost_usd,
            working_on=working_on,
            last_response_at=coerce_float(metadata.get("last_response_at")),
            turn_duration_seconds=turn_duration_seconds,
            text=status_text,
            text_raw=status_text,
            permissions_mode=_opt_str(metadata.get("permissions_mode")),
            launch_context=dict(launch_context) if launch_context is not None else None,
        ).to_payload()
    )


def _handle_claude_status(raw_session_id: str, *, deps: SessionStatusDeps) -> None:
    session_id = deps.claude_native_session_id(raw_session_id)
    if not session_id:
        deps.send_error(400, "session required")
        return
    cwd = deps.lookup_claude_field(session_id, "project")
    claude_uuid = deps.lookup_claude_field(session_id, "claude_uuid")
    working_on = deps.lookup_claude_field(session_id, "working_on")
    terminal_tty = deps.lookup_terminal_tty(session_id)
    launch_context = deps.session_launch_context_from_metadata(
        deps.registry_metadata_from_row(deps.registry_get_by_tty("claude", terminal_tty))
    )
    gs = deps.git_workspace_status(cwd, git_usable=deps.git_usable)

    effort: str | None = None
    model: str | None = None
    tool: str | None = None
    state: str | None = None
    turn_duration_seconds: float | None = None
    if claude_uuid:
        ts_path = deps.home / ".claude" / "turn-state" / f"{claude_uuid}.json"
        with suppress(OSError, ValueError, json.JSONDecodeError):
            if ts_path.exists():
                with open(ts_path, "r", encoding="utf-8") as fh:
                    ts = _as_map(cast(object, json.load(fh)))
                effort = _opt_str(ts.get("effort"))
                model = _opt_str(ts.get("model"))
                tool = _opt_str(ts.get("tool"))
                state = _opt_str(ts.get("state"))
                started_raw = ts.get("turn_started_at") or ts.get("started_at") or ts.get("ts")
                turn_duration_seconds = _status_routes.compute_turn_duration(
                    started_raw, state, deps.time_fn()
                )

    out_tokens = 0
    turn_uncached_in = 0
    turn_cache_read_in = 0
    turn_cache_create_in = 0
    reported_cost_usd = 0.0
    has_reported_cost = False
    latest_context_in: int | None = None
    latest_context_out: int | None = None
    stop_reason: str | None = None
    stop_details: dict[str, object] | None = None
    system_anomaly: dict[str, object] | None = None
    path = deps.resolve_transcript(session_id)
    last_response_at = (
        deps.last_meaningful_transcript_turn_at(path, "claude", session_id) if path else None
    )
    if path and path.exists():
        lines: Sequence[str]
        try:
            lines = deps.tail_lines(
                path, max_lines=1000, max_bytes=deps.transcript_stats_max_scan_bytes
            )
        except OSError:
            lines = []
        for raw in reversed(lines):
            if not raw.strip():
                continue
            try:
                obj = _as_map(cast(object, json.loads(raw)))
            except (ValueError, json.JSONDecodeError):
                continue
            line_type = obj.get("type")
            msg = _as_map(obj.get("message"))
            role = msg.get("role")
            raw_usage = msg.get("usage") or obj.get("usage")
            if stop_reason is None and role == "assistant":
                sr = msg.get("stop_reason")
                if isinstance(sr, str) and sr:
                    stop_reason = sr
                sd = msg.get("stop_details")
                if isinstance(sd, Mapping):
                    stop_details = dict(cast(Mapping[str, object], sd))
            if system_anomaly is None and line_type in ("system", "error"):
                subtype = obj.get("subtype")
                if subtype not in {"stop_hook_summary", "turn_duration"}:
                    system_anomaly = {
                        "type": line_type,
                        "subtype": subtype,
                        "content": str(obj.get("content") or obj.get("text") or "")[:600],
                    }
            if model is None and role == "assistant":
                m = msg.get("model")
                if isinstance(m, str) and m:
                    model = m
            if (
                turn_duration_seconds is None
                and line_type == "system"
                and obj.get("subtype") == "turn_duration"
            ):
                dur_ms = obj.get("durationMs")
                if isinstance(dur_ms, (int, float)) and not isinstance(dur_ms, bool) and dur_ms >= 0:
                    turn_duration_seconds = round(float(dur_ms) / 1000.0, 1)
            if role == "user" and line_type == "user":
                break
            raw_cost = obj.get("costUSD")
            if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool):
                reported_cost_usd += float(raw_cost)
                has_reported_cost = True
            if isinstance(raw_usage, Mapping):
                u_map = cast(Mapping[str, object], raw_usage)
                step_in = coerce_int(u_map.get("input_tokens")) or 0
                step_cache_read = coerce_int(u_map.get("cache_read_input_tokens")) or 0
                step_cache_create = coerce_int(u_map.get("cache_creation_input_tokens")) or 0
                step_out = coerce_int(u_map.get("output_tokens")) or 0
                turn_uncached_in += step_in
                turn_cache_read_in += step_cache_read
                turn_cache_create_in += step_cache_create
                out_tokens += step_out
                step_total_in = step_in + step_cache_read + step_cache_create
                if latest_context_in is None and (step_total_in > 0 or step_out > 0):
                    latest_context_in = step_total_in
                    latest_context_out = step_out

    in_tokens = (
        latest_context_in
        if latest_context_in is not None
        else (turn_uncached_in + turn_cache_read_in + turn_cache_create_in)
    )
    total_tokens = (
        (latest_context_in + (latest_context_out or 0))
        if latest_context_in is not None
        else (in_tokens + out_tokens)
    )
    context_window = _status_routes.claude_context_window(model)
    context_pct = _status_routes.compute_context_pct(total_tokens, context_window)
    cost_usd = (
        round(reported_cost_usd, 4)
        if has_reported_cost
        else _status_routes.estimate_claude_turn_cost_usd(
            model,
            uncached_in=turn_uncached_in,
            cache_read_in=turn_cache_read_in,
            cache_create_in=turn_cache_create_in,
            out_tokens=out_tokens,
        )
    )

    claude_settings = deps.read_settings_json()
    status_text_raw: str | None = None
    sl_obj = claude_settings.get("statusLine")
    sl_cmd = (
        _opt_str(cast(Mapping[str, object], sl_obj).get("command"))
        if isinstance(sl_obj, Mapping)
        else None
    )
    if sl_cmd:
        with suppress(OSError, ValueError, subprocess.SubprocessError):
            payload = json.dumps({
                "session_id": session_id,
                "claude_uuid": claude_uuid,
                "cwd": cwd,
                "model": {"id": model, "display_name": model},
                "transcript_path": str(path) if path else None,
                "workspace": {"current_dir": cwd},
            })
            proc = subprocess.run(
                ["bash", "-lc", sl_cmd],
                input=payload,
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                status_text_raw = (proc.stdout or "").rstrip("\n") or None

    status_text_clean = _status_routes.strip_ansi(status_text_raw)
    perms_cfg = claude_settings.get("permissions")
    perm_mode = (
        _opt_str(cast(Mapping[str, object], perms_cfg).get("defaultMode"))
        if isinstance(perms_cfg, Mapping)
        else None
    )
    body = json.dumps(
        _status_routes.SessionStatusPayload(
            session_id=deps.qualified_session_id("claude", session_id),
            provider="claude",
            native_id=session_id,
            claude_uuid=claude_uuid,
            cwd=cwd,
            branch=gs.branch,
            dirty_count=gs.dirty_count,
            model=model,
            effort=effort,
            tool=tool,
            state=state,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            total_tokens=total_tokens,
            context_window=context_window,
            context_pct=context_pct,
            cost_usd=cost_usd,
            working_on=working_on,
            last_response_at=last_response_at,
            turn_duration_seconds=turn_duration_seconds,
            text=status_text_clean,
            text_raw=status_text_raw,
            permissions_mode=perm_mode,
            stop_reason=stop_reason,
            stop_details=stop_details,
            system_anomaly=system_anomaly,
            launch_context=dict(launch_context) if launch_context is not None else None,
        ).to_payload()
    ).encode()
    deps.write_json_bytes(200, body)


def handle_status(q: _Query, *, deps: SessionStatusDeps) -> None:
    raw_sessions = q.get("session", [""])
    session_id = raw_sessions[0] if raw_sessions else ""
    provider, native_id = deps.parse_agent_session_ref(session_id)
    match ProviderId.parse(provider):
        case ProviderId.CODEX:
            _handle_codex_status(native_id, deps=deps)
        case ProviderId.CLAUDE:
            _handle_claude_status(session_id, deps=deps)
        case ProviderId.OMP | ProviderId.ANTIGRAVITY | None:
            _handle_other_provider_status(provider, native_id, deps=deps)
