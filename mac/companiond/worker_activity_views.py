"""Typed worker row projection, Codex activity parsing, and activity formatters."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from daemon_infra import coerce_float, coerce_int

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


def activity_string_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        items = cast(Sequence[object], value)[:6]
        return ", ".join(activity_string_value(v) for v in items if activity_string_value(v))
    if isinstance(value, Mapping):
        raw_map = cast(Mapping[str, object], value)
        try:
            return json.dumps(dict(raw_map), sort_keys=True)
        except (TypeError, ValueError):
            return str(raw_map)
    return str(value)


def bounded_raw_details(value: object, limit: int = 4000) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        raw = str(value)
    return raw[:limit].rstrip() + "\n..." if len(raw) > limit else raw


def first_nonempty_line(text: object, limit: int = 180) -> str:
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:limit]
    return ""


def activity_tool_details(tool: str, inp: Mapping[str, object]) -> dict[str, str]:
    labels = {
        "cmd": "Command",
        "command": "Command",
        "workdir": "Directory",
        "cwd": "Directory",
        "path": "Path",
        "file_path": "File",
        "files": "Files",
        "yield_time_ms": "Yield",
        "max_output_tokens": "Output cap",
        "timeout_ms": "Timeout",
        "session_id": "Session",
        "target": "Target",
        "chars": "Input",
    }
    details: dict[str, str] = {}
    for key, label in labels.items():
        if key not in inp:
            continue
        value = activity_string_value(inp.get(key))
        if value:
            details[label] = value[:240]
    if not details and inp:
        for key in sorted(inp.keys())[:4]:
            value = activity_string_value(inp.get(key))
            if value:
                details[key.replace("_", " ").title()] = value[:240]
    if tool and "Tool" not in details:
        details = {"Tool": str(tool), **details}
    return details


def activity_tool_summary(tool: str, inp: Mapping[str, object]) -> str:
    details = activity_tool_details(tool, inp)
    for key in ("Command", "File", "Path", "Directory", "Target"):
        if details.get(key):
            return f"{key}: {details[key]}"
    return "Tool call captured from session history."


def coerce_activity_tool(tool: object) -> tuple[str | None, _Row]:
    if isinstance(tool, Mapping):
        tool_map = dict(cast(Mapping[str, object], tool))
        name = tool_map.get("name") or tool_map.get("tool") or tool_map.get("type")
        return (str(name) if name else None), tool_map
    if not isinstance(tool, str):
        return None, {}
    text = tool.strip()
    if not text:
        return None, {}
    if text.startswith("{"):
        try:
            obj = cast(object, json.loads(text))
        except (TypeError, ValueError, json.JSONDecodeError):
            return text, {}
        if isinstance(obj, dict):
            obj_map = dict(cast(Mapping[str, object], obj))
            name = obj_map.get("name") or obj_map.get("tool") or obj_map.get("type")
            if not name:
                name = "exec_command" if "cmd" in obj_map else "tool"
            return str(name), obj_map
    return text, {}


@dataclass(frozen=True, slots=True)
class WorkerActivityDeps:
    resolve_transcript: Callable[[str], Path | None]
    recent_session_signal: Callable[..., Mapping[str, object]]
    registry_metadata: Callable[[Mapping[str, object]], _Row]
    codex_worker_signal: Callable[[Mapping[str, object]], Mapping[str, object]]
    encode_project_dir: Callable[[str], str]
    tail_lines: Callable[..., Sequence[str]]
    qualified_session_id: Callable[[str, str], str]
    normalize_codex_line: Callable[[bytes | str, str], Sequence[Mapping[str, object]]]
    process_alive: Callable[[int], bool]
    registry_mark_closed: Callable[[str, str], object]
    codex_rollout_paths: Callable[[], Sequence[Path]]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    iso_to_epoch: Callable[[object], float | None]
    terminal_surface_source: Callable[[str], Mapping[str, object]]
    transcript_tail_scan_bytes: int
    home: Path
    time_fn: Callable[[], float]


def recent_session_signal(
    session_id: str,
    project: str | None,
    claude_uuid: str | None,
    *,
    deps: WorkerActivityDeps,
) -> _Row:
    signal: dict[str, object] = {
        "anomaly": None,
        "latest_tool": None,
        "latest_command": None,
        "latest_edit": None,
        "latest_event_ts": None,
    }
    path: Path | None = None
    if project and claude_uuid:
        candidate = (
            deps.home
            / ".claude"
            / "projects"
            / deps.encode_project_dir(project)
            / f"{claude_uuid}.jsonl"
        )
        if candidate.exists():
            path = candidate
    if path is None:
        path = deps.resolve_transcript(session_id)
    if not path or not path.exists():
        return signal
    try:
        lines = deps.tail_lines(path, max_lines=240, max_bytes=deps.transcript_tail_scan_bytes)
    except OSError:
        return signal
    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            obj = _as_map(cast(object, json.loads(raw)))
        except (ValueError, json.JSONDecodeError):
            continue
        ts = obj.get("timestamp")
        if signal["latest_event_ts"] is None and isinstance(ts, str):
            signal["latest_event_ts"] = ts
        msg = _as_map(obj.get("message"))
        content = msg.get("content")
        if isinstance(content, list):
            for block in reversed(cast(Sequence[object], content)):
                blk = _as_map(block)
                if blk.get("type") != "tool_use":
                    continue
                name = blk.get("name")
                inp = _as_map(blk.get("input"))
                if signal["latest_tool"] is None and isinstance(name, str):
                    signal["latest_tool"] = name
                if signal["latest_command"] is None and name == "Bash":
                    cmd = inp.get("command")
                    if isinstance(cmd, str) and cmd:
                        signal["latest_command"] = cmd[:240]
                if signal["latest_edit"] is None and name in ("Edit", "MultiEdit", "Write"):
                    fp = inp.get("file_path") or inp.get("path")
                    if isinstance(fp, str) and fp:
                        signal["latest_edit"] = fp
        if signal["anomaly"] is None:
            line_type = obj.get("type")
            subtype = obj.get("subtype")
            if line_type in ("error", "system") and subtype not in {
                "stop_hook_summary",
                "turn_duration",
                "compact_boundary",
            }:
                signal["anomaly"] = {
                    "kind": line_type,
                    "title": f"{line_type}: {subtype or 'event'}",
                    "detail": str(obj.get("content") or obj.get("text") or "")[:240],
                }
            sr = msg.get("stop_reason")
            if isinstance(sr, str) and sr not in ("end_turn", "tool_use"):
                signal["anomaly"] = {
                    "kind": "stop_reason",
                    "title": f"Stopped: {sr}",
                    "detail": json.dumps(msg.get("stop_details") or {})[:240],
                }
        if signal["anomaly"] and signal["latest_tool"] and (
            signal["latest_command"] or signal["latest_edit"]
        ):
            break
    return signal


def worker_row_from_session(
    row: Mapping[str, object], now_epoch: int | None, *, deps: WorkerActivityDeps
) -> _Row:
    now = now_epoch or int(deps.time_fn())
    native_id = str(row["id"])
    heartbeat = coerce_int(row.get("last_heartbeat")) or 0
    started = coerce_int(row.get("started_at")) or 0
    stale_seconds = max(0, now - heartbeat) if heartbeat else 0
    runtime_seconds = max(0, now - started) if started else 0
    active = stale_seconds < 300
    stale = stale_seconds >= 3600
    signal = deps.recent_session_signal(
        native_id,
        project=str(row["project"]) if row.get("project") else None,
        claude_uuid=str(row["claude_uuid"]) if row.get("claude_uuid") else None,
    )
    context_pct = coerce_float(row.get("context_pct")) or 0.0
    risk = 0
    reasons: list[str] = []
    if active:
        risk += 1
    if stale:
        risk += 4
        reasons.append("idle >60m")
    if context_pct >= 85:
        risk += 3
        reasons.append("high context")
    elif context_pct >= 70:
        risk += 2
        reasons.append("context pressure")
    state = row.get("state")
    if state in ("thinking", "tool"):
        turn_started = row.get("turn_started_at")
        if isinstance(turn_started, (int, float)) and now - turn_started > 900:
            risk += 2
            reasons.append("long turn")
    if signal.get("anomaly"):
        risk += 3
        reasons.append("recent anomaly")
    return {
        "id": deps.qualified_session_id("claude", native_id), "provider": "claude",
        "native_id": native_id, "project": row.get("project") or "",
        "working_on": row.get("working_on"), "first_prompt": row.get("first_prompt"),
        "started_at": started, "last_heartbeat": heartbeat,
        "stale_seconds": stale_seconds, "runtime_seconds": runtime_seconds,
        "active": active, "stale": stale,
        "stale_reason": "idle >60 minutes" if stale else None,
        "risk_score": risk, "risk_reasons": reasons, "state": state,
        "tool": row.get("tool"), "model": row.get("model"), "effort": row.get("effort"),
        "context_pct": context_pct, "turn_started_at": row.get("turn_started_at"),
        "latest_tool": signal.get("latest_tool"), "latest_command": signal.get("latest_command"),
        "latest_edit": signal.get("latest_edit"), "recent_anomaly": signal.get("anomaly"),
    }


def codex_worker_signal(
    metadata: Mapping[str, object], *, deps: WorkerActivityDeps
) -> _Row:
    signal: dict[str, object] = {
        "latest_tool": None,
        "latest_command": None,
        "latest_edit": None,
        "anomaly": None,
    }
    output_path = metadata.get("output_path")
    if isinstance(output_path, str):
        path = Path(output_path)
        if path.is_file():
            try:
                lines: Sequence[str] = deps.tail_lines(
                    path, max_lines=240, max_bytes=deps.transcript_tail_scan_bytes
                )
            except OSError:
                lines = ()
            native_id = str(metadata.get("native_id") or "")
            for raw in reversed(lines):
                for row in deps.normalize_codex_line(raw, native_id):
                    msg = _as_map(row.get("message"))
                    content = msg.get("content")
                    if not isinstance(content, list):
                        continue
                    for block in reversed(cast(Sequence[object], content)):
                        blk = _as_map(block)
                        if blk.get("type") == "tool_use" and signal["latest_tool"] is None:
                            name = blk.get("name")
                            inp = _as_map(blk.get("input"))
                            if isinstance(name, str):
                                signal["latest_tool"] = name
                            command = inp.get("command") or inp.get("cmd")
                            if isinstance(command, str) and not signal["latest_command"]:
                                signal["latest_command"] = command[:240]
                            fp = inp.get("file_path") or inp.get("path")
                            if isinstance(fp, str) and not signal["latest_edit"]:
                                signal["latest_edit"] = fp
                if signal["latest_tool"] and (
                    signal["latest_command"] or signal["latest_edit"] or signal["anomaly"]
                ):
                    break
    exit_code = metadata.get("exit_code")
    if signal["anomaly"] is None and isinstance(exit_code, int) and exit_code != 0:
        detail = ""
        stderr_path = metadata.get("stderr_path")
        if isinstance(stderr_path, str):
            try:
                detail = Path(stderr_path).read_text(errors="replace")[-500:].strip()
            except OSError:
                detail = ""
        signal["anomaly"] = {
            "kind": "exit_code",
            "title": f"Codex worker exited {exit_code}",
            "detail": detail[:240],
        }
    return signal


def codex_worker_row_from_registry(
    row: Mapping[str, object], now_epoch: int | None, *, deps: WorkerActivityDeps
) -> _Row | None:
    metadata = deps.registry_metadata(row)
    if metadata.get("kind") != "worker":
        return None
    now = now_epoch or int(deps.time_fn())
    native_id = str(row.get("native_id") or metadata.get("native_id") or "")
    if not native_id:
        return None
    _ = metadata.setdefault("native_id", native_id)
    heartbeat = coerce_int(row.get("last_heartbeat") or row.get("started_at")) or 0
    started = coerce_int(row.get("started_at")) or heartbeat or now
    pid = coerce_int(row.get("pid")) or 0
    closed_at = row.get("closed_at")
    process_alive = bool(pid and deps.process_alive(pid))
    if pid and not process_alive and not closed_at:
        _ = deps.registry_mark_closed("codex", native_id)
        closed_at = int(deps.time_fn())
    stale_seconds = max(0, now - heartbeat) if heartbeat else 0
    runtime_seconds = max(0, now - started) if started else 0
    active = bool(process_alive and not closed_at)
    stale = bool(active and stale_seconds >= 3600)
    signal = deps.codex_worker_signal(metadata)
    risk = 0
    reasons: list[str] = []
    if active:
        risk += 1
    if stale:
        risk += 4
        reasons.append("idle >60m")
    if signal.get("anomaly"):
        risk += 3
        reasons.append("recent anomaly")
    state = metadata.get("state") or row.get("state")
    if active:
        state = state or "running"
    elif metadata.get("exit_code") == 0:
        state = "idle"
    else:
        state = state or "terminated"
    return {
        "id": deps.qualified_session_id("codex", native_id), "provider": "codex",
        "native_id": native_id, "project": row.get("project") or metadata.get("project") or "",
        "working_on": metadata.get("title") or metadata.get("role") or metadata.get("prompt_preview"),
        "first_prompt": metadata.get("prompt_preview"), "started_at": started,
        "last_heartbeat": heartbeat, "stale_seconds": stale_seconds,
        "runtime_seconds": runtime_seconds, "active": active, "stale": stale,
        "stale_reason": "idle >60 minutes" if stale else None,
        "risk_score": risk, "risk_reasons": reasons, "state": state,
        "tool": metadata.get("tool"), "model": metadata.get("model"),
        "effort": metadata.get("effort"), "context_pct": None, "turn_started_at": None,
        "latest_tool": signal.get("latest_tool"), "latest_command": signal.get("latest_command"),
        "latest_edit": signal.get("latest_edit"), "recent_anomaly": signal.get("anomaly"),
    }


def codex_activity_items(
    since_min: int, limit: int, *, deps: WorkerActivityDeps
) -> list[_Row]:
    cutoff = deps.time_fn() - max(1, since_min) * 60
    items: list[_Row] = []
    for path in deps.codex_rollout_paths()[:80]:
        try:
            st = path.stat()
        except OSError:
            continue
        if st.st_mtime < cutoff:
            continue
        meta = deps.codex_rollout_meta(path)
        if not meta:
            continue
        native_id = str(meta["id"])
        project = str(meta["cwd"])
        project_name = os.path.basename(project.rstrip("/")) or project
        try:
            lines = deps.tail_lines(path, max_lines=240, max_bytes=deps.transcript_tail_scan_bytes)
        except OSError:
            continue
        for raw in reversed(lines):
            for row in deps.normalize_codex_line(raw, native_id):
                ts = deps.iso_to_epoch(row.get("timestamp")) or st.st_mtime
                if ts < cutoff:
                    continue
                msg = _as_map(row.get("message"))
                content = msg.get("content")
                if not isinstance(content, list):
                    continue
                for block in cast(Sequence[object], content):
                    blk = _as_map(block)
                    btype = blk.get("type")
                    if btype == "tool_use":
                        tool = blk.get("name") or "tool"
                        inp = _as_map(blk.get("input"))
                        details = activity_tool_details(str(tool), inp)
                        raw_details = bounded_raw_details(inp)
                        event_type = "running_tool"
                        title = f"{project_name}: {tool}"
                        if str(tool).lower() in {"apply_patch", "edit", "write", "multi_edit"}:
                            event_type = "file_edit"
                            title = f"{project_name}: edited file"
                        digest = hashlib.sha256((str(tool) + raw_details).encode()).hexdigest()[:8]
                        items.append({
                            "id": f"codex-tool-{row.get('uuid')}-{digest}",
                            "provider": "codex",
                            "type": event_type,
                            "severity": "info",
                            "timestamp": int(ts),
                            "session_id": deps.qualified_session_id("codex", native_id),
                            "project": project,
                            "title": title,
                            "subtitle": activity_tool_summary(str(tool), inp),
                            "details": details,
                            "raw_details": raw_details,
                            "state": None,
                            "tool": tool,
                            "context_pct": None,
                            "entry_id": row.get("uuid"),
                        })
                    elif btype == "tool_result":
                        body = blk.get("content")
                        if isinstance(body, str) and (
                            "error" in body.lower() or "traceback" in body.lower()
                        ):
                            summary = (
                                first_nonempty_line(body)
                                or "Diagnostic output captured from Codex."
                            )
                            items.append({
                                "id": f"codex-diagnostic-{row.get('uuid')}",
                                "provider": "codex",
                                "type": "diagnostic",
                                "severity": "info",
                                "timestamp": int(ts),
                                "session_id": deps.qualified_session_id("codex", native_id),
                                "project": project,
                                "title": f"{project_name}: diagnostic tool output",
                                "subtitle": summary,
                                "details": {"Output": summary},
                                "raw_details": body[:4000] + ("\n..." if len(body) > 4000 else ""),
                                "state": None,
                                "tool": None,
                                "context_pct": None,
                                "entry_id": row.get("uuid"),
                            })
            if len(items) >= limit:
                break
        if len(items) >= limit:
            break
    return items[:limit]


def terminal_source_diagnostic_event(
    provider: str,
    rows: Sequence[Mapping[str, object]],
    now_epoch: int,
    *,
    terminal_surface_source: Callable[[str], Mapping[str, object]],
) -> _Row | None:
    if not rows:
        return None
    sources: dict[str, int] = {}
    unavailable = 0
    surface_count = 0
    control_count = 0
    needs_input = 0
    for row in rows:
        raw_caps = row.get("capabilities")
        caps = (
            {str(c) for c in cast(Sequence[object], raw_caps)}
            if isinstance(raw_caps, Sequence) and not isinstance(raw_caps, (str, bytes))
            else set[str]()
        )
        has_surface = "terminal_surface" in caps
        has_control = "terminal_control" in caps
        surface_count += 1 if has_surface else 0
        control_count += 1 if has_control else 0
        attn = _as_map(row.get("terminal_attention"))
        if attn.get("needs_input"):
            needs_input += 1
        source = "unavailable"
        if provider == "codex":
            source_info = terminal_surface_source(str(row.get("id") or ""))
            source = str(source_info.get("source") or "unavailable")
        elif has_surface:
            source = "terminal_app_contents"
        sources[source] = sources.get(source, 0) + 1
        if source == "unavailable":
            unavailable += 1
    provider_label = "Codex" if provider == "codex" else "Claude"
    details = {
        "Live sessions": str(len(rows)),
        "Terminal surface": str(surface_count),
        "Terminal control": str(control_count),
        "Broker VT": str(sources.get("broker_vt", 0)),
        "Terminal.app": str(sources.get("terminal_app_contents", 0)),
        "Unavailable": str(unavailable),
        "Needs input": str(needs_input),
        "Raw screen rows": "Not included",
    }
    raw_details = {
        "provider": provider,
        "live_sessions": len(rows),
        "terminal_surface": surface_count,
        "terminal_control": control_count,
        "needs_input": needs_input,
        "sources": sources,
        "screen_rows_included": False,
    }
    return {
        "id": f"terminal-source-{provider}",
        "provider": provider,
        "type": "diagnostic",
        "severity": "warning" if unavailable and surface_count == 0 else "info",
        "timestamp": now_epoch,
        "session_id": f"{provider}:terminal-source-diagnostics",
        "project": "Pairling terminal diagnostics",
        "title": f"Terminal source diagnostics: {provider_label}",
        "subtitle": (
            f"{surface_count}/{len(rows)} live sessions expose terminal surface; "
            f"{control_count}/{len(rows)} expose safe controls."
        ),
        "details": details,
        "raw_details": bounded_raw_details(raw_details),
        "state": None,
        "tool": None,
        "context_pct": None,
        "entry_id": None,
    }
