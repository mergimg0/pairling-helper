"""Local workstation station snapshot, live event stream, and Mac app control handlers.

All routes here are strictly served on the owner-only AF_UNIX `control.sock`
and never exposed over TCP or Tailnet. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import mimetypes
import os
import stat
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import sse_stream as _sse_stream
from daemon_types import SseDataFrame

_MAX_STATION_SESSIONS = 30
_MAX_STATION_APPROVALS = 40
_MAX_STATION_RECENT_PAIRDROP = 8
_MAX_STATION_AUDIT_EVENTS = 30
_MAX_STATION_SAFETY_EVENTS = 30
_MAX_IMPORT_PATHS = 20
_LOCAL_EVENTS_HEARTBEAT_SECONDS = 12.0


def _text(value: object) -> str:
    return str(value or "").strip()


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        iv = int(value)
        return iv if iv > 0 else None
    if isinstance(value, str):
        with suppress(ValueError):
            iv = int(value.strip())
            return iv if iv > 0 else None
    return None


def _float_or_none(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value.strip())
    return None


class _DeviceRegistryLike(Protocol):
    def rename_device(self, device_id: str, display_name: str) -> dict[str, object] | None: ...
    def list_recent_audit_events(self, *, limit: int = ...) -> list[dict[str, object]]: ...


class _SafetyMonitorLike(Protocol):
    def events(self, *, since: str = ..., limit: int = ...) -> list[dict[str, object]]: ...


class _KeepAwakeLike(Protocol):
    def status(self) -> dict[str, object]: ...


class _PairDropStoreLike(Protocol):
    @property
    def root(self) -> Path: ...
    def list_files_page(self, *, limit: int = ..., cursor: str | None = ...) -> dict[str, object]: ...
    def import_local_file(
        self,
        path: Path,
        *,
        filename: str,
        content_type: str,
        source_device_id: str,
        source_install_id: str,
        source_route: str,
    ) -> dict[str, object]: ...


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float = ...) -> Mapping[str, object] | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe(self, topic: str, *, max_queue: int = ...) -> _SubscriptionLike: ...


class _AutomationClientLike(Protocol):
    def manage_screen_session(
        self,
        *,
        action: str,
        device_id: str,
        install_id: str,
        session_id: str | None = ...,
        timeout_ms: int | None = ...,
    ) -> dict[str, object]: ...


class _HandlerLike(Protocol):
    wfile: object
    def _read_json_object(self) -> dict[str, object]: ...
    def _send_json(self, payload: Mapping[str, object], status: int = ...) -> None: ...
    def send_response(self, code: int) -> None: ...
    def send_header(self, keyword: str, value: str) -> None: ...
    def end_headers(self) -> None: ...


@dataclass(frozen=True, slots=True)
class LocalStationDeps:
    app_support_root: Path
    install_id: str
    device_registry: _DeviceRegistryLike | None
    safety_monitor: _SafetyMonitorLike | None
    keep_awake: _KeepAwakeLike | None
    session_event_hub: _EventHubLike | None
    session_catalog_topic: str
    collect_live_sessions: Callable[[], Sequence[Mapping[str, object]]]
    pending_approvals_open: Callable[[], Sequence[Mapping[str, object]]]
    provider_summary_rows: Callable[[], Sequence[Mapping[str, object]]]
    get_pairdrop_store: Callable[[], _PairDropStoreLike | None]
    automation_client: Callable[[], _AutomationClientLike | None]
    publish_local_event: Callable[[str, Mapping[str, object]], None]
    shutdown_event: threading.Event | None
    time_now: Callable[[], float]


def _normalize_session_row(row: Mapping[str, object], approval_session_keys: set[str]) -> dict[str, object]:
    provider = _text(row.get("provider")) or "claude"
    session_id = _text(row.get("session_id") or row.get("id") or row.get("native_id"))
    native_id = _text(row.get("native_id")) or session_id
    raw_project = _text(row.get("project") or row.get("project_name"))
    cwd = _text(row.get("cwd") or row.get("project_path"))
    if raw_project.startswith("/"):
        if not cwd:
            cwd = raw_project
        project = _text(row.get("terminal_title")) or Path(raw_project).name or raw_project
    else:
        project = raw_project or _text(row.get("terminal_title"))
    if not project and cwd:
        project = Path(cwd).name or cwd
    title = _text(
        row.get("title")
        or row.get("working_on")
        or row.get("turn_detail")
        or row.get("first_prompt")
        or row.get("last_reply_preview")
        or row.get("summary")
    )
    if len(title) > 140:
        title = title[:137] + "..."
    state = _text(row.get("state") or row.get("lifecycle_state") or row.get("status") or "idle").lower()
    if state in {"running_turn", "thinking", "working"}:
        state = "running"
    tty = _text(row.get("tty") or row.get("terminal_tty"))
    pid = _int_or_none(row.get("pid") or row.get("claude_pid"))
    terminal_app = _text(row.get("terminal_app") or row.get("host_app"))
    updated_at = _float_or_none(row.get("updated_at") or row.get("last_heartbeat") or row.get("mtime"))
    started_at = _float_or_none(row.get("started_at") or row.get("created_at"))
    active_viewers = _int_or_none(row.get("active_viewers")) or 0
    waiting = (
        session_id in approval_session_keys
        or native_id in approval_session_keys
        or f"{provider}:{native_id}" in approval_session_keys
        or state in {"waiting", "needs_input", "needs_approval", "attention"}
    )
    return {
        "session_id": session_id,
        "native_id": native_id,
        "provider": provider,
        "project": project or "Workspace",
        "title": title,
        "state": state,
        "tty": tty or None,
        "pid": pid,
        "terminal_app": terminal_app or None,
        "cwd": cwd or None,
        "started_at": started_at,
        "updated_at": updated_at,
        "waiting_for_approval": waiting,
        "active_viewers": active_viewers,
    }


def _normalize_approval_row(
    row: Mapping[str, object],
    session_index: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    provider = _text(row.get("provider")) or "claude"
    session_id = _text(row.get("session_id"))
    native_id = _text(row.get("native_id"))
    matched = (
        session_index.get(session_id)
        or session_index.get(native_id)
        or session_index.get(f"{provider}:{native_id}")
        or {}
    )
    tty = _text(row.get("terminal_tty")) or _text(matched.get("tty"))
    pid = _int_or_none(matched.get("pid"))
    project = _text(matched.get("project")) or "Workspace"
    cwd = _text(matched.get("cwd"))
    terminal_app = _text(matched.get("terminal_app"))
    command_preview = _text(row.get("command_preview"))
    if not command_preview:
        raw_input = _text(row.get("tool_input_json"))
        if raw_input:
            with suppress(Exception):
                parsed = json.loads(raw_input)
                if isinstance(parsed, dict):
                    for key in ("command", "cmd", "file_path", "path", "description", "pattern", "url"):
                        val = _text(parsed.get(key))
                        if val:
                            command_preview = val[:280]
                            break
    return {
        "request_nonce": _text(row.get("request_nonce")),
        "provider": provider,
        "session_id": session_id,
        "native_id": native_id,
        "broker_id": _text(row.get("broker_id")) or None,
        "terminal_tty": tty or None,
        "pid": pid,
        "terminal_app": terminal_app or None,
        "project": project,
        "cwd": cwd or None,
        "tool_name": _text(row.get("tool_name")) or "Tool",
        "command_preview": command_preview[:280],
        "permission_mode": _text(row.get("permission_mode")) or None,
        "state": _text(row.get("state")) or "pending",
        "created_at": _float_or_none(row.get("created_at")),
    }


def _read_screen_stream_status(app_support_root: Path, now_ts: float) -> dict[str, object]:
    status_path = app_support_root / "screen-stream" / "status.json"
    default_payload: dict[str, object] = {
        "active": False,
        "client_name": None,
        "is_controlling": False,
        "started_at": None,
        "updated_at": None,
    }
    try:
        raw = status_path.read_text(encoding="utf-8")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return default_payload
        active = bool(obj.get("active"))
        updated_at = _float_or_none(obj.get("updated_at"))
        # Ignore stale crash leftovers older than 6 hours if PID is no longer alive.
        helper_pid = _int_or_none(obj.get("pid"))
        if active and helper_pid is not None:
            try:
                os.kill(helper_pid, 0)
            except OSError:
                return default_payload
        if active and updated_at is not None and (now_ts - updated_at) > 6 * 3600:
            return default_payload
        return {
            "active": active,
            "client_name": _text(obj.get("client_name")) or ("Paired iPhone" if active else None),
            "is_controlling": bool(obj.get("is_controlling")) if active else False,
            "started_at": _float_or_none(obj.get("started_at")) if active else None,
            "updated_at": updated_at,
        }
    except Exception:
        return default_payload


def _pairdrop_summary(deps: LocalStationDeps) -> dict[str, object]:
    try:
        store = deps.get_pairdrop_store()
    except Exception:
        store = None
    if store is None:
        return {"available": False, "root_path": "", "file_count": 0, "recent_files": []}
    try:
        page = store.list_files_page(limit=50)
        raw_files = page.get("files") if isinstance(page, dict) else []
        files_list = list(raw_files) if isinstance(raw_files, Sequence) else []
        non_folders = [f for f in files_list if isinstance(f, Mapping) and _text(f.get("kind")) != "folder"]
        recent: list[dict[str, object]] = []
        for item in non_folders[:_MAX_STATION_RECENT_PAIRDROP]:
            recent.append(
                {
                    "id": _text(item.get("id")),
                    "display_name": _text(item.get("display_name")),
                    "content_type": _text(item.get("content_type")),
                    "byte_size": int(item.get("byte_size") or 0) if not isinstance(item.get("byte_size"), bool) else 0,
                    "created_at": _float_or_none(item.get("created_at")),
                }
            )
        return {
            "available": True,
            "root_path": str(store.root),
            "file_count": len(non_folders),
            "has_more": bool(page.get("has_more")) if isinstance(page, dict) else False,
            "recent_files": recent,
        }
    except Exception:
        return {"available": False, "root_path": "", "file_count": 0, "recent_files": []}


def handle_local_station(deps: LocalStationDeps, handler: _HandlerLike, _q: Mapping[str, list[str]]) -> None:
    """Return live workstation sessions, open approvals, providers, power, PairDrop, and audit state."""
    now_ts = deps.time_now()
    raw_approvals: list[Mapping[str, object]] = []
    with suppress(Exception):
        raw_approvals = list(deps.pending_approvals_open())[:_MAX_STATION_APPROVALS]

    approval_keys: set[str] = set()
    for row in raw_approvals:
        sid = _text(row.get("session_id"))
        nid = _text(row.get("native_id"))
        prov = _text(row.get("provider"))
        if sid:
            approval_keys.add(sid)
        if nid:
            approval_keys.add(nid)
            if prov:
                approval_keys.add(f"{prov}:{nid}")

    raw_sessions: list[Mapping[str, object]] = []
    with suppress(Exception):
        raw_sessions = list(deps.collect_live_sessions())[:_MAX_STATION_SESSIONS]

    sessions: list[dict[str, object]] = []
    session_index: dict[str, dict[str, object]] = {}
    for row in raw_sessions:
        normalized = _normalize_session_row(row, approval_keys)
        sessions.append(normalized)
        sid = _text(normalized.get("session_id"))
        nid = _text(normalized.get("native_id"))
        prov = _text(normalized.get("provider"))
        if sid:
            session_index[sid] = normalized
        if nid:
            session_index[nid] = normalized
            if prov:
                session_index[f"{prov}:{nid}"] = normalized

    pending_approvals = [
        _normalize_approval_row(row, session_index)
        for row in raw_approvals
        if _text(row.get("request_nonce"))
    ]

    providers: list[dict[str, object]] = []
    with suppress(Exception):
        for p in deps.provider_summary_rows():
            providers.append(dict(p))

    keep_awake_payload: dict[str, object] = {
        "enabled": False,
        "active": False,
        "reasons": {},
        "since": None,
        "caffeinate_pid": None,
        "linger_seconds": None,
    }
    if deps.keep_awake is not None:
        with suppress(Exception):
            status = deps.keep_awake.status()
            keep_awake_payload = {
                "enabled": bool(status.get("enabled")),
                "active": bool(status.get("active")),
                "reasons": dict(cast(Mapping[str, object], status.get("reasons") or {})),
                "since": _float_or_none(status.get("since")),
                "caffeinate_pid": _int_or_none(status.get("caffeinate_pid")),
                "linger_seconds": _float_or_none(status.get("linger_seconds")),
            }

    screen_stream = _read_screen_stream_status(deps.app_support_root, now_ts)
    pairdrop = _pairdrop_summary(deps)

    audit_events: list[dict[str, object]] = []
    if deps.device_registry is not None:
        with suppress(Exception):
            audit_events = deps.device_registry.list_recent_audit_events(limit=_MAX_STATION_AUDIT_EVENTS)

    safety_events: list[dict[str, object]] = []
    if deps.safety_monitor is not None:
        with suppress(Exception):
            safety_events = list(deps.safety_monitor.events(limit=_MAX_STATION_SAFETY_EVENTS))

    handler._send_json(
        {
            "ok": True,
            "sessions": sessions,
            "pending_approvals": pending_approvals,
            "providers": providers,
            "keep_awake": keep_awake_payload,
            "screen_stream": screen_stream,
            "pairdrop": pairdrop,
            "audit_events": audit_events,
            "safety_events": safety_events,
            "ts": now_ts,
        }
    )


def handle_local_events(deps: LocalStationDeps, handler: _HandlerLike, _q: Mapping[str, list[str]]) -> None:
    """Stream lightweight SSE invalidation ticks on `control.sock` so the Mac app stays real-time."""
    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))

    wfile = handler.wfile
    write_fn = getattr(wfile, "write", None)
    flush_fn = getattr(wfile, "flush", None)
    if not callable(write_fn) or not callable(flush_fn):
        return

    def emit(event_name: str, payload: Mapping[str, object]) -> bool:
        frame = _sse_stream.encode_sse_frame(
            SseDataFrame(
                event=event_name,
                payload_json=json.dumps(payload, separators=(",", ":")),
            )
        )
        try:
            write_fn(frame)
            flush_fn()
            return True
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            return False

    if not emit("ready", {"ok": True, "ts": deps.time_now()}):
        return

    hub = deps.session_event_hub
    if hub is None:
        while deps.shutdown_event is None or not deps.shutdown_event.is_set():
            time.sleep(_LOCAL_EVENTS_HEARTBEAT_SECONDS)
            if not emit("heartbeat", {"ts": deps.time_now()}):
                return
        return

    sub = hub.subscribe(deps.session_catalog_topic, max_queue=64)
    try:
        while deps.shutdown_event is None or not deps.shutdown_event.is_set():
            ev = sub.get(timeout=_LOCAL_EVENTS_HEARTBEAT_SECONDS)
            if deps.shutdown_event is not None and deps.shutdown_event.is_set():
                return
            if ev is None:
                if not emit("heartbeat", {"ts": deps.time_now()}):
                    return
                continue
            event_type = _text(ev.get("type")) if isinstance(ev, Mapping) else "changed"
            if not emit("tick", {"type": event_type or "changed", "ts": deps.time_now()}):
                return
    finally:
        with suppress(Exception):
            sub.close()


def handle_local_devices_rename(
    deps: LocalStationDeps,
    handler: _HandlerLike,
    _q: Mapping[str, list[str]],
) -> None:
    if deps.device_registry is None:
        handler._send_json(
            {"ok": False, "error": {"code": "auth_unavailable", "message": "Device registry is unavailable."}},
            status=503,
        )
        return
    try:
        payload = handler._read_json_object()
    except ValueError as exc:
        handler._send_json({"ok": False, "error": {"code": "bad_request", "message": str(exc)}}, status=400)
        return
    device_id = _text(payload.get("device_id"))
    display_name = " ".join(_text(payload.get("display_name")).split())
    if not device_id or not display_name:
        handler._send_json(
            {
                "ok": False,
                "error": {"code": "bad_request", "message": "device_id and display_name are required."},
            },
            status=400,
        )
        return
    updated = deps.device_registry.rename_device(device_id, display_name)
    if updated is None:
        handler._send_json(
            {"ok": False, "error": {"code": "device_not_found", "message": "Active paired device not found."}},
            status=404,
        )
        return
    deps.publish_local_event(
        deps.session_catalog_topic,
        {"type": "device_renamed", "device_id": device_id},
    )
    handler._send_json({"ok": True, "device": updated})


def handle_local_pairdrop_import(
    deps: LocalStationDeps,
    handler: _HandlerLike,
    _q: Mapping[str, list[str]],
) -> None:
    try:
        payload = handler._read_json_object()
    except ValueError as exc:
        handler._send_json({"ok": False, "error": {"code": "bad_request", "message": str(exc)}}, status=400)
        return

    raw_paths: list[str] = []
    if isinstance(payload.get("paths"), list):
        raw_paths = [_text(p) for p in cast(list[object], payload["paths"]) if _text(p)]
    elif _text(payload.get("path")):
        raw_paths = [_text(payload.get("path"))]

    if not raw_paths:
        handler._send_json(
            {"ok": False, "error": {"code": "bad_request", "message": "At least one file path is required."}},
            status=400,
        )
        return
    if len(raw_paths) > _MAX_IMPORT_PATHS:
        handler._send_json(
            {
                "ok": False,
                "error": {
                    "code": "too_many_files",
                    "message": f"Drop at most {_MAX_IMPORT_PATHS} files at once.",
                },
            },
            status=400,
        )
        return

    store = deps.get_pairdrop_store()
    if store is None:
        handler._send_json(
            {"ok": False, "error": {"code": "pairdrop_unavailable", "message": "PairDrop vault is unavailable."}},
            status=503,
        )
        return

    imported: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []
    for raw in raw_paths:
        candidate = Path(raw).expanduser()
        try:
            st = os.lstat(candidate)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                errors.append({"path": raw, "message": "PairDrop accepts regular files only."})
                continue
            if st.st_size <= 0:
                errors.append({"path": raw, "message": "Empty files cannot be added to PairDrop."})
                continue
            content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            result = store.import_local_file(
                candidate,
                filename=candidate.name,
                content_type=content_type,
                source_device_id="pairling-mac-app",
                source_install_id=deps.install_id or "local-mac",
                source_route="pairling-mac-app",
            )
            file_obj = cast(Mapping[str, object], result.get("file") or {})
            imported.append(
                {
                    "id": _text(file_obj.get("id")),
                    "display_name": _text(file_obj.get("display_name")),
                    "content_type": _text(file_obj.get("content_type")),
                    "byte_size": int(file_obj.get("byte_size") or 0)
                    if not isinstance(file_obj.get("byte_size"), bool)
                    else 0,
                    "created_at": _float_or_none(file_obj.get("created_at")),
                }
            )
        except Exception as exc:
            errors.append({"path": raw, "message": str(exc)})

    if not imported and errors:
        handler._send_json(
            {"ok": False, "error": {"code": "import_failed", "message": errors[0]["message"]}, "errors": errors},
            status=400,
        )
        return

    deps.publish_local_event(
        deps.session_catalog_topic,
        {"type": "pairdrop_imported", "count": len(imported)},
    )
    handler._send_json({"ok": True, "files": imported, "errors": errors})


def handle_local_screen_stream_stop(
    deps: LocalStationDeps,
    handler: _HandlerLike,
    _q: Mapping[str, list[str]],
) -> None:
    stopped = False
    client = deps.automation_client()
    if client is not None:
        with suppress(Exception):
            client.manage_screen_session(
                action="stop",
                device_id="",
                install_id=deps.install_id or "local",
                session_id=None,
                timeout_ms=2_500,
            )
            stopped = True

    status_path = deps.app_support_root / "screen-stream" / "status.json"
    with suppress(Exception):
        if status_path.exists():
            status_path.write_text(
                json.dumps(
                    {
                        "active": False,
                        "client_name": None,
                        "is_controlling": False,
                        "updated_at": deps.time_now(),
                    },
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            stopped = True

    deps.publish_local_event(
        deps.session_catalog_topic,
        {"type": "screen_stream_changed", "active": False},
    )
    handler._send_json({"ok": True, "stopped": stopped})
