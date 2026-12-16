"""Typed /pickers/permissions, /pickers/hooks, /pickers/memory, and /pickers/mcp routes."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import unquote

import picker_routes as _picker_routes

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_MCP_SERVER_NAME_RE = re.compile(r"[A-Za-z0-9._:@/-]+")


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class PickerAdminDeps:
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    send_unknown_provider: Callable[[str], None]
    send_unsupported_provider: Callable[..., None]
    get_command: Callable[[], str]
    read_json_object: Callable[[], Mapping[str, object]]
    read_settings_json: Callable[[], _Row]
    write_settings_json: Callable[[Mapping[str, object]], None]
    sync_memory_index: Callable[[Path], None]
    find_claude_bin: Callable[[], str | None]
    picker_checked_method_and_provider: Callable[
        [_Query, str, frozenset[str], str], tuple[str, str] | None
    ]
    valid_provider_filter: Callable[..., bool]
    encode_project_dir: Callable[[str], str]
    mcp_list_cache_lock: AbstractContextManager[object]
    mcp_list_cache: MutableMapping[str, tuple[float, list[Mapping[str, object]]]]
    get_managed_session_manager: Callable[[], object | None]
    home: Path
    time_fn: Callable[[], float]


def handle_pickers_permissions(q: _Query, *, deps: PickerAdminDeps) -> None:
    checked = deps.picker_checked_method_and_provider(
        q, "Permissions", frozenset({"GET", "POST"}), "GET or POST required"
    )
    if checked is None:
        return
    method, provider = checked
    if method == "POST":
        try:
            payload = deps.read_json_object()
        except Exception as exc:  # allow-swallow: malformed JSON body returns 400
            deps.reply_error(400, "bad_request", str(exc))
            return
        result = _picker_routes.apply_permissions_update(deps.read_settings_json(), payload)
        if result.error_message is not None or result.updated_settings is None:
            deps.reply_error(400, "bad_request", result.error_message or "invalid permissions")
            return
        try:
            deps.write_settings_json(result.updated_settings)
        except OSError as exc:
            deps.reply_error(500, "settings_write_failed", str(exc))
            return
    settings = deps.read_settings_json()
    permissions = _as_map(settings.get("permissions"))
    deps.send_json({
        "ok": True,
        "provider": provider,
        "permissions": {
            "allow": permissions.get("allow") or [],
            "deny": permissions.get("deny") or [],
            "ask": permissions.get("ask") or [],
            "additionalDirectories": permissions.get("additionalDirectories") or [],
            "defaultMode": permissions.get("defaultMode") or "default",
            "effortLevel": settings.get("effortLevel") or "medium",
        },
    })


def handle_pickers_hooks(q: _Query, *, deps: PickerAdminDeps) -> None:
    checked = deps.picker_checked_method_and_provider(
        q, "Hooks", frozenset({"GET", "POST"}), "GET or POST required"
    )
    if checked is None:
        return
    method, provider = checked
    if method == "POST":
        try:
            payload = deps.read_json_object()
        except Exception as exc:  # allow-swallow: malformed JSON body returns 400
            deps.reply_error(400, "bad_request", str(exc))
            return
        sanitized = _picker_routes.sanitize_hooks_payload(payload.get("hooks"))
        if sanitized is None:
            deps.reply_error(400, "bad_request", "hooks must be an object")
            return
        settings = deps.read_settings_json()
        settings["hooks"] = sanitized
        try:
            deps.write_settings_json(settings)
        except OSError as exc:
            deps.reply_error(500, "settings_write_failed", str(exc))
            return
    settings = deps.read_settings_json()
    deps.send_json({"ok": True, "provider": provider, "hooks": settings.get("hooks") or {}})


def handle_pickers_memory(q: _Query, *, deps: PickerAdminDeps) -> None:
    checked = deps.picker_checked_method_and_provider(
        q, "Memory", frozenset({"GET", "POST"}), "GET or POST required"
    )
    if checked is None:
        return
    method, provider = checked
    cwd_vals = q.get("cwd", [""])
    cwd = cwd_vals[0] if cwd_vals else ""
    if not cwd:
        deps.send_error(400, "cwd required")
        return
    mem_dir = deps.home / ".claude" / "projects" / deps.encode_project_dir(cwd) / "memory"
    if method == "POST":
        try:
            payload = deps.read_json_object()
        except Exception as exc:  # allow-swallow: malformed JSON body returns 400
            deps.reply_error(400, "bad_request", str(exc))
            return
        name = _text(payload.get("name"))
        if not name:
            deps.reply_error(400, "bad_request", "name is required")
            return
        description = _text(payload.get("description"))
        mem_type = _picker_routes.normalize_memory_type(payload.get("type"))
        content = str(payload.get("content") or "")
        filename = _picker_routes.resolve_new_memory_filename(
            _text(payload.get("filename")), name=name, mem_type=mem_type
        )
        if not _picker_routes.is_valid_memory_filename(filename):
            deps.reply_error(400, "bad_filename", "invalid filename")
            return
        full_text = _picker_routes.build_memory_document(
            filename, name=name, description=description, mem_type=mem_type, content=content
        )
        try:
            _picker_routes.atomic_write_text(mem_dir, filename, full_text)
            if filename != "MEMORY.md":
                deps.sync_memory_index(mem_dir)
        except OSError as exc:
            deps.reply_error(500, "memory_write_failed", str(exc))
            return
        deps.send_json(
            {
                "ok": True,
                "provider": provider,
                "filename": filename,
                "name": name,
                "description": description,
                "type": mem_type,
                "content": content,
            },
            status=201,
        )
        return
    deps.send_json({
        "ok": True,
        "provider": provider,
        "entries": _picker_routes.list_memory_entries(mem_dir),
    })


def handle_pickers_memory_one(q: _Query, filename: str, *, deps: PickerAdminDeps) -> None:
    checked = deps.picker_checked_method_and_provider(
        q, "Memory", frozenset({"GET", "POST", "DELETE"}), "GET, POST, or DELETE required"
    )
    if checked is None:
        return
    method, provider = checked
    cwd_vals = q.get("cwd", [""])
    cwd = cwd_vals[0] if cwd_vals else ""
    if not cwd:
        deps.send_error(400, "cwd required")
        return
    filename = unquote(filename).strip("/")
    if not _picker_routes.is_valid_memory_filename(filename):
        deps.send_error(400, "invalid filename")
        return
    mem_dir = deps.home / ".claude" / "projects" / deps.encode_project_dir(cwd) / "memory"
    target = mem_dir / filename

    if method == "DELETE":
        if filename == "MEMORY.md":
            deps.reply_error(
                400, "cannot_delete_index", "MEMORY.md cannot be deleted; edit it instead."
            )
            return
        if not target.exists():
            deps.send_error(404, "no such entry")
            return
        try:
            target.unlink()
            deps.sync_memory_index(mem_dir)
        except OSError as exc:
            deps.reply_error(500, "memory_delete_failed", str(exc))
            return
        deps.send_json({"ok": True, "provider": provider, "filename": filename, "deleted": True})
        return

    if method == "POST":
        try:
            payload = deps.read_json_object()
        except Exception as exc:  # allow-swallow: malformed JSON body returns 400
            deps.reply_error(400, "bad_request", str(exc))
            return
        name = _text(payload.get("name") or target.stem)
        description = _text(payload.get("description"))
        mem_type = _picker_routes.normalize_memory_type(payload.get("type"))
        content = str(payload.get("content") or "")
        full_text = _picker_routes.build_memory_document(
            filename, name=name, description=description, mem_type=mem_type, content=content
        )
        try:
            _picker_routes.atomic_write_text(mem_dir, filename, full_text)
            if filename != "MEMORY.md":
                deps.sync_memory_index(mem_dir)
        except OSError as exc:
            deps.reply_error(500, "memory_write_failed", str(exc))
            return
        deps.send_json({
            "ok": True,
            "provider": provider,
            "filename": filename,
            "name": "MEMORY.md (Index)" if filename == "MEMORY.md" else name,
            "description": description,
            "type": "reference" if filename == "MEMORY.md" else mem_type,
            "content": content,
        })
        return

    if not target.exists():
        deps.send_error(404, "no such entry")
        return
    try:
        detail = _picker_routes.read_memory_entry(target, filename)
    except OSError as exc:
        deps.send_error(500, f"read failed: {exc}")
        return
    deps.send_json({"ok": True, "provider": provider, **detail})


def handle_pickers_mcp(q: _Query, *, deps: PickerAdminDeps) -> None:
    prov_vals = q.get("provider", [""])
    provider = (prov_vals[0] if prov_vals else "").strip().lower()
    if not provider:
        deps.reply_error(400, "mcp_provider_required", "MCP diagnostics require an exact provider.")
        return
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    if provider != "claude":
        deps.send_unsupported_provider(provider, "mcp_read", status=501)
        return
    claude_bin = deps.find_claude_bin()
    if claude_bin is None:
        deps.reply_error(
            503,
            "mcp_diagnostics_unavailable",
            "Claude MCP diagnostics are unavailable because the Claude CLI was not found.",
            error_fields={"provider": provider, "reason": "provider_binary_missing"},
        )
        return
    ref_vals = q.get("refresh", ["0"])
    force_refresh = (ref_vals[0] if ref_vals else "0") in {"1", "true", "yes"}
    now = deps.time_fn()
    if not force_refresh:
        with deps.mcp_list_cache_lock:
            cached = deps.mcp_list_cache.get(provider)
            if cached and now - cached[0] < 15.0:
                deps.send_json({
                    "ok": True,
                    "provider": provider,
                    "servers": list(cached[1]),
                    "cached": True,
                })
                return
    try:
        proc = subprocess.run(
            [claude_bin, "mcp", "list"], capture_output=True, text=True, timeout=8, check=False
        )
    except subprocess.TimeoutExpired:
        deps.reply_error(
            504,
            "mcp_diagnostics_timeout",
            "Claude MCP diagnostics did not finish in time.",
            error_fields={"provider": provider},
        )
        return
    except (OSError, subprocess.SubprocessError) as exc:
        deps.reply_error(
            503,
            "mcp_diagnostics_unavailable",
            "Claude MCP diagnostics could not be started.",
            error_fields={"provider": provider, "reason": type(exc).__name__},
        )
        return
    if proc.returncode != 0:
        deps.reply_error(
            502,
            "mcp_diagnostics_failed",
            f"Claude MCP diagnostics exited with status {proc.returncode}.",
            error_fields={"provider": provider, "returncode": proc.returncode},
        )
        return
    servers, unparsed_lines = _picker_routes.parse_claude_mcp_list(proc.stdout)
    if unparsed_lines:
        deps.reply_error(
            502,
            "mcp_diagnostics_parse_failed",
            "Claude MCP diagnostics returned an unsupported output format.",
            error_fields={"provider": provider, "unparsed_lines": unparsed_lines},
        )
        return
    server_list: list[Mapping[str, object]] = list(servers)
    with deps.mcp_list_cache_lock:
        deps.mcp_list_cache[provider] = (deps.time_fn(), server_list)
    deps.send_json({"ok": True, "provider": provider, "servers": servers})


def handle_pickers_mcp_restart(q: _Query, server_name: str, *, deps: PickerAdminDeps) -> None:
    if deps.get_command().upper() != "POST":
        deps.send_error(405, "POST required")
        return
    prov_vals = q.get("provider", ["claude"])
    provider = (prov_vals[0] if prov_vals else "claude").strip().lower() or "claude"
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    if provider != "claude":
        deps.send_unsupported_provider(provider, "mcp_restart", status=501)
        return
    name = _text(server_name)
    if not name or len(name) > 120 or not _MCP_SERVER_NAME_RE.fullmatch(name):
        deps.reply_error(400, "bad_server_name", "Invalid MCP server name.")
        return
    claude_bin = deps.find_claude_bin()
    if claude_bin is None:
        deps.reply_error(503, "mcp_restart_unavailable", "Claude CLI was not found.")
        return
    with deps.mcp_list_cache_lock:
        _ = deps.mcp_list_cache.pop(provider, None)

    reconnected_sessions = 0
    managed_mgr = deps.get_managed_session_manager()
    if managed_mgr is not None:
        with suppress(Exception):
            raw_sessions = getattr(managed_mgr, "_sessions", _EMPTY_MAP)
            if isinstance(raw_sessions, Mapping):
                for sid, session in list(cast(Mapping[object, object], raw_sessions).items()):
                    if str(sid).startswith("claude:"):
                        reconnect = getattr(session, "reconnect_mcp_server", None)
                        if callable(reconnect):
                            with suppress(Exception):
                                _ = reconnect(name)
                                reconnected_sessions += 1

    try:
        probe = subprocess.run(
            [claude_bin, "mcp", "get", name], capture_output=True, text=True, timeout=8, check=False
        )
        detail = (probe.stdout or probe.stderr or "").strip()
        if probe.returncode != 0:
            deps.reply_error(
                404 if "not found" in detail.lower() else 502,
                "mcp_server_not_found",
                detail[:240] or f"MCP server '{name}' could not be restarted.",
            )
            return
    except subprocess.TimeoutExpired:
        deps.reply_error(504, "mcp_restart_timeout", f"Timed out restarting MCP server '{name}'.")
        return
    except (OSError, subprocess.SubprocessError) as exc:
        deps.reply_error(503, "mcp_restart_failed", str(exc))
        return

    suffix = "s" if reconnected_sessions != 1 else ""
    status_text = (
        "Refreshed"
        if reconnected_sessions == 0
        else f"Reconnected ({reconnected_sessions} session{suffix})"
    )
    deps.send_json({
        "ok": True,
        "provider": provider,
        "name": name,
        "reconnected_sessions": reconnected_sessions,
        "status_text": status_text,
    })
