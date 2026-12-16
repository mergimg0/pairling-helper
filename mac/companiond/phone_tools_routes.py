"""Local PairDrop MCP tool dispatcher and Phone Tools queue/availability/activity routes."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

from http_router import error_payload

LOCAL_PAIRDROP_MCP_TOOLS = frozenset({
    "publish_to_pairdrop",
    "list_pairdrop",
    "read_from_pairdrop",
})
_PROVIDER_TOKEN_RE = re.compile(r"[a-z0-9_-]{1,48}")
_SESSION_IDENTITY_RE = re.compile(r"[A-Za-z0-9._:-]{1,160}")
_PAIRLING_TOOLS_BAD_REQUEST_CODES = frozenset({
    "bad_request", "invalid_tool", "invalid_strategy", "missing_input",
})


def _text(value: object) -> str:
    return str(value or "").strip()


class _PairDropStoreLike(Protocol):
    def publish_file(self, candidate: Path, **kwargs: object) -> Mapping[str, object]: ...
    def list_files_page(self, **kwargs: object) -> Mapping[str, object]: ...
    def read_for_mcp(
        self, file_id: str, *, export_to_workspace: bool, workspace_root: Path | None,
    ) -> Mapping[str, object]: ...


class _DeviceRegistryToolsLike(Protocol):
    def record_audit(self, action: str, **kwargs: object) -> object: ...
    def recent_phone_tool_activity(self, **kwargs: object) -> Mapping[str, object]: ...


class _AvailabilityStoreLike(Protocol):
    def update(self, payload: Mapping[str, object], *, device_id: object) -> object: ...


class _WorkQueueLike(Protocol):
    def activate_worker(
        self, *, device_id: object, worker_id: str, supersedes_worker_id: str | None,
    ) -> bool: ...
    def deactivate_worker(self, *, device_id: object, worker_id: str) -> object: ...
    def worker_is_active(self, *, device_id: object, worker_id: str) -> bool: ...
    def next_request(self, **kwargs: object) -> object: ...
    def snapshot(self, *, device_id: object) -> object: ...
    def complete(self, **kwargs: object) -> str: ...


def send_json_compat(
    handler: object, payload: Mapping[str, object], *, status: int = 200,
) -> None:
    send_fn = cast(Callable[..., None], getattr(handler, "_send_json"))
    if status == 200:
        send_fn(payload)
    else:
        send_fn(payload, status=status)


def send_error_compat(handler: object, status: int, message: str) -> None:
    err_fn = cast(Callable[[int, str], None], getattr(handler, "send_error"))
    err_fn(status, message)


def _read_json_object_compat(handler: object) -> Mapping[str, object]:
    read_fn = cast(Callable[[], Mapping[str, object]], getattr(handler, "_read_json_object"))
    return read_fn()


def run_local_pairdrop_mcp_tool(
    handler: object,
    tool_name: str,
    payload: Mapping[str, object],
    *,
    default_store_fn: Callable[[object], _PairDropStoreLike],
    default_public_file_fn: Callable[[object, Mapping[str, object]], Mapping[str, object]],
    store_error_cls: type[Exception],
) -> str:
    custom_store = cast(
        Callable[[], _PairDropStoreLike] | None, getattr(handler, "_pairdrop_store", None),
    )
    store = custom_store() if callable(custom_store) else default_store_fn(handler)
    raw_input = payload.get("input")
    input_obj: Mapping[str, object] = (
        cast(Mapping[str, object], raw_input) if isinstance(raw_input, Mapping) else {}
    )
    try:
        if tool_name == "publish_to_pairdrop":
            raw_path = _text(input_obj.get("path"))
            if not raw_path:
                return json.dumps(
                    error_payload("missing_input", "missing input field 'path'"),
                    ensure_ascii=False,
                )
            raw_ws = str(
                input_obj.get("workspace_root")
                or os.environ.get("PAIRLING_WORKSPACE_ROOT")
                or os.getcwd()
            ).strip()
            ws_root = Path(raw_ws).expanduser().resolve()
            candidate = Path(raw_path).expanduser()
            if not candidate.is_absolute():
                candidate = ws_root / candidate
            display_name = _text(input_obj.get("display_name")) or None
            raw_tags = input_obj.get("tags")
            if isinstance(raw_tags, list):
                tag_list = [str(t).strip() for t in cast(list[object], raw_tags) if str(t).strip()]
            else:
                tag_list = [t.strip() for t in str(raw_tags or "").split(",") if t.strip()]
            provider = str(
                input_obj.get("source_provider") or payload.get("agent_provider") or ""
            ).strip() or None
            session_id = str(
                input_obj.get("source_session_id") or payload.get("session_identity") or ""
            ).strip() or None
            repo = str(input_obj.get("source_repository") or ws_root.name or "").strip() or None
            record = store.publish_file(
                candidate, project_root=ws_root, display_name=display_name,
                tags=tag_list or None, source_provider=provider,
                source_session_id=session_id, source_repository=repo,
            )
            custom_pub = cast(
                Callable[[Mapping[str, object]], Mapping[str, object]] | None,
                getattr(handler, "_public_pairdrop_file", None),
            )
            pub = custom_pub(record) if callable(custom_pub) else default_public_file_fn(handler, record)
            return json.dumps({"ok": True, "file": pub}, ensure_ascii=False)

        if tool_name == "list_pairdrop":
            query = _text(input_obj.get("query"))
            kind = _text(input_obj.get("kind"))
            raw_limit = input_obj.get("limit", 25)
            try:
                clamped_limit = max(1, min(int(str(raw_limit)), 200))
            except (TypeError, ValueError):
                clamped_limit = 25
            page = store.list_files_page(
                limit=clamped_limit, query=query or None, kind_filter=kind or None,
            )
            raw_files = cast(Sequence[Mapping[str, object]], page.get("files") or ())
            files_out = [
                {
                    "id": item.get("id"),
                    "kind": item.get("kind"),
                    "display_name": item.get("display_name"),
                    "content_type": item.get("content_type"),
                    "byte_size": item.get("byte_size"),
                    "sha256": item.get("sha256"),
                    "tags": item.get("tags", []),
                    "pinned": bool(item.get("pinned", False)),
                    "has_ocr_text": bool(item.get("has_ocr_text", False)),
                    "source_provider": item.get("source_provider"),
                    "source_repository": item.get("source_repository"),
                    "source_session_id": item.get("source_session_id"),
                    "created_at": item.get("created_at"),
                    "updated_at": item.get("updated_at"),
                }
                for item in raw_files
            ]
            return json.dumps(
                {
                    "ok": True,
                    "files": files_out,
                    "count": len(files_out),
                    "has_more": bool(page.get("has_more")),
                },
                ensure_ascii=False,
            )

        if tool_name == "read_from_pairdrop":
            file_id = _text(input_obj.get("file_id"))
            if not file_id:
                return json.dumps(
                    error_payload("missing_input", "missing input field 'file_id'"),
                    ensure_ascii=False,
                )
            export_flag = bool(input_obj.get("export_to_workspace") is True)
            ws_root_opt: Path | None = None
            if export_flag:
                raw_ws = str(
                    input_obj.get("workspace_root")
                    or os.environ.get("PAIRLING_WORKSPACE_ROOT")
                    or os.getcwd()
                ).strip()
                ws_root_opt = Path(raw_ws)
            result_obj = store.read_for_mcp(
                file_id, export_to_workspace=export_flag, workspace_root=ws_root_opt,
            )
            return json.dumps(result_obj, ensure_ascii=False)

        return json.dumps(
            error_payload("invalid_tool", f"Unknown tool: {tool_name}"), ensure_ascii=False,
        )
    except store_error_cls as exc:
        err_code = str(cast(object, getattr(exc, "code", "pairdrop_store_error")))
        return json.dumps(error_payload(err_code, str(exc)), ensure_ascii=False)
    except Exception as exc:  # noqa: BLE001 - MCP tool call returns structured JSON error
        return json.dumps(error_payload("pairdrop_tool_failed", str(exc)), ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class PhoneToolsDeps:
    local_mcp_dispatch_scope: str
    device_registry: _DeviceRegistryToolsLike | None
    phone_tool_availability: _AvailabilityStoreLike | None
    phone_tool_work_queue: _WorkQueueLike | None
    run_pairling_tool: Callable[[Mapping[str, object]], Mapping[str, object]] | None
    audit_detail_for_tool_run: Callable[[Mapping[str, object], Mapping[str, object]], object] | None
    current_worker_id: Callable[[object], str | None] | None
    payload_for_auth: Callable[
        [object, Mapping[str, object]],
        tuple[Mapping[str, object], Mapping[str, object] | None],
    ]
    run_local_pairdrop_tool: Callable[[object, str, Mapping[str, object]], str]
    reply_error: Callable[..., None]
    time_now: Callable[[], float]


def handle_pairling_tools_run(deps: PhoneToolsDeps, handler: object) -> None:
    try:
        payload = _read_json_object_compat(handler)
    except (json.JSONDecodeError, ValueError) as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return

    auth = cast(object, getattr(handler, "pairling_auth", None))
    device_id = cast(object, getattr(auth, "device_id", None))
    requested_tool = _text(payload.get("tool"))
    if requested_tool in LOCAL_PAIRDROP_MCP_TOOLS:
        raw_scopes = cast(Sequence[object] | None, getattr(auth, "scopes", None))
        scopes = set(raw_scopes or ())
        if deps.local_mcp_dispatch_scope not in scopes:
            deps.reply_error(
                handler, 403, "local_mcp_dispatch_required",
                "PairDrop MCP tools may only be dispatched by a local MCP bridge.",
            )
            return
        started = deps.time_now()
        tool_result_json = deps.run_local_pairdrop_tool(handler, requested_tool, payload)
        result: dict[str, object] = {
            "ok": True,
            "tool": requested_tool,
            "provider": "mac_local",
            "strategy": str(payload.get("strategy") or "auto"),
            "result": tool_result_json,
            "latency_ms": max(0, int((deps.time_now() - started) * 1000)),
        }
        if deps.device_registry is not None and deps.audit_detail_for_tool_run is not None:
            _ = deps.device_registry.record_audit(
                "pairling_tools.run", device_id=device_id, outcome="ok",
                path="/pairling-tools/run",
                detail=deps.audit_detail_for_tool_run(payload, result),
            )
        send_json_compat(handler, result, status=200)
        return

    if deps.run_pairling_tool is None:
        deps.reply_error(
            handler, 503, "pairling_tools_unavailable", "Pairling tools router is unavailable",
        )
        return

    payload, target_error = deps.payload_for_auth(auth, payload)
    if target_error is not None:
        raw_st = target_error.get("status", 400)
        err_status = raw_st if isinstance(raw_st, int) else 400
        deps.reply_error(
            handler, err_status, str(target_error["code"]), str(target_error["message"]),
        )
        return

    tool_res = deps.run_pairling_tool(payload)
    raw_err = tool_res.get("error")
    err_map: Mapping[str, object] = (
        cast(Mapping[str, object], raw_err) if isinstance(raw_err, Mapping) else {}
    )
    if deps.device_registry is not None and deps.audit_detail_for_tool_run is not None:
        _ = deps.device_registry.record_audit(
            "pairling_tools.run", device_id=device_id,
            outcome="ok" if tool_res.get("ok") else str(err_map.get("code") or "error"),
            path="/pairling-tools/run",
            detail=deps.audit_detail_for_tool_run(payload, tool_res),
        )
    status = 200
    if not tool_res.get("ok"):
        status = 400 if err_map.get("code") in _PAIRLING_TOOLS_BAD_REQUEST_CODES else 502
    send_json_compat(handler, tool_res, status=status)


def handle_phone_tools_activity(
    deps: PhoneToolsDeps, handler: object, q: Mapping[str, list[str]],
) -> None:
    if getattr(handler, "command", None) != "GET":
        send_error_compat(handler, 405, "GET required")
        return
    if deps.device_registry is None:
        deps.reply_error(
            handler, 503, "phone_tools_activity_unavailable",
            "Phone Tools activity history is unavailable",
        )
        return
    try:
        limit = int(q.get("limit", ["50"])[0])
    except (TypeError, ValueError):
        deps.reply_error(handler, 400, "bad_request", "limit must be an integer")
        return
    agent_provider = _text(q.get("agent_provider", [""])[0]).lower() or None
    session_identity = _text(q.get("session_identity", [""])[0]) or None
    if (
        (agent_provider is None) != (session_identity is None)
        or (agent_provider is not None and _PROVIDER_TOKEN_RE.fullmatch(agent_provider) is None)
        or (session_identity is not None and _SESSION_IDENTITY_RE.fullmatch(session_identity) is None)
    ):
        deps.reply_error(
            handler, 400, "bad_request",
            "agent_provider and session_identity must be valid and supplied together",
        )
        return
    try:
        page = deps.device_registry.recent_phone_tool_activity(
            limit=limit, agent_provider=agent_provider, session_identity=session_identity,
        )
    except (OSError, ValueError) as exc:
        deps.reply_error(
            handler, 503, "phone_tools_activity_unavailable",
            f"Phone Tools activity history could not be read: {type(exc).__name__}",
        )
        return
    items = cast(Sequence[object], page["items"])
    raw_unbound = page.get("unbound_count")
    unbound = int(raw_unbound) if isinstance(raw_unbound, (int, float)) else 0
    send_json_compat(handler, {
        "ok": True,
        "schema_version": 1,
        "count": len(items),
        "items": items,
        "filtered": bool(page.get("filtered")),
        "unbound_count": max(0, unbound),
    })


def handle_phone_tools_availability(deps: PhoneToolsDeps, handler: object) -> None:
    if deps.phone_tool_availability is None:
        deps.reply_error(
            handler, 503, "phone_tools_availability_unavailable",
            "Phone tools availability store is unavailable",
        )
        return
    try:
        payload = _read_json_object_compat(handler)
    except (json.JSONDecodeError, ValueError) as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    device_id = cast(object, getattr(getattr(handler, "pairling_auth", None), "device_id", None))
    listener_running = payload.get("listener_running")
    if not isinstance(listener_running, bool):
        deps.reply_error(handler, 400, "invalid_boolean", "listener_running must be a JSON boolean")
        return
    worker_id = deps.current_worker_id(payload.get("worker_id")) if deps.current_worker_id else None
    if worker_id is None:
        deps.reply_error(
            handler, 400, "invalid_worker_id", "worker_id must be a current Phone Tools worker ID.",
        )
        return
    raw_supersedes = payload.get("supersedes_worker_id")
    supersedes_worker_id: str | None = None
    if raw_supersedes is not None:
        supersedes_worker_id = (
            deps.current_worker_id(raw_supersedes) if deps.current_worker_id else None
        )
        if supersedes_worker_id is None:
            deps.reply_error(
                handler, 400, "invalid_supersedes_worker_id",
                "supersedes_worker_id must name a current Phone Tools worker.",
            )
            return
    if deps.phone_tool_work_queue is not None:
        if listener_running:
            if not deps.phone_tool_work_queue.activate_worker(
                device_id=device_id, worker_id=worker_id,
                supersedes_worker_id=supersedes_worker_id,
            ):
                rejection_fn = getattr(deps.phone_tool_work_queue, "worker_rejection_details", None)
                rejection = (
                    rejection_fn(
                        device_id=device_id,
                        worker_id=worker_id,
                        supersedes_worker_id=supersedes_worker_id,
                    )
                    if callable(rejection_fn)
                    else None
                )
                deps.reply_error(
                    handler, 409, "phone_tools_worker_stale",
                    "This Phone Tools worker lifecycle has already stopped.",
                    error_fields=rejection if isinstance(rejection, Mapping) else None,
                )
                return
        else:
            _ = deps.phone_tool_work_queue.deactivate_worker(
                device_id=device_id, worker_id=worker_id,
            )
    state = deps.phone_tool_availability.update(payload, device_id=device_id)
    send_json_compat(handler, {"ok": True, "schema_version": 1, "availability": state})


def handle_phone_tools_next(deps: PhoneToolsDeps, handler: object) -> None:
    queue = deps.phone_tool_work_queue
    if queue is None:
        deps.reply_error(
            handler, 503, "phone_tools_queue_unavailable", "Phone tools work queue is unavailable",
        )
        return
    try:
        payload = _read_json_object_compat(handler)
    except (json.JSONDecodeError, ValueError) as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    raw_tools = payload.get("tools")
    tools: list[object] = cast(list[object], raw_tools) if isinstance(raw_tools, list) else []
    raw_wait = payload.get("wait_seconds", 10)
    wait_seconds: int | None = None
    if not isinstance(raw_wait, bool):
        with suppress(TypeError, ValueError):
            wait_seconds = int(str(raw_wait))
    if wait_seconds is None:
        deps.reply_error(handler, 400, "invalid_wait_seconds", "wait_seconds must be an integer")
        return
    wait_seconds = max(1, min(wait_seconds, 25))
    worker_id = deps.current_worker_id(payload.get("worker_id")) if deps.current_worker_id else None
    if worker_id is None:
        deps.reply_error(
            handler, 400, "invalid_worker_id", "worker_id must be a current Phone Tools worker ID.",
        )
        return
    device_id = cast(object, getattr(getattr(handler, "pairling_auth", None), "device_id", None))
    if not queue.worker_is_active(device_id=device_id, worker_id=worker_id):
        rejection_fn = getattr(queue, "worker_rejection_details", None)
        rejection = (
            rejection_fn(device_id=device_id, worker_id=worker_id)
            if callable(rejection_fn)
            else None
        )
        deps.reply_error(
            handler, 409, "phone_tools_worker_stale", "This Phone Tools worker is no longer active.",
            error_fields=rejection if isinstance(rejection, Mapping) else None,
        )
        return
    if deps.phone_tool_availability is not None:
        _ = deps.phone_tool_availability.update({
            "listener_running": True,
            "port": 0,
            "tools": tools,
            "app_state": "foreground-worker",
            "expires_in_seconds": max(20, min(wait_seconds + 20, 120)),
            "worker_id": worker_id,
        }, device_id=device_id)
    request = queue.next_request(
        device_id=device_id, tools=tools, wait_seconds=wait_seconds, worker_id=worker_id,
    )
    send_json_compat(handler, {
        "ok": True,
        "schema_version": 1,
        "request": request,
        "worker": queue.snapshot(device_id=device_id),
    })


def handle_phone_tools_result(deps: PhoneToolsDeps, handler: object) -> None:
    queue = deps.phone_tool_work_queue
    if queue is None:
        deps.reply_error(
            handler, 503, "phone_tools_queue_unavailable", "Phone tools work queue is unavailable",
        )
        return
    try:
        payload = _read_json_object_compat(handler)
    except (json.JSONDecodeError, ValueError) as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    ok_val = payload.get("ok")
    if not isinstance(ok_val, bool):
        deps.reply_error(handler, 400, "invalid_boolean", "ok must be a JSON boolean")
        return
    worker_id = deps.current_worker_id(payload.get("worker_id")) if deps.current_worker_id else None
    if worker_id is None:
        deps.reply_error(
            handler, 400, "invalid_worker_id", "worker_id must be a current Phone Tools worker ID.",
        )
        return
    completion = queue.complete(
        request_id=str(payload.get("request_id") or ""),
        ok=ok_val,
        result=str(payload.get("result") or ""),
        error=str(payload.get("error") or ""),
        device_id=cast(object, getattr(getattr(handler, "pairling_auth", None), "device_id", None)),
        worker_id=worker_id,
    )
    if completion != "accepted":
        deps.reply_error(
            handler, 409, "phone_tools_result_stale",
            "This Phone Tools result no longer belongs to an active request.",
            extra={"schema_version": 1}, error_fields={"state": completion},
        )
        return
    send_json_compat(handler, {"ok": True, "schema_version": 1})
