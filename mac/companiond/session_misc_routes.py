"""Typed internal register, session-meta, tokens, diagnostics, invocations-stream, and compose-sync routes."""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, cast

import sse_stream as _sse_stream
from daemon_infra import coerce_int
from transcript_fast_readers import fast_session_meta_head_and_count

type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_SENTINEL_MODE_RE = re.compile(r"\.claude/sentinel/modes/([A-Za-z0-9_-]+)/")
_FORGE_MODE_RE = re.compile(r"forge-id:[A-Za-z0-9-]+[\s\S]{0,80}?mode:([A-Za-z0-9_-]+)")
_EFFORT_RE = re.compile(
    r"<command-name>/effort</command-name>[\s\S]{0,200}?<command-args>(\w+)</command-args>"
)
_CLAUDE_MODEL_RE = re.compile(r"(claude-(?:opus|sonnet|haiku)-[\d.\-a-z]+)")


class _PtyBrokerLike(Protocol):
    def register_alias(self, alias: str, target_id: str) -> object: ...


class _PairDropStoreLike(Protocol):
    def verified_read_descriptor(self, file_id: str, **kwargs: object) -> object: ...


class _ComposeStoreLike(Protocol):
    def sync(self, **kwargs: object) -> Mapping[str, object]: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SessionMiscDeps:
    read_body: Callable[[], bytes]
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    write_json_bytes: Callable[[int, bytes], None]
    send_unknown_provider: Callable[[str], None]
    get_wfile: Callable[[], _sse_stream.SseWriter]
    get_auth_device_id: Callable[[], str]
    set_invocation_stream_lease: Callable[[str, threading.Event], None]
    stream_authorization_is_current: Callable[[], bool]
    read_internal_provider_payload: Callable[[], tuple[Mapping[str, object], str] | None]
    internal_claude_uuid: Callable[[Mapping[str, object]], str]
    internal_pid: Callable[[Mapping[str, object]], int]
    internal_terminal_tty: Callable[[Mapping[str, object]], str]
    collect_session_rows: Callable[..., Sequence[Mapping[str, object]]]
    lookup_claude_project: Callable[[str], str | None]
    lookup_claude_field: Callable[[str, str], str | None]
    resolve_transcript: Callable[[str], Path | None]
    pairdrop_source: Callable[[], tuple[str, str]]
    pairdrop_store: Callable[[], _PairDropStoreLike]
    compose_recording_store: Callable[[], _ComposeStoreLike]
    send_compose_recording_error: Callable[..., None]
    safe_session_id: Callable[[str], bool]
    claude_open_row_for_transcript: Callable[[str], Mapping[str, object] | None]
    registry_update_control: Callable[..., object]
    registry_merge_metadata: Callable[..., object]
    signal_session_ready: Callable[[str], object]
    link_claude_launch_registration: Callable[..., Mapping[str, object]]
    registry_upsert: Callable[..., bool]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    qualified_session_id: Callable[[str, str], str]
    registry_recent: Callable[..., Sequence[Mapping[str, object]]]
    registry_live: Callable[[str], Sequence[Mapping[str, object]]]
    codex_rollout_paths: Callable[[], Sequence[Path]]
    list_codex_sessions: Callable[..., Sequence[Mapping[str, object]]]
    claude_native_session_id: Callable[[str], str]
    open_session_transcript_file: Callable[[Path], AbstractContextManager[BinaryIO]]
    peek_cwd_from_transcript: Callable[[Path], str]
    peek_last_assistant_text: Callable[..., str | None]
    peek_first_prompt: Callable[[Path], str | None]
    tail_lines: Callable[..., Sequence[str]]
    transcript_stats_max_scan_bytes: int
    valid_provider_filter: Callable[..., bool]
    replace_invocation_stream_lease: Callable[[str], threading.Event]
    cached_annotated_invocation_catalog: Callable[
        ..., tuple[str, Sequence[object], Mapping[str, object]]
    ]
    invocations_signature: Callable[..., str]
    invocation_schema_version: int
    invocation_stream_max_seconds: float
    pairdrop_store_error_type: type[Exception]
    compose_recording_store_error_type: type[Exception]
    time_fn: Callable[[], float]


def handle_internal_session_register(*, deps: SessionMiscDeps) -> None:
    parsed = deps.read_internal_provider_payload()
    if parsed is None:
        return
    payload, provider = parsed
    session_id = _text(payload.get("id"))
    project = _text(payload.get("project"))
    if not deps.safe_session_id(session_id) or not project:
        deps.reply_error(400, "bad_request", "id and project required")
        return
    claude_uuid = deps.internal_claude_uuid(payload)
    pid = deps.internal_pid(payload)
    terminal_tty = deps.internal_terminal_tty(payload)
    working_on = str(payload.get("working_on") or "")[:500]
    adopted = (
        deps.claude_open_row_for_transcript(claude_uuid)
        if provider == "claude" and claude_uuid
        else None
    )
    if adopted is not None and str(adopted.get("native_id") or "") not in {"", session_id}:
        native_id = str(adopted["native_id"])
        _ = deps.registry_update_control(
            "claude",
            native_id,
            pid=pid if pid and not (coerce_int(adopted.get("pid")) or 0) else None,
            terminal_tty=(
                terminal_tty
                if terminal_tty and not str(adopted.get("terminal_tty") or "")
                else None
            ),
            state="running",
            working_on=working_on or None,
            publish_event=False,
        )
        _ = deps.registry_merge_metadata("claude", native_id, {"hook_session_id": session_id})
        _ = deps.signal_session_ready(session_id)
        _ = deps.signal_session_ready(native_id)
        deps.send_json({"ok": True, "identity_link_state": "adopted"})
        return
    broker_link: Mapping[str, object] = {"state": "not_applicable"}
    if provider == "claude" and claude_uuid:
        broker_link = deps.link_claude_launch_registration(
            session_id,
            project,
            pid=pid,
            terminal_tty=terminal_tty,
            claude_uuid=claude_uuid,
            working_on=working_on,
        )
    if broker_link.get("state") in {"ambiguous", "conflict", "error"}:
        deps.reply_error(
            409,
            "launch_identity_link_failed",
            "Claude launch identity could not be linked safely.",
            error_fields={"reason": broker_link.get("reason")},
        )
        return
    linked = broker_link.get("state") in {"linked", "already_linked"}
    ok = linked or deps.registry_upsert(
        provider,
        session_id,
        project,
        pid=pid,
        terminal_tty=terminal_tty,
        claude_uuid=claude_uuid if provider == "claude" else "",
        working_on=working_on,
        metadata={"registered_by": "internal_session_register"},
    )
    broker_id = str(broker_link.get("broker_id") or "")
    send_scope_id = str(broker_link.get("send_scope_id") or "")
    broker_alias_registered = False
    broker = deps.get_pty_broker()
    if linked and broker_id and broker is not None:
        try:
            _ = broker.register_alias(deps.qualified_session_id("claude", session_id), broker_id)
            broker_alias_registered = True
        except Exception:  # allow-swallow: canonical row retains broker_id for later alias rebuild
            broker_alias_registered = False
    if provider == "claude" and ok and claude_uuid:
        _ = deps.signal_session_ready(session_id)
        pending_native_id = str(
            broker_link.get("pending_native_id") or broker_link.get("broker_native_id") or ""
        )
        if pending_native_id:
            _ = deps.signal_session_ready(pending_native_id)
    response: dict[str, object] = {"ok": bool(ok), "identity_link_state": broker_link.get("state")}
    if linked:
        response.update({
            "session_id": deps.qualified_session_id("claude", session_id),
            "send_scope_id": send_scope_id or None,
            "broker_id": broker_id,
            "broker_alias_registered": broker_alias_registered,
        })
    deps.send_json(response, status=200 if ok else 503)


def handle_session_source_diagnostics(q: _Query, *, deps: SessionMiscDeps) -> None:
    try:
        since_vals = q.get("since_min", ["1440"])
        since_min = int(since_vals[0] if since_vals else "1440")
    except ValueError:
        since_min = 1440
    since_min = max(1, min(since_min, 60 * 24 * 14))
    claude_live = deps.collect_session_rows(
        since_min=since_min, live_only=True, limit=500, include_first_prompt=False
    )
    codex_registry = deps.registry_recent("codex", since_min=since_min, limit=500)
    codex_live_registry = deps.registry_live("codex")
    codex_rollouts = deps.codex_rollout_paths()
    now = int(deps.time_fn())
    live_codex_rows = deps.list_codex_sessions(live_only=True, active_within_min=since_min)
    items = [
        {
            "id": "claude:registry",
            "provider": "claude",
            "source": "agent_registry",
            "total": len(claude_live),
            "live": len(claude_live),
            "fresh": sum(1 for r in claude_live if now - (coerce_int(r.get("last_heartbeat")) or 0) < 120),
            "stale": sum(1 for r in claude_live if now - (coerce_int(r.get("last_heartbeat")) or 0) >= 120),
            "notes": [
                "Uses claude_uuid-backed hook rows plus live terminal discovery.",
                "Terminal-only rows are controllable even before a transcript id is known.",
            ],
        },
        {
            "id": "codex:registry",
            "provider": "codex",
            "source": "agent_registry",
            "total": len(codex_registry),
            "live": len(codex_live_registry),
            "fresh": sum(
                1 for r in codex_live_registry if now - (coerce_int(r.get("last_heartbeat")) or 0) < 120
            ),
            "stale": sum(
                1 for r in codex_live_registry if now - (coerce_int(r.get("last_heartbeat")) or 0) >= 120
            ),
            "notes": [
                "Registry rows with a live pid stay visible even when heartbeat is stale.",
                "These rows provide Codex control metadata.",
            ],
        },
        {
            "id": "codex:rollouts",
            "provider": "codex",
            "source": "codex_rollout_jsonl",
            "total": len(codex_rollouts),
            "live": sum(1 for r in live_codex_rows if r.get("provider") == "codex"),
            "fresh": sum(
                1 for r in live_codex_rows if (coerce_int(r.get("last_heartbeat")) or 0) >= now - 120
            ),
            "stale": sum(
                1 for r in live_codex_rows if (coerce_int(r.get("last_heartbeat")) or 0) < now - 120
            ),
            "notes": [
                "Read-only rollout transcripts backfill session history.",
                "Registry overlay adds control when metadata exists.",
            ],
        },
    ]
    deps.send_json({"count": len(items), "items": items, "ts": deps.time_fn()})


def handle_session_meta(q: _Query, *, deps: SessionMiscDeps) -> None:
    sess_vals = q.get("session", [""])
    session_id = deps.claude_native_session_id(sess_vals[0] if sess_vals else "")
    if not session_id:
        deps.send_error(400, "session required")
        return
    meta: dict[str, object] = {
        "sessionId": deps.qualified_session_id("claude", session_id),
        "provider": "claude",
        "nativeId": session_id,
        "project": deps.lookup_claude_project(session_id),
        "workingOn": deps.lookup_claude_field(session_id, "working_on"),
        "transcriptFile": None,
        "transcriptSize": 0,
        "lineCount": 0,
        "kind": "main",
        "sentinelMode": None,
        "effort": None,
        "model": None,
    }
    path = deps.resolve_transcript(session_id)
    if path:
        head = ""
        try:
            with deps.open_session_transcript_file(path) as fh:
                opened = os.fstat(fh.fileno())
                head, line_count = fast_session_meta_head_and_count(fh)
            meta["transcriptFile"] = path.name
            meta["transcriptSize"] = opened.st_size
            meta["lineCount"] = line_count
        except OSError:
            head = ""
        sm = _SENTINEL_MODE_RE.search(head) or _FORGE_MODE_RE.search(head)
        if sm:
            mode = sm.group(1).replace("_", "-")
            meta["sentinelMode"] = mode
            meta["kind"] = f"sentinel:{mode}"
        em = _EFFORT_RE.findall(head)
        if em:
            meta["effort"] = em[-1]
        mm = _CLAUDE_MODEL_RE.search(head)
        if mm:
            meta["model"] = mm.group(1)
        if not meta["project"]:
            meta["project"] = deps.peek_cwd_from_transcript(path)
        meta["lastAssistantText"] = deps.peek_last_assistant_text(path, max_chars=200_000)
        meta["firstPrompt"] = deps.peek_first_prompt(path)
    deps.write_json_bytes(200, json.dumps(meta).encode())


def handle_tokens(q: _Query, *, deps: SessionMiscDeps) -> None:
    sess_vals = q.get("session", [""])
    session_id = deps.claude_native_session_id(sess_vals[0] if sess_vals else "")
    if not session_id:
        deps.send_error(400, "session required")
        return
    path = deps.resolve_transcript(session_id)
    if path is None or not path.exists():
        deps.send_error(404, "no transcript")
        return
    out_total = 0
    in_total = 0
    try:
        lines: Sequence[str] = deps.tail_lines(
            path, max_lines=1000, max_bytes=deps.transcript_stats_max_scan_bytes
        )
    except OSError:
        lines = ()
    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            obj = _as_map(cast(object, json.loads(raw)))
        except (ValueError, json.JSONDecodeError):
            continue
        msg = _as_map(obj.get("message"))
        role = msg.get("role")
        usage = msg.get("usage") or obj.get("usage")
        if role == "user" and obj.get("type") == "user":
            break
        if not isinstance(usage, Mapping):
            continue
        usage_map = cast(Mapping[str, object], usage)
        out_total += coerce_int(usage_map.get("output_tokens")) or 0
        in_total += coerce_int(usage_map.get("input_tokens")) or 0
    deps.write_json_bytes(
        200,
        json.dumps({
            "ok": True,
            "input_tokens": in_total,
            "output_tokens": out_total,
            "total": in_total + out_total,
        }).encode(),
    )


def handle_invocations_stream(
    handler: _sse_stream.SseHeaderTarget, q: _Query, *, deps: SessionMiscDeps
) -> None:
    cwd_vals = q.get("cwd", [""])
    cwd = (cwd_vals[0] if cwd_vals else "").strip()
    prov_vals = q.get("provider", ["claude"])
    provider = (prov_vals[0] if prov_vals else "claude").lower()
    trig_vals = q.get("trigger", [""])
    trigger = (trig_vals[0] if trig_vals else "").strip() or None
    sess_vals = q.get("session", [""])
    session_id = (sess_vals[0] if sess_vals else "").strip()
    since_vals = q.get("since_version", [""])
    since_version = (since_vals[0] if since_vals else "").strip()
    if not deps.valid_provider_filter(provider, allow_all=False):
        deps.send_unknown_provider(provider)
        return
    if trigger is not None and trigger not in {"/", "$"}:
        deps.send_error(400, "trigger must be / or $")
        return
    device_id = deps.get_auth_device_id()
    lease = deps.replace_invocation_stream_lease(device_id) if device_id else threading.Event()
    if device_id:
        deps.set_invocation_stream_lease(device_id, lease)
    _sse_stream.begin_sse_response(handler)

    def _build(_sig: str) -> tuple[str, bytes]:
        sig_now, annotated, extras = deps.cached_annotated_invocation_catalog(
            cwd=cwd, provider=provider, trigger=trigger, session_id=session_id
        )
        encoded = json.dumps({
            "schema_version": deps.invocation_schema_version,
            "provider": provider,
            "cwd": cwd,
            "up_to_date": False,
            "count": len(annotated),
            "items": annotated,
            **extras,
        }).encode()
        return sig_now, encoded

    def _up_to_date(sig_now: str) -> bytes:
        return json.dumps({
            "schema_version": deps.invocation_schema_version,
            "provider": provider,
            "cwd": cwd,
            "up_to_date": True,
            "catalog_version": sig_now,
        }).encode()

    _sse_stream.run_signature_sse_stream(
        deps.get_wfile(),
        lease=lease,
        is_authorized=deps.stream_authorization_is_current,
        read_signature=lambda: deps.invocations_signature(
            cwd=cwd, provider=provider, trigger=trigger, session_id=session_id
        ),
        build_frame=_build,
        max_seconds=deps.invocation_stream_max_seconds,
        poll_interval=1.0,
        keepalive_seconds=20.0,
        since_version=since_version,
        build_up_to_date=_up_to_date,
        clock=deps.time_fn,
    )


def handle_compose_recording_sync(*, deps: SessionMiscDeps) -> None:
    try:
        decoded = cast(object, json.loads(deps.read_body() or b"{}"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        deps.send_compose_recording_error(
            deps.compose_recording_store_error_type("bad_json"), status=400
        )
        return
    if not isinstance(decoded, dict):
        deps.send_compose_recording_error(
            deps.compose_recording_store_error_type("bad_json"), status=400
        )
        return
    payload = cast(Mapping[str, object], decoded)
    if "pairdrop_file_id" not in payload:
        deps.send_compose_recording_error(
            deps.compose_recording_store_error_type("bad_pairdrop_file_id"), status=400
        )
        return
    pairdrop_file_id = payload.get("pairdrop_file_id")
    if pairdrop_file_id is not None and not isinstance(pairdrop_file_id, str):
        deps.send_compose_recording_error(
            deps.compose_recording_store_error_type("bad_pairdrop_file_id"), status=400
        )
        return
    try:
        descriptor: object = None
        if pairdrop_file_id is not None:
            source_device_id, source_install_id = deps.pairdrop_source()
            descriptor = deps.pairdrop_store().verified_read_descriptor(
                pairdrop_file_id,
                source_device_id=source_device_id,
                source_install_id=source_install_id,
                required_source_route="pairling-connectd",
            )
        receipt = deps.compose_recording_store().sync(
            item_id=payload.get("item_id"),
            audio_descriptor=descriptor,
            transcript=payload.get("transcript"),
            synthesis=payload.get("synthesis"),
            prompt=payload.get("prompt"),
            metadata=payload.get("metadata"),
        )
    except deps.pairdrop_store_error_type as error:
        code = str(getattr(error, "code", ""))
        if code in {"not_found", "deleted", "missing_object"}:
            status = 404
        elif code in {
            "byte_size_mismatch",
            "sha256_mismatch",
            "object_escape",
            "missing_sha256",
            "wrong_source",
            "wrong_source_route",
        }:
            status = 409
        else:
            status = 400
        deps.send_compose_recording_error(error, status=status)
        return
    except deps.compose_recording_store_error_type as error:
        deps.send_compose_recording_error(error)
        return
    except Exception:  # allow-swallow: unexpected compose sync failure returns 500 error envelope
        deps.send_compose_recording_error(RuntimeError("compose_sync_failed"), status=500)
        return
    deps.send_json(receipt)
