"""Typed /terminal-surface-stream v2 and /screen-stream/* route handlers."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol, cast

from daemon_infra import coerce_int, coerce_str
from runtime_observability import SCREEN_CONTROL_REAUTH_DOMAIN_V1

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}
_BROKER_CACHE_WAKE_TYPES = frozenset({
    "broker_disconnected",
    "broker_connected",
    "session_identity_linked",
})
_SCREEN_ACTIONS = frozenset({
    "start",
    "control_challenge",
    "upgrade_control",
    "downgrade_view",
    "stop",
    "request_permissions",
})


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float) -> Mapping[str, object] | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe_many(self, topics: Sequence[str]) -> _SubscriptionLike: ...


class _AutomationHelperLike(Protocol):
    def list_screen_sources(self, *, timeout_ms: int) -> Mapping[str, object]: ...
    def manage_screen_session(self, **kwargs: object) -> Mapping[str, object]: ...


class _AuditRegistryLike(Protocol):
    def record_audit(
        self,
        action: str,
        *,
        device_id: str,
        outcome: str,
        path: str,
        detail: Mapping[str, object],
    ) -> object: ...


class _ScreenControlReauthLike(Protocol):
    ttl_seconds: int
    def issue_challenge(self, *, device_id: str, session_id: str) -> str: ...
    def verify_and_consume(
        self,
        *,
        device_id: str,
        install_id: str,
        session_id: str,
        challenge: str,
        signature_der: bytes,
    ) -> bool: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


@dataclass(frozen=True, slots=True)
class TerminalSurfaceStreamDeps:
    send_error: Callable[[int, str], None]
    wfile: object
    stream_authorization_is_current: Callable[[], bool]
    broker_session_for: Callable[[str], object]
    surface_v2_delta: Callable[..., tuple[str, Mapping[str, object] | None]]
    surface_v2_snapshot: Callable[[str], Mapping[str, object]]
    begin_sse_response: Callable[[object], None]
    sse_write_json_event: Callable[..., bool]
    sse_write_surface_v2_event: Callable[..., bool]
    sse_max_event_bytes: int
    session_event_hub: _EventHubLike | None
    broker_global_topic: str
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    ensure_broker_output_listener: Callable[[], None]
    time_fn: Callable[[], float]
    monotonic_fn: Callable[[], float]
    sleep_fn: Callable[[float], None]


def _parse_optional_query_int(q: _Query, key: str) -> int | None:
    try:
        values = q.get(key, ["0"])
        return int(values[0])
    except (ValueError, IndexError, TypeError):
        return None


def _drain_surface_wakes(
    subscription: _SubscriptionLike,
    *,
    wait_timeout: float,
    sleep_fn: Callable[[float], None],
) -> bool:
    invalidate_broker = False
    wake = subscription.get(timeout=wait_timeout)
    if wake is None:
        return False
    if str(wake.get("type") or "") in _BROKER_CACHE_WAKE_TYPES:
        invalidate_broker = True
    sleep_fn(0.016)
    wake = subscription.get(timeout=0)
    while wake is not None:
        if str(wake.get("type") or "") in _BROKER_CACHE_WAKE_TYPES:
            invalidate_broker = True
        wake = subscription.get(timeout=0)
    return invalidate_broker


def handle_terminal_surface_stream_v2(
    handler: object,
    q: _Query,
    *,
    deps: TerminalSurfaceStreamDeps,
) -> None:
    raw_values = q.get("session", [""])
    raw_session = raw_values[0] if raw_values else ""
    if not raw_session:
        deps.send_error(400, "session required")
        return
    since_generation = _parse_optional_query_int(q, "since_generation")
    since_offset = _parse_optional_query_int(q, "since_offset")
    deps.begin_sse_response(handler)

    last_hash = ""
    last_keepalive = deps.time_fn()
    deadline = deps.time_fn() + 600
    first = True
    cached_broker: object = None
    cached_broker_at = -10.0
    unchanged_terminal_app_streak = 0
    surface_subscription: _SubscriptionLike | None = None
    if deps.session_event_hub is not None:
        provider, native_id = deps.parse_agent_session_ref(raw_session)
        topic_key = deps.qualified_session_id(provider, native_id) if native_id else raw_session
        deps.ensure_broker_output_listener()
        surface_subscription = deps.session_event_hub.subscribe_many([
            f"terminal:{topic_key}",
            deps.broker_global_topic,
        ])

    try:
        while deps.time_fn() < deadline:
            if not deps.stream_authorization_is_current():
                return
            try:
                if not first and since_generation:
                    now_mono = deps.monotonic_fn()
                    if now_mono - cached_broker_at >= 2.0:
                        try:
                            cached_broker = deps.broker_session_for(raw_session) or ""
                        except Exception:  # allow-swallow: broker cache miss falls back to snapshot
                            cached_broker = ""
                        cached_broker_at = now_mono
                    kind, payload = deps.surface_v2_delta(
                        raw_session,
                        since_generation=since_generation,
                        since_offset=since_offset,
                        broker_hint=cached_broker,
                    )
                else:
                    kind, payload = ("snapshot", deps.surface_v2_snapshot(raw_session))
            except ValueError as exc:
                _ = deps.sse_write_json_event(
                    deps.wfile,
                    "error",
                    {
                        "schema_version": 2,
                        "event": "error",
                        "session_id": raw_session,
                        "reason": "bad_session",
                        "message": str(exc)[:200],
                        "retryable": False,
                        "degraded_source_available": None,
                    },
                )
                _ = deps.sse_write_json_event(deps.wfile, "done", {})
                return
            except FileNotFoundError as exc:
                _ = deps.sse_write_json_event(
                    deps.wfile,
                    "error",
                    {
                        "schema_version": 2,
                        "event": "error",
                        "session_id": raw_session,
                        "reason": "terminal_surface_unavailable",
                        "message": str(exc)[:200],
                        "retryable": True,
                        "degraded_source_available": None,
                    },
                )
                _ = deps.sse_write_json_event(deps.wfile, "done", {})
                return
            except Exception as exc:  # allow-swallow: transient surface errors emit retryable SSE error
                _ = deps.sse_write_json_event(
                    deps.wfile,
                    "error",
                    {
                        "schema_version": 2,
                        "event": "error",
                        "session_id": raw_session,
                        "reason": "terminal_surface_unavailable",
                        "message": str(exc)[:200],
                        "retryable": True,
                        "degraded_source_available": "terminal_app_contents",
                    },
                )
                deps.sleep_fn(1.0)
                continue

            if kind == "delta" and payload is not None:
                if not deps.sse_write_surface_v2_event(
                    deps.wfile, "delta", payload, stats_key="surface_delta"
                ):
                    return
                unchanged_terminal_app_streak = 0
                last_keepalive = deps.time_fn()
                last_hash = str(payload.get("screen_hash") or last_hash)
                since_generation = coerce_int(payload.get("generation")) or since_generation or 0
                since_offset = coerce_int(payload.get("raw_offset")) or since_offset or 0
            elif kind == "snapshot" and payload is not None:
                current_hash = str(payload.get("screen_hash") or "")
                if first or current_hash != last_hash:
                    if not deps.sse_write_surface_v2_event(
                        deps.wfile, "snapshot", payload, stats_key="surface_snapshot"
                    ):
                        return
                    first = False
                    unchanged_terminal_app_streak = 0
                    last_hash = current_hash
                    since_generation = coerce_int(payload.get("generation")) or 0
                    since_offset = coerce_int(payload.get("raw_offset")) or 0
                    last_keepalive = deps.time_fn()
                elif payload.get("source") == "terminal_app_contents":
                    unchanged_terminal_app_streak += 1

            if deps.time_fn() - last_keepalive >= 20:
                if not deps.sse_write_json_event(
                    deps.wfile, "keepalive", {}, max_bytes=deps.sse_max_event_bytes
                ):
                    return
                last_keepalive = deps.time_fn()

            wait_timeout = (
                (1.0 if unchanged_terminal_app_streak < 3 else 2.0)
                if payload is not None
                and payload.get("source") == "terminal_app_contents"
                and unchanged_terminal_app_streak > 0
                else 0.5
            )
            if surface_subscription is not None:
                if _drain_surface_wakes(
                    surface_subscription,
                    wait_timeout=wait_timeout,
                    sleep_fn=deps.sleep_fn,
                ):
                    cached_broker_at = -10.0
            else:
                deps.sleep_fn(wait_timeout)
        _ = deps.sse_write_json_event(deps.wfile, "done", {}, max_bytes=deps.sse_max_event_bytes)
    finally:
        if surface_subscription is not None:
            with suppress(Exception):
                surface_subscription.close()


@dataclass(frozen=True, slots=True)
class ScreenStreamDeps:
    caller_identity: Callable[[], tuple[str, str, str] | None]
    read_body: Callable[[], bytes | None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    automation_helper_client: Callable[[], _AutomationHelperLike]
    automation_helper_error_type: type[Exception]
    device_registry: _AuditRegistryLike | None
    caller_scopes: Callable[[], frozenset[str]] | None = None
    screen_control_reauth_store: _ScreenControlReauthLike | None = None


def _helper_error_fields(response: Mapping[str, object], default_message: str) -> tuple[str, str]:
    raw_err = response.get("error")
    err: Mapping[str, object] = (
        cast(Mapping[str, object], raw_err) if isinstance(raw_err, dict) else _EMPTY_MAP
    )
    return (
        str(err.get("code") or "operation_unavailable"),
        str(err.get("safeMessage") or default_message),
    )


def handle_screen_stream_sources(*, deps: ScreenStreamDeps) -> None:
    if deps.caller_identity() is None:
        deps.reply_error(401, "device_auth_required", "Paired device authentication is required.")
        return
    try:
        response = deps.automation_helper_client().list_screen_sources(timeout_ms=5_000)
    except deps.automation_helper_error_type as exc:
        deps.reply_error(
            503,
            coerce_str(getattr(exc, "code", None)) or "automation_helper_unavailable",
            coerce_str(getattr(exc, "safe_message", None))
            or "Pairling automation helper is unavailable.",
        )
        return
    if response.get("ok") is not True:
        code, msg = _helper_error_fields(response, "Could not enumerate Mac displays and windows.")
        status = 403 if code in {"mac_permissions_needed", "mac_locked"} else 502
        deps.reply_error(status, code, msg)
        return
    raw_result = response.get("result")
    result: Mapping[str, object] = (
        cast(Mapping[str, object], raw_result) if isinstance(raw_result, dict) else _EMPTY_MAP
    )
    raw_sources = result.get("screen_sources")
    sources: Mapping[str, object] = (
        cast(Mapping[str, object], raw_sources) if isinstance(raw_sources, dict) else _EMPTY_MAP
    )
    deps.send_json({
        "ok": True,
        "capabilities": {
            "default_mode": "screen.view",
            "interactive_upgrade": "screen.control",
        },
        "sources": sources,
    })


def _parse_start_options(
    parsed: Mapping[str, object],
    device_name: str,
) -> tuple[_Row | None, tuple[str, str] | None]:
    target_kind = str(parsed.get("target_kind") or "display").strip().lower()
    if target_kind not in {"display", "window"}:
        return None, ("invalid_target_kind", "target_kind must be display or window.")
    raw_target_id = parsed.get("target_id", 0)
    if isinstance(raw_target_id, bool) or not isinstance(raw_target_id, int) or raw_target_id < 0:
        return None, ("invalid_target_id", "target_id must be a non-negative integer.")
    raw_codec = str(parsed.get("codec") or "hevc").strip().lower()
    raw_preset = str(parsed.get("quality_preset") or "auto").strip().lower()
    raw_hint = str(parsed.get("route_hint") or "direct").strip().lower()
    raw_vw = parsed.get("viewport_width_px")
    raw_vh = parsed.get("viewport_height_px")
    raw_bundle = _text(parsed.get("preferred_bundle_id"))
    return {
        "target_kind": target_kind,
        "target_id": raw_target_id,
        "codec": raw_codec if raw_codec in {"hevc", "h264"} else "hevc",
        "quality_preset": (
            raw_preset if raw_preset in {"auto", "sharp", "balanced", "low_bandwidth"} else "auto"
        ),
        "high_sharpness_444": bool(parsed.get("high_sharpness_444") is True),
        "route_hint": "derp" if raw_hint == "derp" else "direct",
        "client_label": (_text(parsed.get("client_label")) or device_name)[:80],
        "viewport_width_px": (
            raw_vw
            if isinstance(raw_vw, int) and not isinstance(raw_vw, bool) and 0 < raw_vw <= 16_384
            else None
        ),
        "viewport_height_px": (
            raw_vh
            if isinstance(raw_vh, int) and not isinstance(raw_vh, bool) and 0 < raw_vh <= 16_384
            else None
        ),
        "preferred_bundle_id": raw_bundle[:256] if raw_bundle else None,
    }, None


def handle_screen_stream_session(*, deps: ScreenStreamDeps) -> None:
    caller = deps.caller_identity()
    if caller is None:
        deps.reply_error(401, "device_auth_required", "Paired device authentication is required.")
        return
    device_id, install_id, device_name = caller
    raw = deps.read_body() or b""
    try:
        decoded = cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError):
        deps.reply_error(400, "bad_json", "Request body must be valid JSON.")
        return
    if not isinstance(decoded, dict):
        deps.reply_error(400, "invalid_body", "Request body must be a JSON object.")
        return
    parsed = cast(Mapping[str, object], decoded)
    action = _text(parsed.get("action")).lower()
    if action not in _SCREEN_ACTIONS:
        deps.reply_error(400, "invalid_action", "Unsupported screen session action.")
        return
    session_id = _text(parsed.get("session_id")) or None
    if action in {"control_challenge", "upgrade_control", "downgrade_view"} and not session_id:
        deps.reply_error(400, "missing_session_id", "session_id is required.")
        return
    if action in {"control_challenge", "upgrade_control"} and deps.caller_scopes is not None:
        if "pair:admin" not in deps.caller_scopes():
            deps.reply_error(403, "insufficient_scope", "pair:admin scope is required for interactive Mac control.")
            return
    if action == "control_challenge":
        store = deps.screen_control_reauth_store
        if store is None:
            deps.reply_error(503, "reauth_unavailable", "Secure Enclave screen control reauth is unavailable.")
            return
        assert session_id is not None
        challenge = store.issue_challenge(device_id=device_id, session_id=session_id)
        deps.send_json({
            "ok": True,
            "challenge": challenge,
            "ttl_seconds": store.ttl_seconds,
            "signing_domain": SCREEN_CONTROL_REAUTH_DOMAIN_V1,
        })
        return
    if action == "upgrade_control":
        if str(parsed.get("control_intent") or "") != "screen.control.v1":
            deps.reply_error(403, "local_auth_required", "Device owner authentication is required before enabling interactive Mac control.")
            return
        challenge = _text(parsed.get("reauth_challenge"))
        sig_b64 = _text(parsed.get("reauth_signature"))
        if not challenge or not sig_b64:
            deps.reply_error(403, "local_auth_required", "Fresh Secure Enclave device owner proof is required before enabling interactive Mac control.")
            return
        store = deps.screen_control_reauth_store
        if store is None:
            deps.reply_error(503, "reauth_unavailable", "Secure Enclave screen control reauth is unavailable.")
            return
        signature_der = b""
        with suppress(ValueError, TypeError):
            signature_der = base64.b64decode(sig_b64, validate=True)
        assert session_id is not None
        if not signature_der or not store.verify_and_consume(
            device_id=device_id, install_id=install_id, session_id=session_id,
            challenge=challenge, signature_der=signature_der,
        ):
            deps.reply_error(403, "reauth_failed", "Secure Enclave device owner proof verification failed.")
            return

    opts: _Row = {
        "target_kind": None,
        "target_id": None,
        "codec": None,
        "quality_preset": None,
        "high_sharpness_444": None,
        "route_hint": None,
        "client_label": None,
        "viewport_width_px": None,
        "viewport_height_px": None,
        "preferred_bundle_id": None,
    }
    if action == "start":
        parsed_opts, opt_err = _parse_start_options(parsed, device_name)
        if opt_err is not None or parsed_opts is None:
            code, msg = opt_err or ("invalid_body", "Invalid screen stream start options.")
            deps.reply_error(400, code, msg)
            return
        opts = parsed_opts
    prompt_permissions: bool | None = (
        bool(parsed.get("prompt_permissions") is True)
        if action in {"upgrade_control", "request_permissions"}
        else None
    )

    try:
        helper_resp = deps.automation_helper_client().manage_screen_session(
            action=action,
            device_id=device_id,
            install_id=install_id,
            session_id=session_id,
            prompt_permissions=prompt_permissions,
            timeout_ms=5_000,
            **opts,
        )
    except deps.automation_helper_error_type as exc:
        deps.reply_error(
            503,
            coerce_str(getattr(exc, "code", None)) or "automation_helper_unavailable",
            coerce_str(getattr(exc, "safe_message", None))
            or "Pairling automation helper is unavailable.",
        )
        return

    if helper_resp.get("ok") is not True:
        code, msg = _helper_error_fields(
            helper_resp, "Mac screen session action could not be completed."
        )
        http_status = 423 if code == "mac_locked" else (403 if code == "mac_permissions_needed" else 409)
        deps.reply_error(http_status, code, msg)
        return

    if deps.device_registry is not None:
        with suppress(Exception):
            _ = deps.device_registry.record_audit(
                f"screen_stream.{action}",
                device_id=device_id,
                outcome="ok",
                path="/screen-stream/session",
                detail={
                    "action": action,
                    "target_kind": opts["target_kind"],
                    "capability": "screen.control" if action == "upgrade_control" else "screen.view",
                },
            )

    raw_result = helper_resp.get("result")
    result: Mapping[str, object] = (
        cast(Mapping[str, object], raw_result) if isinstance(raw_result, dict) else _EMPTY_MAP
    )
    match action:
        case "start":
            raw_sess = result.get("screen_session")
            sess: Mapping[str, object] = (
                cast(Mapping[str, object], raw_sess) if isinstance(raw_sess, dict) else _EMPTY_MAP
            )
            session_payload: dict[str, object] = {
                "session_id": sess.get("session_id"),
                "ticket": sess.get("ticket"),
                "expires_at_ms": sess.get("expires_at_ms"),
                "control_mode": "view_only",
                "capability": "screen.view",
                "ws_path": "/screen-stream/ws",
            }
            if sess.get("input_ticket"):
                session_payload["input_ticket"] = sess.get("input_ticket")
            deps.send_json({"ok": True, "session": session_payload})
        case "upgrade_control" | "downgrade_view":
            raw_ctrl = result.get("screen_control")
            ctrl: Mapping[str, object] = (
                cast(Mapping[str, object], raw_ctrl) if isinstance(raw_ctrl, dict) else _EMPTY_MAP
            )
            mode = str(
                ctrl.get("control_mode")
                or ("controlling" if action == "upgrade_control" else "view_only")
            )
            deps.send_json({
                "ok": True,
                "control": {
                    "session_id": ctrl.get("session_id") or session_id,
                    "control_mode": mode,
                    "capability": "screen.control" if mode == "controlling" else "screen.view",
                    "accessibility_state": ctrl.get("accessibility_state"),
                    "post_event_state": ctrl.get("post_event_state"),
                },
            })
        case "request_permissions":
            raw_sources = result.get("screen_sources")
            sources: Mapping[str, object] = (
                cast(Mapping[str, object], raw_sources)
                if isinstance(raw_sources, dict)
                else _EMPTY_MAP
            )
            deps.send_json({"ok": True, "sources": sources})
        case _:
            deps.send_json({"ok": True, "stopped": True})
