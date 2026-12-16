"""Device reauth challenge/claim, token rotation, revocation, and tailnet node-bind routes."""

from __future__ import annotations

import base64
from collections.abc import Callable
from contextlib import suppress
from typing import cast

from pairing_psk_routes import PairingRouteDeps, exc_status_code_msg


def _text(value: object) -> str:
    return str(value or "").strip()


def handle_pair_reauth_challenge(deps: PairingRouteDeps, handler: object) -> None:
    reauth = deps.reauth_store
    if reauth is None:
        deps.reply_error(handler, 503, "pairing_unavailable", "reauth unavailable")
        return
    try:
        payload = deps.read_json_object(handler)
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    device_id = str(payload.get("device_id") or "")
    if not device_id:
        deps.reply_error(handler, 400, "device_id_required", "device_id required")
        return
    headers = cast(object, getattr(handler, "headers", None))
    client_address = cast(object, getattr(handler, "client_address", None))
    allowed, retry_after = deps.reauth_rate_check(device_id, headers, client_address)
    if not allowed:
        deps.reply_error(
            handler, 429, "rate_limited", "too many reauth attempts",
            headers={"Retry-After": str(retry_after)},
        )
        return
    challenge = reauth.issue_challenge(device_id)
    deps.send_json(handler, {"ok": True, "challenge": challenge, "ttl_seconds": reauth.ttl_seconds})


def handle_pair_reauth_claim(deps: PairingRouteDeps, handler: object) -> None:
    reauth = deps.reauth_store
    registry = deps.device_registry
    if reauth is None or registry is None:
        deps.reply_error(handler, 503, "pairing_unavailable", "reauth unavailable")
        return
    try:
        payload = deps.read_json_object(handler)
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    device_id = str(payload.get("device_id") or "")
    challenge = str(payload.get("challenge") or "")
    signature_b64 = str(payload.get("signature") or "")
    repair_tailnet_node = payload.get("repair_tailnet_node") is True
    if not device_id:
        deps.reply_error(handler, 401, "reauth_failed", "reauth failed")
        return
    headers = cast(object, getattr(handler, "headers", None))
    client_address = cast(object, getattr(handler, "client_address", None))
    allowed, retry_after = deps.reauth_rate_check(device_id, headers, client_address)
    if not allowed:
        deps.reply_error(
            handler, 429, "rate_limited", "too many reauth attempts",
            headers={"Retry-After": str(retry_after)},
        )
        return
    signature = b""
    if signature_b64:
        with suppress(ValueError, TypeError):
            signature = base64.b64decode(signature_b64, validate=True)
    expected_token_hash = registry.rotation_token_hash(device_id)
    local_install_id = _text(getattr(deps.pairing_store, "install_id", ""))
    verified = reauth.verify_and_consume(
        device_id, challenge, signature,
        install_id=local_install_id or None, repair_tailnet_node=repair_tailnet_node,
    )
    if not verified or expected_token_hash is None:
        new_token: str | None = None
    else:
        try:
            new_token = registry.rotate_token(device_id, expected_token_hash=expected_token_hash)
        except deps.device_registry_error_cls as exc:
            status, code, msg = exc_status_code_msg(exc)
            deps.reply_error(handler, status, code, msg)
            return
    if not verified or not new_token:
        deps.reply_error(handler, 401, "reauth_failed", "reauth failed")
        return
    tailnet_rebind_required = (
        registry.clear_tailnet_node_id(device_id) if repair_tailnet_node else False
    )
    deps.clear_auth_result_cache()
    deps.invalidate_phone_tools_device(handler, device_id, "iphone_credential_changed")
    deps.send_json(handler, {
        "ok": True,
        "device": {"id": device_id, "token": new_token},
        "tailnet_rebind_required": tailnet_rebind_required,
    })


def handle_pair_revoke(
    deps: PairingRouteDeps,
    handler: object,
    *,
    drop_push_device: Callable[[str], object] | None = None,
) -> None:
    registry = deps.device_registry
    if registry is None:
        deps.reply_error(handler, 503, "auth_unavailable")
        return
    try:
        payload = deps.read_json_object(handler)
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    device_id = deps.resolve_self_device_target(handler, payload.get("device_id"))
    if device_id is None:
        return
    revoked = registry.revoke_device(device_id, reason="api")
    if revoked:
        deps.clear_auth_result_cache()
        deps.invalidate_phone_tools_device(handler, device_id, "iphone_pairing_revoked")
    if revoked:
        if drop_push_device is not None:
            with suppress(Exception):
                _ = drop_push_device(device_id)
        elif deps.push_dispatcher is not None:
            with suppress(Exception):
                _ = deps.push_dispatcher.drop_device(device_id=device_id, reason="pair_revoked")
    deps.send_json(handler, {"ok": revoked, "device_id": device_id}, status=200 if revoked else 404)


def handle_pair_rotate_token(deps: PairingRouteDeps, handler: object) -> None:
    registry = deps.device_registry
    if registry is None:
        deps.reply_error(handler, 503, "auth_unavailable")
        return
    try:
        payload = deps.read_json_object(handler)
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    device_id = deps.resolve_self_device_target(handler, payload.get("device_id"))
    if device_id is None:
        return
    auth = cast(object, getattr(handler, "pairling_auth", None))
    expected_token_hash = str(cast(object, getattr(auth, "token_hash", "")) or "")
    try:
        token = registry.rotate_token(device_id, expected_token_hash=expected_token_hash)
    except deps.device_registry_error_cls as exc:
        status, code, msg = exc_status_code_msg(exc)
        deps.reply_error(handler, status, code, msg)
        return
    if token is None:
        deps.reply_error(handler, 404, "device_not_found")
        return
    deps.clear_auth_result_cache()
    deps.invalidate_phone_tools_device(handler, device_id, "iphone_credential_changed")
    deps.send_json(handler, {"ok": True, "device_id": device_id, "token": token})


def handle_pair_bind_node(deps: PairingRouteDeps, handler: object) -> None:
    auth = cast(object, getattr(handler, "pairling_auth", None))
    if auth is None:
        deps.reply_error(handler, 401, "missing_token", "Authorization: Bearer token required")
        return
    device_id = str(cast(object, getattr(auth, "device_id", "")) or "")
    bound = bool(deps.device_registry and deps.device_registry.tailnet_node_id(device_id))
    deps.send_json(handler, {"ok": True, "tailnet_node_id_bound": bound})
