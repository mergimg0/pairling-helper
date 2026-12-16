"""Pairing route discovery, pair-start, PSK claim v2, and PSK activation."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol, cast

from http_router import error_payload

_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _text(value: object) -> str:
    return str(value or "").strip()


class _PairingStoreLike(Protocol):
    @property
    def install_id(self) -> str: ...
    def start_pair(self, **kwargs: object) -> object: ...
    def pairing_purpose(self, pair_id: str) -> str | None: ...
    def psk_claim_pair(self, **kwargs: object) -> object: ...
    def pending_psk_activation_context(self, *, pair_id: str, device_id: str) -> object: ...
    def activate_psk_claim(self, **kwargs: object) -> object: ...


class _ReauthStoreLike(Protocol):
    @property
    def ttl_seconds(self) -> int: ...
    def issue_challenge(self, device_id: str) -> str: ...
    def verify_and_consume(
        self,
        device_id: str,
        challenge: str,
        signature: bytes,
        *,
        install_id: str | None = None,
        repair_tailnet_node: bool = False,
    ) -> bool: ...


class _DeviceRegistryLike(Protocol):
    def rotation_token_hash(self, device_id: str) -> str | None: ...
    def rotate_token(self, device_id: str, *, expected_token_hash: str) -> str | None: ...
    def clear_tailnet_node_id(self, device_id: str) -> bool: ...
    def revoke_device(self, device_id: str, *, reason: str) -> bool: ...
    def tailnet_node_id(self, device_id: str) -> str | None: ...


class _PushDispatcherLike(Protocol):
    def complete_remote_pairing_notification(self, *, pair_id: str, device_id: str) -> object: ...
    def mark_remote_pairing_notification_pending(self, *, pair_id: str, device_id: str) -> object: ...
    def drop_device(self, *, device_id: str, reason: str) -> object: ...
    def broadcast_alert(self, **kwargs: object) -> object: ...


@dataclass(frozen=True, slots=True)
class PairingRouteDeps:
    port: int
    default_pair_ttl_seconds: int
    default_smoke_lease_ttl_seconds: int
    pairing_store: _PairingStoreLike | None
    reauth_store: _ReauthStoreLike | None
    device_registry: _DeviceRegistryLike | None
    push_dispatcher: _PushDispatcherLike | None
    pairing_error_cls: type[Exception]
    device_registry_error_cls: type[Exception]
    reply_error: Callable[..., None]
    read_json_object: Callable[[object], Mapping[str, object]]
    send_json: Callable[..., None]
    resolve_self_device_target: Callable[[object, object], str | None]
    invalidate_phone_tools_device: Callable[[object, str, str], None]
    client_address_host: Callable[[object], str]
    request_rate_check: Callable[..., tuple[bool, int]]
    pairing_rate_check: Callable[..., tuple[bool, int]]
    reauth_rate_check: Callable[[str, object, object], tuple[bool, int]]
    pairing_terminal_permissions_error: Callable[[], dict[str, object] | None]
    request_origin_key: Callable[[object, object], str]
    funnel_origin_request: Callable[[object, object], bool]
    pair_claim_requires_app_attest: Callable[[object, object], bool]
    relay_claim_assurance: Callable[[], tuple[bool, object]]
    pairdrop_gateway_provenance_ok: Callable[[object, object], bool]
    loopback_client_address: Callable[[object], bool]
    clear_auth_result_cache: Callable[[], None]
    fetch_connectd_status: Callable[..., object] | None
    advertised_pairling_connect_routes: Callable[[object], list[dict[str, object]]] | None
    tailnet_ip: Callable[[], str | None]
    lan_ips: Callable[[], Sequence[str]]
    bonjour_hostname: Callable[[str], str | None]
    bind_host: Callable[[], str]


def exc_status_code_msg(exc: Exception) -> tuple[int, str, str]:
    raw_status = cast(object, getattr(exc, "status", 400))
    status = raw_status if isinstance(raw_status, int) else 400
    code = str(cast(object, getattr(exc, "code", "error")))
    message = str(cast(object, getattr(exc, "message", str(exc))))
    return status, code, message


def _int_or(raw: object, default: int) -> int:
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    return int(str(raw))


def _route_priority(item: Mapping[str, object]) -> int:
    raw = item.get("priority")
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else 0


def pairling_connect_routes(deps: PairingRouteDeps) -> list[dict[str, object]]:  # allow-wire-dict
    if deps.fetch_connectd_status is None or deps.advertised_pairling_connect_routes is None:
        return []
    with suppress(Exception):
        return deps.advertised_pairling_connect_routes(
            deps.fetch_connectd_status(timeout_seconds=0.7),
        )
    return []


def pairing_host_chain(
    deps: PairingRouteDeps, connect_routes: Sequence[Mapping[str, object]],
) -> list[str]:
    hosts: list[str] = []
    for route in connect_routes:
        host = route.get("host")
        if isinstance(host, str) and host:
            hosts.append(host)
    tailnet_name = os.environ.get("PAIRLING_TAILNET_HOST")
    if tailnet_name:
        hosts.append(tailnet_name)
    tailnet_ip = deps.tailnet_ip()
    if tailnet_ip:
        hosts.append(tailnet_ip)
    hosts.extend(deps.lan_ips()[:2])
    hostname = deps.bonjour_hostname(os.environ.get("PAIRLING_HOSTNAME") or os.uname().nodename)
    if hostname:
        hosts.append(hostname)
    seen: set[str] = set()
    deduped: list[str] = []
    for host in hosts:
        if host and host not in seen:
            seen.add(host)
            deduped.append(host)
    return deduped or ["127.0.0.1"]


def pairing_runtime_routes(
    deps: PairingRouteDeps,
    host_chain: Sequence[str],
    connect_routes: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:  # allow-wire-dict
    routes: list[dict[str, object]] = []
    seen_base_urls: set[str] = set()
    for route in connect_routes:
        base_url = route.get("base_url")
        if isinstance(base_url, str) and base_url not in seen_base_urls:
            seen_base_urls.add(base_url)
            routes.append(dict(route))
    loopback_only = deps.bind_host() in ("127.0.0.1", "::1")
    for host in host_chain:
        if not host:
            continue
        kind = (
            "tailnet" if host.startswith("100.") or host.endswith(".ts.net")
            else "bonjour" if host.endswith(".local")
            else "lan"
        )
        if loopback_only and kind in ("lan", "bonjour"):
            continue
        base_url = f"http://{host}:{deps.port}"
        if base_url in seen_base_urls:
            continue
        seen_base_urls.add(base_url)
        routes.append({
            "id": f"{kind}-fallback",
            "kind": kind,
            "source": "pairlingd",
            "priority": 30 if kind == "bonjour" else 40 if kind == "lan" else 60,
            "base_url": base_url,
            "host": host,
            "port": deps.port,
            "status": "fallback",
        })
    routes.sort(key=_route_priority, reverse=True)
    return routes


def handle_pair_start(deps: PairingRouteDeps, handler: object) -> None:
    store = deps.pairing_store
    if store is None:
        deps.reply_error(handler, 503, "pairing_unavailable", "Pairing store is unavailable")
        return
    client_address = cast(object, getattr(handler, "client_address", None))
    server = cast(object, getattr(handler, "server", None))
    peer = deps.client_address_host(client_address)
    if not peer and bool(getattr(server, "pairling_local_control", False)):
        peer = "local-control"
    allowed, retry_after = deps.request_rate_check(f"pair_start:{peer or 'unknown'}", max_per_min=5)
    if not allowed:
        deps.reply_error(
            handler, 429, "rate_limited", "too many pair starts",
            headers={"Retry-After": str(retry_after)},
        )
        return
    try:
        payload = deps.read_json_object(handler)
        ttl = _int_or(payload.get("ttl_seconds"), deps.default_pair_ttl_seconds)
        purpose = _text(payload.get("purpose"))
        start_kwargs: dict[str, object] = {"ttl_seconds": ttl}
        if "role" in payload:
            raise ValueError("interactive pairing role is not configurable")
        if purpose:
            raw_scopes = payload.get("scopes")
            scopes_val: list[str] | None = None
            if raw_scopes is not None:
                if not isinstance(raw_scopes, list):
                    raise ValueError("scopes must be a list of non-empty strings")
                raw_scope_list = cast(list[object], raw_scopes)
                if not all(isinstance(s, str) and s for s in raw_scope_list):
                    raise ValueError("scopes must be a list of non-empty strings")
                scopes_val = [str(s) for s in raw_scope_list]
            start_kwargs["purpose"] = purpose
            start_kwargs["scopes"] = scopes_val
            start_kwargs["lease_ttl_seconds"] = _int_or(
                payload.get("lease_ttl_seconds"), deps.default_smoke_lease_ttl_seconds,
            )
        if purpose != "runtime_truth_smoke":
            permission_error = deps.pairing_terminal_permissions_error()
            if permission_error is not None:
                deps.send_json(handler, permission_error, status=409)
                return
        started = store.start_pair(**start_kwargs)
        bonjour = {
            "ok": False,
            "reason": (
                "smoke_pairing_not_advertised"
                if purpose == "runtime_truth_smoke"
                else "out_of_band_pairing_required"
            ),
        }
        connect_routes = pairling_connect_routes(deps)
    except deps.pairing_error_cls as exc:
        status, code, msg = exc_status_code_msg(exc)
        deps.reply_error(handler, status, code, msg)
        return
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return

    pair_id = cast(object, getattr(started, "pair_id", None))
    secret = cast(object, getattr(started, "secret", None))
    attest_challenge = cast(object, getattr(started, "attest_challenge", None))
    mac_ake_pub = cast(object, getattr(started, "mac_ake_pub", None))
    role = cast(object, getattr(started, "role", None))
    deps.send_json(handler, {
        "ok": True,
        "pair_id": pair_id,
        "secret": secret,
        "attest_challenge": attest_challenge,
        "mac_ake_pub": mac_ake_pub,
        "expires_at": cast(object, getattr(started, "expires_at", None)),
        "install_id": cast(object, getattr(started, "install_id", None)),
        "runtime_port": deps.port,
        "purpose": cast(object, getattr(started, "purpose", None)),
        "role": role,
        "lease_expires_at": cast(object, getattr(started, "lease_expires_at", None)),
        "pair_service": {
            "type": cast(object, getattr(started, "service_type", None)),
            "txt": cast(object, getattr(started, "txt", None)),
            "runtime_api_advertised": bool(connect_routes),
            "bonjour": bonjour,
            "routes": connect_routes,
        },
        "claim": {
            "url": "https://pairling.dev/pair/",
            "pair_id": pair_id,
            "secret": secret,
            "attest_challenge": attest_challenge,
            "mac_ake_pub": mac_ake_pub,
            "role": role,
            "pv": "2",
        },
    })


def handle_pair_psk_claim_v2(
    deps: PairingRouteDeps,
    handler: object,
    *,
    host_chain_fn: Callable[[], list[str]],
    runtime_routes_fn: Callable[[list[str]], Sequence[Mapping[str, object]]],
) -> None:
    store = deps.pairing_store
    if store is None:
        deps.reply_error(handler, 503, "pairing_unavailable", "Pairing store is unavailable")
        return
    try:
        payload = deps.read_json_object(handler)
        if payload.get("seal_proof_secret") is not True:
            raise deps.pairing_error_cls(
                "upgrade_required", 426,
                "this Pairling version requires sealed proof credentials",
            )
        if payload.get("activation_contract") != "pairling.psk.activate.v1":
            raise deps.pairing_error_cls(
                "upgrade_required", 426,
                "update Pairling on this iPhone before pairing with this Mac",
            )
        if "attested_claim_ticket" in payload:
            raise deps.pairing_error_cls(
                "plaintext_attested_claim_forbidden", 400,
                "v2 pairing requires an encrypted relay claim ticket",
            )
        raw_pv = payload.get("pv")
        if isinstance(raw_pv, bool) or not isinstance(raw_pv, int):
            raise deps.pairing_error_cls(
                "psk_request_binding_invalid", 400,
                "v2 pairing requires an integer protocol version",
            )
        if "direct_attest_object" in payload and not isinstance(
            payload.get("direct_attest_object"), Mapping,
        ):
            raise deps.pairing_error_cls(
                "psk_request_binding_invalid", 400, "v2 direct attestation must be an object",
            )
        pair_id = str(payload.get("pair_id") or "")
        pair_digest = hashlib.sha256(pair_id.encode("utf-8")).hexdigest()[:24]
        headers = cast(object, getattr(handler, "headers", {}))
        client_address = cast(object, getattr(handler, "client_address", None))
        origin_digest = deps.request_origin_key(headers, client_address)
        for rate_key in (f"pair_psk:source:{origin_digest}", f"pair_psk:pair:{pair_digest}"):
            allowed, retry_after = deps.pairing_rate_check(rate_key, max_per_min=5)
            if not allowed:
                deps.reply_error(
                    handler, 429, "rate_limited", "too many psk claims",
                    headers={"Retry-After": str(retry_after)},
                )
                return
        purpose = store.pairing_purpose(pair_id)
        if purpose != "runtime_truth_smoke":
            permission_error = deps.pairing_terminal_permissions_error()
            if permission_error is not None:
                deps.send_json(handler, permission_error, status=409)
                return
        host_chain = host_chain_fn()
        runtime_routes = runtime_routes_fn(list(host_chain))
        transport = (
            "pairling-connect"
            if any(
                route.get("source") == "pairling_connectd" and route.get("status") == "ready"
                for route in runtime_routes
            )
            else "http-local"
        )
        funnel_origin = deps.funnel_origin_request(headers, client_address)
        require_direct_attest = deps.pair_claim_requires_app_attest(headers, client_address)
        relay_required, relay_claim_verifier = deps.relay_claim_assurance()
        raw_direct = payload.get("direct_attest_object")
        sealed_claim = store.psk_claim_pair(
            pair_id=pair_id,
            b_pub_b64=str(payload.get("b_pub") or ""),
            confirm_b64=str(payload.get("confirm") or ""),
            device_name=str(payload.get("device_name") or "Pairling iPhone"),
            role=payload.get("role") if "role" in payload else None,
            host_chain=host_chain,
            se_public_key_der=payload.get("se_public_key_der") if "se_public_key_der" in payload else None,
            attest_object=dict(cast(Mapping[str, object], raw_direct)) if isinstance(raw_direct, Mapping) else None,
            attest_key_id=payload.get("attest_key_id") if "attest_key_id" in payload else None,
            attest_environment=payload.get("attest_environment") if "attest_environment" in payload else None,
            enc_attested_claim_ticket=(
                payload.get("enc_attested_claim_ticket") if "enc_attested_claim_ticket" in payload else None
            ),
            attested_claim_ticket_nonce=(
                payload.get("attested_claim_ticket_nonce") if "attested_claim_ticket_nonce" in payload else None
            ),
            relay_device_id=payload.get("relay_device_id") if "relay_device_id" in payload else None,
            relay_required=relay_required,
            relay_claim_verifier=relay_claim_verifier,
            funnel_origin=funnel_origin,
            require_direct_attest=require_direct_attest,
            seal_proof_secret=True,
            request_contract=payload.get("request_contract") if "request_contract" in payload else None,
            request_binding=payload.get("request_binding") if "request_binding" in payload else None,
            protocol_version=raw_pv,
            activation_contract=str(payload.get("activation_contract") or ""),
            runtime_routes=runtime_routes,
            transport=transport,
        )
    except deps.pairing_error_cls as exc:
        status, code, msg = exc_status_code_msg(exc)
        deps.reply_error(handler, status, code, msg)
        return
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    response_payload = cast(object, getattr(sealed_claim, "response_payload", None))
    if response_payload is not None:
        deps.send_json(handler, response_payload)
        return
    deps.reply_error(
        handler, 503, "pair_response_unsigned",
        "The Mac could not produce a verified pairing response.",
    )


def handle_pair_psk_activate(deps: PairingRouteDeps, handler: object) -> None:
    store = deps.pairing_store
    if store is None:
        deps.reply_error(handler, 503, "pairing_unavailable", "Pairing store is unavailable")
        return
    push = deps.push_dispatcher
    pair_id = ""
    device_id = ""
    remote_activation = False
    remote_notification_marker_created = False

    def clear_remote_notification_marker() -> None:
        nonlocal remote_notification_marker_created
        if not remote_notification_marker_created or push is None:
            return
        with suppress(Exception):
            _ = push.complete_remote_pairing_notification(pair_id=pair_id, device_id=device_id)
        remote_notification_marker_created = False

    try:
        payload = deps.read_json_object(handler)
        pair_id = str(payload.get("pair_id") or "")
        device_id = str(payload.get("device_id") or "")
        activation_nonce = str(payload.get("activation_nonce") or "")
        token_hash = str(payload.get("token_hash") or "")
        activation_proof = str(payload.get("activation_proof") or "")
        if (
            not pair_id or not device_id or not activation_nonce
            or not _HEX64_RE.fullmatch(token_hash)
            or not _HEX64_RE.fullmatch(activation_proof)
        ):
            raise ValueError("activation payload is incomplete")
        pair_digest = hashlib.sha256(pair_id.encode("utf-8")).hexdigest()[:24]
        headers = cast(object, getattr(handler, "headers", {}))
        client_address = cast(object, getattr(handler, "client_address", None))
        trusted_gateway = deps.pairdrop_gateway_provenance_ok(headers, client_address)
        remote_activation = trusted_gateway or not deps.loopback_client_address(client_address)
        origin_digest = deps.request_origin_key(headers, client_address)
        for rate_key in (
            f"pair_psk_activate:source:{origin_digest}",
            f"pair_psk_activate:pair:{pair_digest}",
        ):
            allowed, retry_after = deps.pairing_rate_check(rate_key, max_per_min=10)
            if not allowed:
                deps.reply_error(
                    handler, 429, "rate_limited", "too many pairing activations",
                    headers={"Retry-After": str(retry_after)},
                )
                return
        pending_activation = store.pending_psk_activation_context(
            pair_id=pair_id, device_id=device_id,
        )
        if (
            pending_activation is not None
            and getattr(pending_activation, "purpose", None) != "runtime_truth_smoke"
        ):
            permission_error = deps.pairing_terminal_permissions_error()
            if permission_error is not None:
                deps.send_json(handler, permission_error, status=409)
                return
        if push is not None:
            try:
                if not remote_activation:
                    pending_reader = cast(
                        Callable[..., object] | None,
                        getattr(push, "remote_pairing_notification_pending", None),
                    )
                    if callable(pending_reader):
                        remote_activation = bool(
                            pending_reader(pair_id=pair_id, device_id=device_id),
                        )
            except Exception:  # noqa: BLE001 - fail closed when security notification state is unreadable
                deps.reply_error(
                    handler, 503, "push_notification_pending",
                    "pairing cannot continue until its security notification is durable",
                )
                return
        elif remote_activation:
            deps.reply_error(
                handler, 503, "push_notification_pending",
                "pairing cannot continue until its security notification is durable",
            )
            return

        before_activation: Callable[[], None] | None = None
        if remote_activation:
            assert push is not None
            push_active = push

            def persist_remote_notification_marker() -> None:
                nonlocal remote_notification_marker_created
                try:
                    _ = push_active.mark_remote_pairing_notification_pending(
                        pair_id=pair_id, device_id=device_id,
                    )
                except Exception as exc:
                    raise deps.pairing_error_cls(
                        "push_notification_pending", 503,
                        "pairing cannot continue until its security notification is durable",
                    ) from exc
                remote_notification_marker_created = True

            before_activation = persist_remote_notification_marker

        activated = store.activate_psk_claim(
            pair_id=pair_id, device_id=device_id, activation_nonce=activation_nonce,
            token_hash=token_hash, activation_proof=activation_proof,
            before_activation=before_activation,
        )
        if remote_activation and not remote_notification_marker_created:
            raise RuntimeError("remote activation did not persist its notification marker")
        deps.clear_auth_result_cache()
    except deps.pairing_error_cls as exc:
        clear_remote_notification_marker()
        status, code, msg = exc_status_code_msg(exc)
        response = error_payload(code, msg)
        act_res = cast(object, getattr(exc, "activation_result", None))
        if isinstance(act_res, Mapping):
            response.update(cast(Mapping[str, object], act_res))
            response["error"] = {"code": code, "message": msg}
        deps.send_json(handler, response, status=status)
        return
    except ValueError as exc:
        deps.reply_error(handler, 400, "bad_request", str(exc))
        return
    except Exception:  # noqa: BLE001 - rollback marker and return retryable 503
        clear_remote_notification_marker()
        deps.reply_error(
            handler, 503, "pair_activation_failed", "pairing activation could not be completed",
        )
        return

    superseded_ids = cast(Sequence[str], getattr(activated, "superseded_device_ids", ()) or ())
    if superseded_ids:
        try:
            if push is None:
                raise RuntimeError("push dispatcher unavailable")
            for superseded_device_id in superseded_ids:
                cleanup = push.drop_device(device_id=superseded_device_id, reason="pair_superseded")
                if not isinstance(cleanup, Mapping) or cast(Mapping[str, object], cleanup).get("ok") is not True:
                    raise RuntimeError("push cleanup did not confirm success")
        except Exception:  # noqa: BLE001 - withhold ack until revoked push tokens are cleared
            deps.reply_error(
                handler, 503, "push_cleanup_pending",
                "pairing is active but notification cleanup is still pending",
            )
            return

    if remote_activation:
        try:
            if push is None:
                raise RuntimeError("push dispatcher unavailable")
            remote_event_id = "remote_join:" + hashlib.sha256(
                f"{pair_id}\0{device_id}".encode("utf-8"),
            ).hexdigest()[:32]
            broadcast = push.broadcast_alert(
                exclude_device_id=device_id, exclude_device_ids=superseded_ids,
                event_id=remote_event_id, kind="remote_join", route="pairling-connect",
                title="New device paired remotely",
                body="A device joined this Mac through Pairling Connect.",
                pairling_extra={"source": "pairing_activation"},
            )
            if not isinstance(broadcast, Mapping):
                raise RuntimeError("remote join notification was not durably recorded")
            raw_errs = cast(Mapping[str, object], broadcast).get("persistence_errors")
            if isinstance(raw_errs, (int, float)) and int(raw_errs) > 0:
                raise RuntimeError("remote join notification was not durably recorded")
            _ = push.complete_remote_pairing_notification(pair_id=pair_id, device_id=device_id)
        except Exception:  # noqa: BLE001 - withhold ack until remote-join alert is durable
            deps.reply_error(
                handler, 503, "push_notification_pending",
                "pairing is active but its security notification is still pending",
            )
            return

    activation_result = cast(object, getattr(activated, "activation_result", None))
    if not isinstance(activation_result, Mapping):
        deps.reply_error(
            handler, 503, "activation_result_unavailable",
            "pairing activation result could not be authenticated",
        )
        return
    deps.send_json(handler, activation_result)
