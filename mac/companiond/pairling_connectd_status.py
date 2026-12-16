from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.parse
from typing import Any

from local_control_client import LocalControlClientError, connectd_control_socket_path, request_json

CONNECTD_STATUS_MAX_BYTES = 256 * 1024
PAIRLING_CONNECT_ROUTE_SOURCE = "pairling_connectd"
PAIRLING_CONNECT_ROUTE_KIND = "tailnet"
PAIRLING_CONNECT_FUNNEL_KIND = "funnel"
PAIRLING_CONNECT_PORT = 7773
PAIRLING_CONNECT_FUNNEL_PORT = 443


def fetch_connectd_status(timeout_seconds: float = 1.5, *, port: int | None = None) -> dict[str, Any]:
    fixture = os.environ.get("PAIRLING_TEST_CONNECTD_STATUS_JSON")
    if fixture:
        payload = json.loads(fixture)
        return payload if isinstance(payload, dict) else {}

    # Validate legacy caller-supplied status port, but always use the same-UID
    # Unix listener so internal hook tokens never cross a squattable TCP port.
    if port is not None:
        try:
            status_port = int(port)
        except (TypeError, ValueError):
            return {}
        if not 1 <= status_port <= 65535:
            return {}
    try:
        status, payload = request_json(
            "/status", method="GET", socket_path=connectd_control_socket_path(),
            timeout_seconds=timeout_seconds, max_response_bytes=CONNECTD_STATUS_MAX_BYTES,
        )
    except LocalControlClientError:
        return {}
    return payload if status == 200 else {}


def open_connectd_auth(timeout_seconds: float = 5.0) -> tuple[int, dict[str, Any]]:
    try:
        return request_json(
            "/auth/open", method="POST", socket_path=connectd_control_socket_path(),
            timeout_seconds=timeout_seconds, max_response_bytes=CONNECTD_STATUS_MAX_BYTES,
        )
    except LocalControlClientError as error:
        return 503, {
            "ok": False, "opened": False, "auth_url_present": False,
            "error": {"code": error.code, "message": error.message},
        }


def advertised_pairling_connect_routes(status: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(status, dict) or int(status.get("schema_version") or 0) < 2:
        return []
    if status.get("gateway_healthy") is False or status.get("upstream_reachable") is False:
        return []
    routes = status.get("advertised_routes") or []
    if not isinstance(routes, list):
        return []

    valid_routes: list[dict[str, Any]] = []
    for route in routes:
        if not isinstance(route, dict) or route.get("source") != PAIRLING_CONNECT_ROUTE_SOURCE:
            continue
        kind = route.get("kind")
        if kind not in (PAIRLING_CONNECT_ROUTE_KIND, PAIRLING_CONNECT_FUNNEL_KIND) or route.get("status") != "ready":
            continue
        host = str(route.get("host") or "").strip()
        try:
            port = int(route.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if kind == PAIRLING_CONNECT_FUNNEL_KIND:
            base_url = _sanitized_funnel_base_url(route.get("base_url"), host, port)
            default_id, default_priority = "pairling-connect-funnel", 10
        else:
            if port != PAIRLING_CONNECT_PORT or not _is_tailnet_host(host):
                continue
            base_url = _sanitized_base_url(route.get("base_url"), host, port)
            default_id, default_priority = "pairling-connect-tailnet", 100
        if not base_url:
            continue
        valid_routes.append({
            "id": str(route.get("id") or default_id),
            "kind": kind,
            "source": PAIRLING_CONNECT_ROUTE_SOURCE,
            "priority": int(route.get("priority") or default_priority),
            "base_url": base_url,
            "host": host,
            "port": port,
            "status": "ready",
        })
    valid_routes.sort(key=lambda item: int(item.get("priority") or 0), reverse=True)
    return valid_routes


def preferred_pairling_connect_base_url(status: dict[str, Any]) -> str | None:
    routes = advertised_pairling_connect_routes(status)
    return str(routes[0]["base_url"]) if routes else None


def redacted_connectd_summary(status: dict[str, Any], *, paired_recently: bool | None = None) -> dict[str, Any]:
    is_dict = isinstance(status, dict)
    routes = advertised_pairling_connect_routes(status)
    gw_raw = status.get("gateway_healthy") if is_dict else None
    up_raw = status.get("upstream_reachable") if is_dict else None
    route_ready = bool(routes) and gw_raw is not False and up_raw is not False
    gateway_healthy = bool(gw_raw) if gw_raw is not None else route_ready
    return {
        "schema_version": int(status.get("schema_version") or 0) if is_dict else 0,
        "status": "ready" if route_ready else _degraded_status(status),
        "auth_state": str(status.get("auth_state") or "unknown") if is_dict else "unknown",
        "route_ready": route_ready,
        "route": routes[0] if route_ready else None,
        "auth_url_present": bool(status.get("auth_url_present")) if is_dict else False,
        "tailnet_ip_count": int(status.get("tailnet_ip_count") or 0) if is_dict else 0,
        "tailnet_node_id": _identity_string(status.get("tailnet_node_id")) if is_dict else "",
        "tags": _identity_list(status.get("tags")) if is_dict else [],
        "tailnet_ips": _identity_list(status.get("tailnet_ips")) if is_dict else [],
        "listener_running": bool(status.get("listener_running")) if is_dict else False,
        "upstream_reachable": bool(up_raw) if is_dict else False,
        "gateway_healthy": gateway_healthy,
        "last_gateway_failure": _diagnostic_string(status.get("last_gateway_failure")) if is_dict else "",
        "last_gateway_failure_at": _diagnostic_string(status.get("last_gateway_failure_at")) if is_dict else "",
        "last_route_proof_at": _diagnostic_string(status.get("last_route_proof_at")) if is_dict else "",
        "last_error": _diagnostic_string(status.get("last_error")) if is_dict else "",
        "sse_hub": _redacted_sse_hub(status.get("sse_hub")) if is_dict else None,
        "local_pairing_available": True,
        "next_action": _next_action(status, route_ready, paired_recently=paired_recently),
    }


def _degraded_status(status: dict[str, Any]) -> str:
    if not isinstance(status, dict) or not status:
        return "connectd_unavailable"
    if status.get("auth_state") != "authenticated":
        return "auth_pending" if status.get("auth_url_present") else "auth_unknown"
    if not status.get("listener_running"):
        return "listener_down"
    if not status.get("upstream_reachable"):
        return "upstream_unreachable"
    if status.get("gateway_healthy") is False:
        return "gateway_unhealthy"
    return "no_tailnet_ip" if not status.get("tailnet_ip") else "route_missing"


def _next_action(status: dict[str, Any], route_ready: bool, *, paired_recently: bool | None = None) -> dict[str, str]:
    if route_ready:
        if paired_recently:
            return {"id": "none", "label": "Paired", "message": "This Mac is paired with your iPhone."}
        return {"id": "pair_iphone", "label": "Pair iPhone", "message": "Scan the Mac pairing code in Pairling."}
    if status and status.get("auth_url_present"):
        return {
            "id": "authenticate_pairling_connect",
            "label": "Authenticate Pairling Connect",
            "message": "Approve Pairling Connect in the browser, then recheck this Mac.",
        }
    return {
        "id": "use_local_pairing",
        "label": "Use local pairing",
        "message": "Pair locally now, or retry Pairling Connect after this Mac is ready.",
    }


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, (str, int, float))]


_IDENTITY_SECRET_RE = re.compile(r"(tskey|authkey|client_secret|nlprivate)", re.I)
_AUTH_URL_RE = re.compile(r"https://login\.tailscale\.com/a/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]+")
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.I)
_DIAGNOSTIC_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9._-]+|tskey-[A-Za-z0-9._-]+|[A-Za-z0-9._-]*(?:secret|token)[A-Za-z0-9._-]*)", re.I)
_SSE_HUB_BOOL_KEYS = ("bus_connected",)
_SSE_HUB_INT_KEYS = (
    "active_subscribers", "active_topics", "keep_awake_streams", "latest_dropped",
    "queue_gap_evictions", "lease_evictions", "bus_connects", "bus_disconnects",
    "bus_auth_failures", "broker_watcher_overflows", "broker_reconnects",
)


def _identity_string(value: Any) -> str:
    raw = str(value or "").strip()
    return "[redacted]" if _IDENTITY_SECRET_RE.search(raw) else raw


def _diagnostic_string(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    raw = _AUTH_URL_RE.sub("https://login.tailscale.com/a/[redacted]", raw)
    raw = _BEARER_RE.sub("Bearer [redacted]", raw)
    raw = _IDENTITY_SECRET_RE.sub("[redacted]", raw)
    return _DIAGNOSTIC_SECRET_RE.sub("[redacted]", raw)


def _redacted_sse_hub(value: Any) -> dict[str, bool | int] | None:
    if not isinstance(value, dict):
        return None
    out: dict[str, bool | int] = {}
    for key in _SSE_HUB_BOOL_KEYS:
        if key in value:
            out[key] = bool(value.get(key))
    for key in _SSE_HUB_INT_KEYS:
        if key in value:
            try:
                out[key] = max(0, int(value.get(key) or 0))
            except (TypeError, ValueError):
                out[key] = 0
    return out or None


def _identity_list(value: Any) -> list[str]:
    return [_identity_string(item) for item in _string_list(value)]


def _sanitized_base_url(value: Any, host: str, port: int) -> str | None:
    try:
        parsed = urllib.parse.urlparse(str(value or f"http://{host}:{port}").strip())
    except Exception:
        return None
    if parsed.scheme != "http" or parsed.hostname != host or parsed.port != port:
        return None
    return urllib.parse.urlunparse(("http", f"{host}:{port}", "", "", "", ""))


def _sanitized_funnel_base_url(value: Any, host: str, port: int) -> str | None:
    if not host.endswith(".ts.net") or port != PAIRLING_CONNECT_FUNNEL_PORT:
        return None
    try:
        parsed = urllib.parse.urlparse(str(value or f"https://{host}").strip())
    except Exception:
        return None
    if parsed.scheme != "https" or parsed.hostname != host or parsed.port not in (None, PAIRLING_CONNECT_FUNNEL_PORT):
        return None
    return urllib.parse.urlunparse(("https", host, "", "", "", ""))


def _is_tailnet_host(host: str) -> bool:
    if host.endswith(".ts.net"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")
