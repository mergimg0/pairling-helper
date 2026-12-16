"""Declarative HTTP routing, scope lookup, path-segment parsing, and error envelopes.

Replaces the 144-deep if/elif chain in Handler._dispatch, the 150-line CC=93
_required_scopes_for_request ladder, 8 duplicate path-segment parsers, and
hundreds of inline `{"ok": False, "error": {...}}` dict literals.
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from typing import Final, Literal, cast
from urllib.parse import unquote

from daemon_types import ApiError
from http_route_tables import (
    COMPOSE_SYNC_PATHS as COMPOSE_SYNC_PATHS,
    EXACT_DISPATCH_TABLE as EXACT_DISPATCH_TABLE,
    EXACT_SCOPES as _EXACT_SCOPES,
    FILES_DELETE as _FILES_DELETE,
    FILES_READ as _FILES_READ,
    FILES_WRITE as _FILES_WRITE,
    GET_VS_WRITE_SCOPES as _GET_VS_WRITE_SCOPES,
    INTERNAL_DISPATCH_TABLE as INTERNAL_DISPATCH_TABLE,
    LOCAL_CONTROL_GET_DISPATCH as LOCAL_CONTROL_GET_DISPATCH,
    LOCAL_CONTROL_POST_DISPATCH as LOCAL_CONTROL_POST_DISPATCH,
    LOCAL_FILEPROVIDER_ROOTS_PATH as LOCAL_FILEPROVIDER_ROOTS_PATH,
    MANIFEST_READ as _MANIFEST_READ,
    METHOD_EXACT_SCOPES as _METHOD_EXACT_SCOPES,
    PAIR_ADMIN as _PAIR_ADMIN,
    PAIR_BIND_NODE_PATH as PAIR_BIND_NODE_PATH,
    PAIR_START_PATH as PAIR_START_PATH,
    ROUTEZ_PATH as ROUTEZ_PATH,
    SESSION_SPAWN as _SESSION_SPAWN,
    SESSIONS_READ as _SESSIONS_READ,
    TRANSCRIPT_READ as _TRANSCRIPT_READ,
    ExactRouteTarget as ExactRouteTarget,
)

type QueryMap = dict[str, list[str]]
type MethodMode = Literal["any", "GET", "POST", "DELETE", "GET_OR_POST"]


def error_payload(
    code: str,
    message: str | None = None,
    extra: Mapping[str, object] | None = None,
    *,
    error_fields: Mapping[str, object] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Build the canonical Pairling JSON error envelope."""
    err_obj: dict[str, object] = {"code": code}
    if message is not None:
        err_obj["message"] = message
    if error_fields:
        err_obj.update(error_fields)
    body: dict[str, object] = {"ok": False, "error": err_obj}
    if extra:
        body.update(extra)
    return body


def extract_path_segment(
    path: str,
    prefix: str,
    suffix: str = "",
    *,
    exclude: frozenset[str] = frozenset(),
) -> str | None:
    """Extract one non-empty slash-free segment between `prefix` and `suffix`."""
    if not path.startswith(prefix):
        return None
    if suffix:
        if not path.endswith(suffix) or len(path) < len(prefix) + len(suffix):
            return None
        inner = path[len(prefix) : -len(suffix)].strip("/")
    else:
        inner = path[len(prefix) :].strip("/")
    if not inner or "/" in inner or inner in exclude:
        return None
    return inner


def pairdrop_file_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/files/", exclude=frozenset({"batch-delete"}))


def prompt_preset_slug(path: str) -> str | None:
    return extract_path_segment(path, "/prompt-presets/")


def pairdrop_file_content_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/files/", "/content")


def pairdrop_file_thumbnail_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/files/", "/thumbnail")


def pairdrop_attach_file_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/files/", "/attach")


def pairdrop_file_update_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/files/", "/update")


def pairdrop_upload_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/uploads/")


def pairdrop_upload_bytes_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/uploads/", "/bytes")


def pairdrop_upload_complete_id(path: str) -> str | None:
    return extract_path_segment(path, "/pairdrop/uploads/", "/complete")


def is_pairdrop_upload_path(path: str) -> bool:
    return (
        path == "/pairdrop/uploads"
        or pairdrop_upload_id(path) is not None
        or pairdrop_upload_bytes_id(path) is not None
        or pairdrop_upload_complete_id(path) is not None
    )


def is_pairdrop_mutation(path: str, method: str) -> bool:
    upper = method.upper()
    if upper == "POST":
        return (
            path in _PAIRDROP_POST_MUTATIONS
            or pairdrop_attach_file_id(path) is not None
            or pairdrop_file_update_id(path) is not None
            or pairdrop_upload_complete_id(path) is not None
        )
    if upper == "DELETE":
        return pairdrop_file_id(path) is not None or pairdrop_upload_id(path) is not None
    if upper == "PUT":
        return pairdrop_upload_bytes_id(path) is not None
    return False


_PAIRDROP_POST_MUTATIONS: Final[frozenset[str]] = frozenset(
    {
        "/pairdrop/files",
        "/pairdrop/folders",
        "/pairdrop/files/batch-delete",
        "/pairdrop/maintenance/cleanup-partials",
        "/pairdrop/uploads",
    }
)


def required_scopes_for_request(path: str, method: str) -> set[str]:
    """Return required bearer token scopes for `(path, method)` in O(1) for static routes."""
    upper = method.upper()
    exact_pair = _METHOD_EXACT_SCOPES.get((upper, path))
    if exact_pair is not None:
        return set(exact_pair)

    if path.startswith("/pairdrop/"):
        if pairdrop_file_update_id(path) is not None and upper == "POST":
            return set(_FILES_WRITE)
        if (
            pairdrop_file_content_id(path) is not None
            or pairdrop_file_thumbnail_id(path) is not None
        ) and upper == "GET":
            return set(_FILES_READ)
        if pairdrop_file_id(path) is not None:
            if upper == "GET":
                return set(_FILES_READ)
            if upper == "DELETE":
                return set(_FILES_DELETE)
        if pairdrop_attach_file_id(path) is not None and upper == "POST":
            return set(_FILES_WRITE)
        if is_pairdrop_upload_path(path):
            return set(_FILES_WRITE)

    split = _GET_VS_WRITE_SCOPES.get(path)
    if split is not None:
        return set(split[0] if upper == "GET" else split[1])

    exact = _EXACT_SCOPES.get(path)
    if exact is not None:
        return set(exact)

    if path.startswith("/sessions/race/"):
        return set(_SESSION_SPAWN if path.endswith("/finish") else _SESSIONS_READ)
    if path.startswith("/sessions/") and path.endswith("/export"):
        return set(_TRANSCRIPT_READ)
    if path.startswith(("/pair/", "/pickers/", "/mirror/")):
        return set(_PAIR_ADMIN)
    if prompt_preset_slug(path) is not None:
        return set(_FILES_DELETE if upper == "DELETE" else _MANIFEST_READ)
    if path.startswith(("/workstate", "/model-status", "/substrate")):
        return set(_SESSIONS_READ)
    return set(_SESSIONS_READ if upper == "GET" else _PAIR_ADMIN)


def resolve_dynamic_route(path: str, method: str) -> tuple[str, tuple[str, ...]] | None:
    """Resolve dynamic parameterized routes into `(handler_method_name, extra_args)`."""
    upper = method.upper()
    slug = prompt_preset_slug(path)
    if slug is not None:
        return (
            "_handle_prompt_preset_delete" if upper == "DELETE" else "_handle_prompt_preset_read",
            (slug,),
        )
    if path.startswith("/sessions/race/") and path.endswith("/finish"):
        if upper != "POST":
            raise ApiError(405, "method_not_allowed", "race finish requires POST")
        return ("_handle_race_finish", (path.split("/")[3],))
    if path.startswith("/sessions/race/") and path.count("/") == 3:
        return ("_handle_race_status", (path.split("/")[3],))
    if path.startswith("/pairdrop/"):
        return ("_route_pairdrop_path", (path,))
    if path.startswith("/pickers/memory/"):
        return ("_handle_pickers_memory_one", (path[len("/pickers/memory/") :],))
    if path.startswith("/pickers/mcp/") and path.endswith("/restart"):
        raw_name = unquote(path[len("/pickers/mcp/") : -len("/restart")]).strip("/")
        return ("_handle_pickers_mcp_restart", (raw_name,))
    if path.startswith("/sessions/") and path.endswith("/export"):
        sid = unquote(path[len("/sessions/") : -len("/export")])
        return ("_handle_session_export", (sid,))
    return None


def max_body_bytes_for_request(
    path: str,
    method: str,
    *,
    funnel_origin: bool,
    default_bytes: int,
    funnel_bytes: int,
    upload_bytes: int,
    compose_bytes: int,
    pairdrop_small_bytes: int,
    pairdrop_chunk_bytes: int,
) -> int:
    """Compute exact request body limit for a route without nested dispatch branches."""
    if funnel_origin and method == "POST":
        return funnel_bytes
    if path == "/upload":
        return upload_bytes
    if method == "POST" and path in COMPOSE_SYNC_PATHS:
        return compose_bytes
    if method == "POST" and path == "/pairdrop/files":
        return pairdrop_small_bytes
    if method == "PUT" and pairdrop_upload_bytes_id(path) is not None:
        return pairdrop_chunk_bytes
    return default_bytes


def dispatch_exact_target(
    handler: object,
    target: ExactRouteTarget,
    query: QueryMap,
    method: str,
    *,
    send_method_error: Callable[[int, str], None],
    track_live_stream: Callable[[], AbstractContextManager[object]],
) -> None:
    """Invoke a resolved ExactRouteTarget on `handler`."""
    upper = method.upper()
    if target.only_http_method is not None and upper != target.only_http_method:
        send_method_error(405, f"{target.only_http_method} required")
        return
    chosen_name = (
        target.post_method_name if (target.post_method_name and upper == "POST") else target.method_name
    )
    fn_obj = cast(object, getattr(handler, chosen_name))
    if not callable(fn_obj):
        raise ApiError(500, "internal_error", "internal runtime error")
    kwargs = dict(target.extra_kwargs)
    if target.track_live_stream:
        with track_live_stream():
            _ = fn_obj(query, **kwargs) if target.takes_query else fn_obj(**kwargs)
        return
    _ = fn_obj(query, **kwargs) if target.takes_query else fn_obj(**kwargs)
