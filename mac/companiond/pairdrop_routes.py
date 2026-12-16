"""Strictly typed PairDrop HTTP routing, validation, error classification, and projections.

Collapses the 160-LOC if/elif route tree, duplicated error-code tables, public
payload projections, chunk-offset parsing, and SSE framing from Handler into
pure, zero-dependency Python 3.12 stdlib helpers.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal, cast

import http_router

CONTENT_RANGE_RE: Final[re.Pattern[str]] = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)")
DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"\d+")
PAIRDROP_FILE_ID_RE: Final[re.Pattern[str]] = re.compile(r"pd_[a-f0-9]{32}")
SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"[a-f0-9]{64}")

PAIRDROP_INLINE_FILE_EVENT_TYPES: Final[frozenset[str]] = frozenset({
    "created",
    "published",
    "folder_created",
    "uploaded",
    "committed",
    "updated",
    "upload_session_committed",
    "upload_session_recovered",
})

_UPLOAD_SESSION_PUBLIC_KEYS: Final[tuple[str, ...]] = (
    "upload_id",
    "file_id",
    "display_name",
    "original_name",
    "content_type",
    "total_byte_count",
    "expected_sha256",
    "verified_offset",
    "state",
    "last_error",
    "created_at",
    "updated_at",
    "expires_at",
)

_PAIRDROP_FILE_PUBLIC_KEYS: Final[tuple[str, ...]] = (
    "id",
    "parent_id",
    "kind",
    "display_name",
    "content_type",
    "byte_size",
    "sha256",
    "source_route",
    "source_provider",
    "source_repository",
    "source_session_id",
    "created_at",
    "updated_at",
    "deleted_at",
    "last_opened_at",
    "tags",
    "ocr_text",
)

_NOT_FOUND_CODES: Final[frozenset[str]] = frozenset({
    "not_found",
    "deleted",
    "missing_object",
    "upload_not_found",
    "attachment_not_found",
    "thumbnail_unavailable",
})

_CONFLICT_CODES: Final[frozenset[str]] = frozenset({
    "byte_size_mismatch",
    "sha256_mismatch",
    "object_escape",
})

_STATUS_OVERRIDES: Final[dict[str, tuple[int, str]]] = {
    "transfer_too_large": (413, "PairDrop file exceeds the configured transfer limit"),
    "insufficient_storage": (507, "PairDrop does not have enough reserved free space"),
    "free_space_unavailable": (503, "PairDrop could not verify free disk space"),
}


@dataclass(frozen=True, slots=True)
class PairDropDispatch:
    handler_method: str
    args: tuple[object, ...]
    kind: Literal["dispatch"] = "dispatch"


@dataclass(frozen=True, slots=True)
class PairDropMethodNotAllowed:
    message: str
    kind: Literal["method_not_allowed"] = "method_not_allowed"


@dataclass(frozen=True, slots=True)
class PairDropNotFound:
    message: str = "PairDrop route not found"
    kind: Literal["not_found"] = "not_found"


type PairDropRoute = PairDropDispatch | PairDropMethodNotAllowed | PairDropNotFound


@dataclass(frozen=True, slots=True)
class CreateUploadSessionArgs:
    filename: str
    content_type: str
    total_byte_count: object
    expected_sha256: str
    create_idempotency_key: object
    deduplicate: bool


@dataclass(frozen=True, slots=True)
class UpdateFileArgs:
    display_name: str | None
    tags: object
    parent_id: str | None
    clear_parent: bool
    extra_kwargs: dict[str, object]


_EXACT_PAIRDROP_ROUTES: Final[dict[str, tuple[tuple[frozenset[str], str, bool], ...]]] = {
    "/pairdrop/files": (
        (frozenset({"GET"}), "_handle_pairdrop_list", True),
        (frozenset({"POST"}), "_handle_pairdrop_upload", True),
    ),
    "/pairdrop/folders": ((frozenset({"POST"}), "_handle_pairdrop_create_folder", False),),
    "/pairdrop/files/batch-delete": ((frozenset({"POST"}), "_handle_pairdrop_batch_delete", False),),
    "/pairdrop/events": ((frozenset({"GET"}), "_handle_pairdrop_events", True),),
    "/pairdrop/events-stream": ((frozenset({"GET"}), "_handle_pairdrop_events_stream", True),),
    "/pairdrop/maintenance/cleanup-partials": ((frozenset({"POST"}), "_handle_pairdrop_cleanup", True),),
    "/pairdrop/uploads": ((frozenset({"POST"}), "_handle_pairdrop_upload_session_create", False),),
}

_DYNAMIC_PAIRDROP_ROUTES: Final[
    tuple[tuple[Callable[[str], str | None], tuple[tuple[frozenset[str], str, bool], ...], str], ...]
] = (
    (http_router.pairdrop_file_content_id, ((frozenset({"GET", "HEAD"}), "_handle_pairdrop_content", False),), "GET required"),
    (http_router.pairdrop_file_thumbnail_id, ((frozenset({"GET", "HEAD"}), "_handle_pairdrop_thumbnail", True),), "GET required"),
    (http_router.pairdrop_upload_bytes_id, ((frozenset({"PUT"}), "_handle_pairdrop_upload_session_bytes", False),), "PUT required"),
    (http_router.pairdrop_upload_complete_id, ((frozenset({"POST"}), "_handle_pairdrop_upload_session_complete", False),), "POST required"),
    (
        http_router.pairdrop_upload_id,
        (
            (frozenset({"GET"}), "_handle_pairdrop_upload_session_get", False),
            (frozenset({"DELETE"}), "_handle_pairdrop_upload_session_cancel", False),
        ),
        "method not allowed",
    ),
    (http_router.pairdrop_attach_file_id, ((frozenset({"POST"}), "_handle_pairdrop_attach", True),), "POST required"),
    (http_router.pairdrop_file_update_id, ((frozenset({"POST"}), "_handle_pairdrop_update_file", False),), "POST required"),
    (
        http_router.pairdrop_file_id,
        (
            (frozenset({"GET", "HEAD"}), "_handle_pairdrop_get", True),
            (frozenset({"DELETE"}), "_handle_pairdrop_delete", False),
        ),
        "method not allowed",
    ),
)


def _exact_method_error(allowed_specs: tuple[tuple[frozenset[str], str, bool], ...]) -> str:
    if len(allowed_specs) == 1:
        methods = allowed_specs[0][0]
        if methods == frozenset({"GET"}):
            return "GET required"
        if methods == frozenset({"POST"}):
            return "POST required"
    return "method not allowed"


def resolve_pairdrop_route(path: str, method: str, query: object) -> PairDropRoute:
    """Resolve a /pairdrop/* path + HTTP method into a typed dispatch decision."""
    exact = _EXACT_PAIRDROP_ROUTES.get(path)
    if exact is not None:
        for methods, handler_method, wants_query in exact:
            if method in methods:
                return PairDropDispatch(handler_method=handler_method, args=(query,) if wants_query else ())
        return PairDropMethodNotAllowed(message=_exact_method_error(exact))
    for extractor, specs, mismatch_msg in _DYNAMIC_PAIRDROP_ROUTES:
        ident = extractor(path)
        if ident is None:
            continue
        for methods, handler_method, wants_query in specs:
            if method in methods:
                args: tuple[object, ...] = (ident, query) if wants_query else (ident,)
                return PairDropDispatch(handler_method=handler_method, args=args)
        return PairDropMethodNotAllowed(message=mismatch_msg)
    return PairDropNotFound()


def status_for_store_error_code(code: str) -> int:
    """Map PairDropStoreError.code to default HTTP status."""
    if code in _NOT_FOUND_CODES:
        return 404
    if code.startswith("attachment_") or code in _CONFLICT_CODES:
        return 409
    return 400


def error_response_spec(code: str, *, default_status: int = 400) -> tuple[int, str, str]:
    """Return (http_status, code, message) for a PairDrop error code."""
    clean_code = code or "pairdrop_error"
    override = _STATUS_OVERRIDES.get(clean_code)
    if override is not None:
        return override[0], clean_code, override[1]
    return default_status, clean_code, clean_code.replace("_", " ")


def public_upload_session(session: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    return {key: session.get(key) for key in _UPLOAD_SESSION_PUBLIC_KEYS}


def public_pairdrop_file(item: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    out: dict[str, object] = {key: item.get(key) for key in _PAIRDROP_FILE_PUBLIC_KEYS}
    out["pinned"] = bool(item.get("pinned", False))
    raw_ocr = item.get("ocr_text")
    has_ocr_default = bool(str(raw_ocr).strip()) if raw_ocr else False
    out["has_ocr_text"] = bool(item.get("has_ocr_text", has_ocr_default))
    return out


def public_attachment_handle(attachment: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    return {
        "ok": attachment.get("ok") is True,
        "id": attachment.get("id"),
        "handle_id": attachment.get("handle_id"),
        "display_name": attachment.get("display_name"),
        "mime_type": attachment.get("content_type"),
        "size_bytes": attachment.get("byte_size"),
        "sha256": attachment.get("sha256"),
        "expires_at": attachment.get("expires_at"),
        "idempotent": attachment.get("idempotent") is True,
    }


def parse_json_object_or_raise(
    body: bytes,
    *,
    error_cls: type[Exception],
) -> dict[str, object]:  # allow-wire-dict
    if not body:
        return {}
    try:
        decoded = cast(object, json.loads(body.decode("utf-8")))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise error_cls("bad_json") from exc
    if not isinstance(decoded, dict):
        raise error_cls("bad_json")
    return cast(dict[str, object], decoded)


def parse_create_upload_payload(
    payload: Mapping[str, object],
    *,
    error_cls: type[Exception],
) -> CreateUploadSessionArgs:
    filename_value = payload.get("filename")
    if not isinstance(filename_value, str):
        raise error_cls("bad_filename")
    filename = filename_value.strip()
    if not filename:
        raise error_cls("filename_required")
    total = payload.get("total_byte_count", payload.get("byte_size", 0))
    expected_sha256_value = payload.get("sha256", payload.get("expected_sha256"))
    if not isinstance(expected_sha256_value, str):
        raise error_cls("bad_expected_sha256")
    content_type = payload.get("content_type", "application/octet-stream")
    if not isinstance(content_type, str):
        raise error_cls("bad_content_type")
    return CreateUploadSessionArgs(
        filename=filename,
        content_type=content_type,
        total_byte_count=total,
        expected_sha256=expected_sha256_value.strip(),
        create_idempotency_key=payload.get("create_idempotency_key"),
        deduplicate=payload.get("deduplicate") is True,
    )


def parse_update_file_payload(
    payload: Mapping[str, object],
    *,
    error_cls: type[Exception],
) -> UpdateFileArgs:
    raw_name = payload.get("display_name") if "display_name" in payload else None
    display_name = str(raw_name) if raw_name is not None else None
    tags = payload.get("tags") if "tags" in payload else None
    clear_parent = bool(payload.get("clear_parent"))
    parent_id: str | None = None
    if "parent_id" in payload:
        raw_parent = payload.get("parent_id")
        if raw_parent is None or raw_parent == "":
            clear_parent = True
        elif isinstance(raw_parent, str):
            parent_id = raw_parent.strip()
        else:
            raise error_cls("bad_parent_id")
    extra_kwargs: dict[str, object] = {}
    if "ocr_text" in payload:
        raw_ocr = payload.get("ocr_text")
        if raw_ocr is not None and not isinstance(raw_ocr, str):
            raise error_cls("bad_ocr_text")
        extra_kwargs["ocr_text"] = raw_ocr
    if "pinned" in payload:
        raw_pinned = payload.get("pinned")
        if not isinstance(raw_pinned, bool):
            raise error_cls("bad_pinned")
        extra_kwargs["pinned"] = raw_pinned
    return UpdateFileArgs(
        display_name=display_name,
        tags=tags,
        parent_id=parent_id,
        clear_parent=clear_parent,
        extra_kwargs=extra_kwargs,
    )


def parse_chunk_offset(
    content_range: str,
    offset_header: str,
    body_len: int,
    *,
    error_cls: type[Exception],
) -> tuple[int, int | None]:
    if content_range:
        match = CONTENT_RANGE_RE.fullmatch(content_range)
        if not match:
            raise error_cls("bad_content_range")
        g1, g2, g3 = match.group(1), match.group(2), match.group(3)
        numeric_parts = [g1, g2] if g3 == "*" else [g1, g2, g3]
        if any(len(part) > 20 for part in numeric_parts):
            raise error_cls("bad_content_range")
        start = int(g1)
        end = int(g2)
        declared_total = None if g3 == "*" else int(g3)
        if end < start or (end - start + 1) != body_len:
            raise error_cls("content_range_mismatch")
        return start, declared_total
    if offset_header:
        if len(offset_header) > 20 or not DIGITS_RE.fullmatch(offset_header):
            raise error_cls("bad_offset")
        return int(offset_header), None
    raise error_cls("offset_required")


def parse_thumbnail_size(raw_size: str) -> int:
    try:
        return max(64, min(int(raw_size.strip() or "320"), 640))
    except ValueError:
        return 320


def parse_thumbnail_candidates(raw_csv: str, *, max_items: int = 24) -> list[str]:
    seen: set[str] = set()
    candidates: list[str] = []
    for part in raw_csv.split(","):
        fid = part.strip()
        if not fid or fid in seen:
            continue
        seen.add(fid)
        candidates.append(fid)
        if len(candidates) >= max_items:
            break
    return candidates


def is_valid_pairdrop_file_id(file_id: str) -> bool:
    return PAIRDROP_FILE_ID_RE.fullmatch(file_id) is not None


def parse_lookup_sha256(
    raw_sha256: str,
    raw_byte_size: str,
    *,
    error_cls: type[Exception],
) -> tuple[str, int | None]:
    sha256 = raw_sha256.strip()
    if not SHA256_HEX_RE.fullmatch(sha256):
        raise error_cls("bad_sha256")
    byte_size: int | None = None
    cleaned_size = raw_byte_size.strip()
    if cleaned_size:
        if not DIGITS_RE.fullmatch(cleaned_size) or int(cleaned_size) <= 0:
            raise error_cls("bad_byte_size")
        byte_size = int(cleaned_size)
    return sha256, byte_size


def format_pairdrop_sse_frame(seq: int, payload: Mapping[str, object]) -> bytes:
    encoded = json.dumps(dict(payload), separators=(",", ":"))
    return f"id: {seq}\nevent: pairdrop_event\ndata: {encoded}\n\n".encode()
