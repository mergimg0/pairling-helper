"""Typed PairDrop HTTP content/download/list/events/upload route handlers."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import pairdrop_routes as _pairdrop_routes
from daemon_infra import coerce_int

type _Query = Mapping[str, Sequence[str]]

_HEX64_RE = re.compile(r"[a-f0-9]{64}")


class _WriterLike(Protocol):
    def write(self, data: bytes) -> object: ...
    def flush(self) -> None: ...


class _ReadableFileLike(Protocol):
    def fileno(self) -> int: ...
    def seek(self, offset: int) -> object: ...
    def read(self, size: int) -> bytes: ...


class _LeaseLike(Protocol):
    def is_set(self) -> bool: ...


class _PairDropStoreLike(Protocol):
    def get_or_generate_thumbnail(self, file_id: str, *, max_px: int) -> Mapping[str, object]: ...
    def has_verified_blob(self, sha256: str, *, byte_size: int | None) -> object: ...
    def list_files_page(self, **kwargs: object) -> Mapping[str, object]: ...
    def events_since(self, since: int) -> Sequence[Mapping[str, object]]: ...
    def wait_for_events(
        self, cursor: int, *, timeout: float, limit: int
    ) -> Mapping[str, object]: ...
    def lookup_attachment_handle_by_idempotency(
        self, **kwargs: object
    ) -> Mapping[str, object] | None: ...
    def create_attachment_handle(self, file_id: str, **kwargs: object) -> Mapping[str, object]: ...
    def upload_bytes(self, **kwargs: object) -> Mapping[str, object]: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


@dataclass(frozen=True, slots=True)
class PairDropHttpDeps:
    send_response: Callable[[int], None]
    send_header: Callable[[str, str], None]
    end_headers: Callable[[], None]
    send_json: Callable[..., None]
    read_body: Callable[[], bytes]
    get_wfile: Callable[[], _WriterLike]
    get_connection: Callable[[], object | None]
    get_command: Callable[[], str]
    get_header: Callable[[str], object]
    get_expected_body_length: Callable[[], int | None]
    get_verified_body_sha256: Callable[[], str | None]
    mark_response_started: Callable[[], None]
    mark_close_connection: Callable[[], None]
    pairdrop_store: Callable[[], _PairDropStoreLike]
    public_pairdrop_file: Callable[[Mapping[str, object]], Mapping[str, object]]
    public_attachment_handle: Callable[[Mapping[str, object]], Mapping[str, object]]
    open_download_descriptor: Callable[..., AbstractContextManager[Mapping[str, object]]]
    stream_file_range: Callable[[_ReadableFileLike, int, int], int]
    enrich_pairdrop_event: Callable[[_PairDropStoreLike, Mapping[str, object]], Mapping[str, object]]
    acquire_stream_lease: Callable[..., _LeaseLike]
    stream_authorization_is_current: Callable[[], bool]
    pairdrop_attachment_session: Callable[[str], str]
    pairdrop_source: Callable[[], tuple[str, str]]
    pairdrop_source_route: Callable[[], str]
    send_pairdrop_error: Callable[..., None]
    send_unsupported_provider: Callable[[str, str], None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    provider_supports: Callable[[str, str], bool]
    pairdrop_safe_content_type: Callable[[str], str]
    pairdrop_content_disposition: Callable[[str], str]
    parse_single_byte_range: Callable[[str, int], tuple[int, int, bool]]
    bodyless_discard_writer_type: type[object]
    pairdrop_store_error_type: type[Exception]
    client_disconnected_type: type[Exception]
    max_upload_body_bytes: int
    max_pairdrop_small_body_bytes: int
    monotonic_fn: Callable[[], float]


def handle_pairdrop_list(q: _Query, *, deps: PairDropHttpDeps) -> None:
    inc_vals = q.get("include_deleted", ["false"])
    if (inc_vals[0] if inc_vals else "false").lower() == "true":
        raise deps.pairdrop_store_error_type("include_deleted_not_supported")

    raw_thumbnails_for = ",".join(q.get("thumbnails_for", [])).strip()
    if raw_thumbnails_for:
        size_vals = q.get("size", ["320"])
        max_px = _pairdrop_routes.parse_thumbnail_size((size_vals[0] if size_vals else "320") or "320")
        store = deps.pairdrop_store()
        thumbnails: dict[str, dict[str, str]] = {}
        unavailable_ids: list[str] = []
        for fid in _pairdrop_routes.parse_thumbnail_candidates(raw_thumbnails_for):
            if not _pairdrop_routes.is_valid_pairdrop_file_id(fid):
                unavailable_ids.append(fid)
                continue
            try:
                thumb = store.get_or_generate_thumbnail(fid, max_px=max_px)
                thumbnails[fid] = {
                    "content_type": str(thumb["content_type"]),
                    "etag": str(thumb["etag"]),
                    "data_base64": base64.b64encode(Path(str(thumb["path"])).read_bytes()).decode(
                        "ascii"
                    ),
                }
            except (deps.pairdrop_store_error_type, OSError):
                unavailable_ids.append(fid)
        deps.send_json({
            "ok": True,
            "size": max_px,
            "thumbnails": thumbnails,
            "unavailable_ids": unavailable_ids,
        })
        return

    if "lookup_sha256" in q:
        sha_vals = q.get("lookup_sha256", [""])
        sz_vals = q.get("byte_size", q.get("total_byte_count", [""]))
        sha256, byte_size = _pairdrop_routes.parse_lookup_sha256(
            _text(sha_vals[0] if sha_vals else ""),
            _text(sz_vals[0] if sz_vals else ""),
            error_cls=deps.pairdrop_store_error_type,
        )
        exists = bool(deps.pairdrop_store().has_verified_blob(sha256, byte_size=byte_size))
        deps.send_json({"ok": True, "exists": exists, "sha256": sha256})
        return

    limit_vals = q.get("limit", ["100"])
    raw_limit = limit_vals[0] if limit_vals else "100"
    if not _pairdrop_routes.DIGITS_RE.fullmatch(raw_limit):
        raise deps.pairdrop_store_error_type("bad_limit")
    cursor_vals = q.get("cursor")
    cursor: str | None = cursor_vals[0] if cursor_vals else None
    q_vals = q.get("q", [""])
    k_vals = q.get("kind", [""])
    s_vals = q.get("session", [""])
    search_query = _text(q_vals[0] if q_vals else "")
    kind_filter = _text(k_vals[0] if k_vals else "")
    session_filter = _text(s_vals[0] if s_vals else "")
    if search_query or kind_filter or session_filter:
        page = deps.pairdrop_store().list_files_page(
            limit=int(raw_limit),
            cursor=cursor,
            query=search_query or None,
            kind_filter=kind_filter or None,
            session_id=session_filter or None,
        )
    else:
        page = deps.pairdrop_store().list_files_page(limit=int(raw_limit), cursor=cursor)
    raw_files = cast(Sequence[Mapping[str, object]], page["files"])
    deps.send_json({
        "ok": True,
        "schema_version": 2,
        "files": [deps.public_pairdrop_file(item) for item in raw_files],
        "page": {
            "limit": page["limit"],
            "has_more": page["has_more"],
            "next_cursor": page["next_cursor"],
        },
    })


def stream_file_range(
    handle: _ReadableFileLike, start: int, length: int, *, deps: PairDropHttpDeps
) -> int:
    if length <= 0:
        return 0
    wfile = deps.get_wfile()
    out_sock = deps.get_connection()
    can_sendfile = (
        hasattr(os, "sendfile")
        and out_sock is not None
        and hasattr(out_sock, "fileno")
        and hasattr(handle, "fileno")
        and not isinstance(wfile, deps.bodyless_discard_writer_type)
        and hasattr(wfile, "flush")
    )
    if can_sendfile:
        try:
            in_fd = handle.fileno()
            out_fd = int(cast(Callable[[], int], getattr(out_sock, "fileno"))())
            wfile.flush()
            sent_total = 0
            offset = start
            while sent_total < length:
                to_send = min(4 * 1024 * 1024, length - sent_total)
                sent = os.sendfile(out_fd, in_fd, offset, to_send)
                if sent == 0:
                    break
                sent_total += sent
                offset += sent
            return sent_total
        except (AttributeError, io.UnsupportedOperation, OSError) as exc:
            if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
                raise

    _ = handle.seek(start)
    remaining = length
    sent_total = 0
    while remaining > 0:
        chunk = handle.read(min(512 * 1024, remaining))
        if not chunk:
            break
        _ = wfile.write(chunk)
        sent_total += len(chunk)
        remaining -= len(chunk)
    return sent_total


def handle_pairdrop_download(file_id: str, *, deps: PairDropHttpDeps) -> None:
    store = deps.pairdrop_store()
    is_head = deps.get_command() == "HEAD"
    with deps.open_download_descriptor(store, file_id, record_download=False) as descriptor:
        item = cast(Mapping[str, object], descriptor["item"])
        handle = cast(_ReadableFileLike, descriptor["handle"])
        display_name = str(item.get("display_name") or "pairdrop-file")
        content_type = deps.pairdrop_safe_content_type(
            str(item.get("content_type") or "application/octet-stream")
        )
        byte_size = int(cast(os.stat_result, descriptor["stat"]).st_size)
        record_dl = getattr(store, "record_download_event", None)
        if not is_head and callable(record_dl):
            _ = record_dl(file_id, byte_size)
        deps.send_response(200)
        deps.send_header("Content-Type", content_type)
        deps.send_header("Content-Length", str(byte_size))
        deps.send_header("Content-Disposition", deps.pairdrop_content_disposition(display_name))
        deps.send_header("X-PairDrop-File-ID", str(item.get("id") or file_id))
        deps.mark_response_started()
        deps.end_headers()
        if is_head:
            return
        sent_bytes = deps.stream_file_range(handle, 0, byte_size)
        if sent_bytes != byte_size:
            deps.mark_close_connection()


def handle_pairdrop_content(file_id: str, *, deps: PairDropHttpDeps) -> None:
    store = deps.pairdrop_store()
    is_head = deps.get_command() == "HEAD"
    with deps.open_download_descriptor(store, file_id, record_download=False) as descriptor:
        item = cast(Mapping[str, object], descriptor["item"])
        handle = cast(_ReadableFileLike, descriptor["handle"])
        total = int(cast(os.stat_result, descriptor["stat"]).st_size)
        digest = str(item.get("sha256") or "")
        if not digest:
            raise deps.pairdrop_store_error_type("missing_sha256")

        etag = f'"{digest}"'
        if_none_match = _text(deps.get_header("If-None-Match"))
        if if_none_match and (if_none_match == etag or if_none_match == f"W/{etag}"):
            deps.send_response(304)
            deps.send_header("ETag", etag)
            deps.send_header("X-PairDrop-File-ID", str(item.get("id") or file_id))
            deps.send_header("X-PairDrop-SHA256", digest)
            deps.mark_response_started()
            deps.end_headers()
            return

        range_header = _text(deps.get_header("Range"))
        if_range = _text(deps.get_header("If-Range"))
        if if_range and if_range != etag:
            range_header = ""

        try:
            start, end, partial = deps.parse_single_byte_range(range_header, total)
        except deps.pairdrop_store_error_type as exc:
            if getattr(exc, "code", None) == "range_not_satisfiable":
                body = (
                    b'{"ok":false,"error":{"code":"range_not_satisfiable",'
                    b'"message":"range not satisfiable"}}'
                )
                deps.send_response(416)
                deps.send_header("Content-Type", "application/json")
                deps.send_header("Content-Range", f"bytes */{total}")
                deps.send_header("Content-Length", str(len(body)))
                deps.mark_response_started()
                deps.end_headers()
                if not is_head:
                    _ = deps.get_wfile().write(body)
                return
            raise

        record_dl = getattr(store, "record_download_event", None)
        if not is_head and start == 0 and callable(record_dl):
            _ = record_dl(file_id, total)

        display_name = str(item.get("display_name") or "pairdrop-file")
        content_type = deps.pairdrop_safe_content_type(
            str(item.get("content_type") or "application/octet-stream")
        )
        length = end - start + 1
        deps.send_response(206 if partial else 200)
        deps.send_header("Accept-Ranges", "bytes")
        deps.send_header("ETag", etag)
        deps.send_header("Content-Type", content_type)
        deps.send_header("Content-Length", str(length))
        deps.send_header("Content-Disposition", deps.pairdrop_content_disposition(display_name))
        deps.send_header("X-PairDrop-File-ID", str(item.get("id") or file_id))
        deps.send_header("X-PairDrop-SHA256", digest)
        if partial:
            deps.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        deps.mark_response_started()
        deps.end_headers()
        if is_head:
            return
        sent = deps.stream_file_range(handle, start, length)
        if sent != length:
            deps.mark_close_connection()


def handle_pairdrop_thumbnail(file_id: str, q: _Query, *, deps: PairDropHttpDeps) -> None:
    size_vals = q.get("size", ["320"])
    max_px = _pairdrop_routes.parse_thumbnail_size((size_vals[0] if size_vals else "320") or "320")
    is_head = deps.get_command() == "HEAD"
    thumb = deps.pairdrop_store().get_or_generate_thumbnail(file_id, max_px=max_px)
    etag = str(thumb["etag"])
    if_none_match = _text(deps.get_header("If-None-Match"))
    if if_none_match and (if_none_match == etag or if_none_match == f"W/{etag}"):
        deps.send_response(304)
        deps.send_header("ETag", etag)
        deps.send_header("Cache-Control", "private, max-age=86400")
        deps.mark_response_started()
        deps.end_headers()
        return
    data = Path(str(thumb["path"])).read_bytes()
    deps.send_response(200)
    deps.send_header("Content-Type", str(thumb["content_type"]))
    deps.send_header("Content-Length", str(len(data)))
    deps.send_header("ETag", etag)
    deps.send_header("Cache-Control", "private, max-age=86400")
    deps.mark_response_started()
    deps.end_headers()
    if not is_head:
        _ = deps.get_wfile().write(data)


def handle_pairdrop_events(q: _Query, *, deps: PairDropHttpDeps) -> None:
    try:
        since_vals = q.get("since", ["0"])
        since = int((since_vals[0] if since_vals else "0") or "0")
    except ValueError:
        since = 0
    try:
        lim_vals = q.get("limit", ["100"])
        limit = max(1, min(int((lim_vals[0] if lim_vals else "100") or "100"), 500))
    except ValueError:
        limit = 100
    store = deps.pairdrop_store()
    events_page_fn = getattr(store, "events_page", None)
    if callable(events_page_fn):
        page = cast(Mapping[str, object], events_page_fn(seq=since, limit=limit))
        raw_events = cast(Sequence[Mapping[str, object]], page["events"])
        latest_seq = coerce_int(page.get("latest_seq")) or 0
        has_more = bool(page.get("has_more"))
    else:
        raw_events = store.events_since(since)
        latest_seq = max((coerce_int(ev.get("seq")) or 0 for ev in raw_events), default=since)
        has_more = False
    etag = f'"pd-events-{since}-{latest_seq}-{len(raw_events)}"'
    if_none_match = _text(deps.get_header("If-None-Match"))
    if if_none_match and if_none_match == etag:
        deps.send_response(304)
        deps.send_header("ETag", etag)
        deps.end_headers()
        return
    events = [deps.enrich_pairdrop_event(store, ev) for ev in raw_events]
    deps.send_json(
        {"ok": True, "events": events, "has_more": has_more, "latest_seq": latest_seq},
        headers={"ETag": etag},
    )


def handle_pairdrop_events_stream(q: _Query, *, deps: PairDropHttpDeps) -> None:
    try:
        seq_vals = q.get("after_seq", q.get("since", ["0"]))
        after_seq = int((seq_vals[0] if seq_vals else "0") or "0")
    except ValueError:
        after_seq = 0
    store = deps.pairdrop_store()
    lease = deps.acquire_stream_lease("pairdrop_events", max_per_bucket=1)
    deps.send_response(200)
    deps.send_header("Content-Type", "text/event-stream; charset=utf-8")
    deps.send_header("Cache-Control", "no-cache")
    deps.send_header("X-Accel-Buffering", "no")
    deps.mark_response_started()
    deps.end_headers()

    wfile = deps.get_wfile()
    cursor = after_seq
    deadline = deps.monotonic_fn() + 300.0
    last_keepalive = deps.monotonic_fn()
    try:
        while deps.monotonic_fn() < deadline:
            if lease.is_set() or not deps.stream_authorization_is_current():
                return
            page = store.wait_for_events(cursor, timeout=3.0, limit=100)
            if lease.is_set():
                return
            events = cast(Sequence[Mapping[str, object]], page["events"])
            if events:
                for ev in events:
                    seq = coerce_int(ev.get("seq")) or 0
                    if seq > cursor:
                        cursor = seq
                    payload = deps.enrich_pairdrop_event(store, ev)
                    _ = wfile.write(_pairdrop_routes.format_pairdrop_sse_frame(seq, payload))
                wfile.flush()
                last_keepalive = deps.monotonic_fn()
            elif deps.monotonic_fn() - last_keepalive >= 15.0:
                _ = wfile.write(b": keepalive\n\n")
                wfile.flush()
                last_keepalive = deps.monotonic_fn()
    except (BrokenPipeError, ConnectionResetError, deps.client_disconnected_type):
        return


def handle_upload(q: _Query, *, deps: PairDropHttpDeps) -> None:
    try:
        fn_vals = q.get("filename", [""])
        filename = (fn_vals[0] if fn_vals else "").strip()
        if not filename:
            deps.send_pairdrop_error(deps.pairdrop_store_error_type("filename_required"), status=400)
            return
        sess_vals = q.get("session", [""])
        raw_session = (sess_vals[0] if sess_vals else "").strip()
        provider, native_id = deps.parse_agent_session_ref(raw_session)
        if native_id and not deps.provider_supports(provider, "upload"):
            deps.send_unsupported_provider(provider, "upload")
            return
        idempotency_key = str(
            deps.get_header("Idempotency-Key") or deps.get_header("X-Pairling-Action-Id") or ""
        ).strip()
        if not idempotency_key:
            raise deps.pairdrop_store_error_type("bad_attachment_idempotency_key")
        session_id = deps.pairdrop_attachment_session(raw_session)
        expected_len = deps.get_expected_body_length()
        inline_limit = min(deps.max_upload_body_bytes, deps.max_pairdrop_small_body_bytes)
        if expected_len is not None and expected_len > inline_limit:
            deps.send_pairdrop_error(deps.pairdrop_store_error_type("transfer_too_large"), status=413)
            return
        device_id, install_id = deps.pairdrop_source()
        store = deps.pairdrop_store()
        existing_handle = store.lookup_attachment_handle_by_idempotency(
            session_id=session_id,
            source_device_id=device_id,
            source_install_id=install_id,
            idempotency_key=idempotency_key,
        )
        body = deps.read_body()
        if len(body) > inline_limit:
            deps.send_pairdrop_error(deps.pairdrop_store_error_type("transfer_too_large"), status=413)
            return
        if not body:
            deps.send_pairdrop_error(deps.pairdrop_store_error_type("empty_body"), status=400)
            return
        verified_sha = deps.get_verified_body_sha256()
        body_sha = (
            verified_sha.lower()
            if verified_sha and _HEX64_RE.fullmatch(verified_sha.lower())
            else hashlib.sha256(body).hexdigest()
        )
        if existing_handle is not None:
            if (
                str(existing_handle.get("file_sha256") or "") == body_sha
                and (coerce_int(existing_handle.get("file_byte_size")) or 0) == len(body)
            ):
                attachment = store.create_attachment_handle(
                    str(existing_handle["file_id"]),
                    session_id=session_id,
                    source_device_id=device_id,
                    source_install_id=install_id,
                    idempotency_key=idempotency_key,
                )
                deps.send_json(deps.public_attachment_handle(attachment))
                return
            raise deps.pairdrop_store_error_type("attachment_idempotency_conflict")
        item = store.upload_bytes(
            filename=filename,
            content_type=str(deps.get_header("Content-Type") or "application/octet-stream"),
            data=body,
            source_device_id=device_id,
            source_install_id=install_id,
            source_route=deps.pairdrop_source_route(),
            session_hint=session_id,
            verified_sha256=body_sha,
        )
        attachment = store.create_attachment_handle(
            str(item["id"]),
            session_id=session_id,
            source_device_id=device_id,
            source_install_id=install_id,
            idempotency_key=idempotency_key,
            already_verified_item=item,
        )
        deps.send_json(deps.public_attachment_handle(attachment))
    except deps.pairdrop_store_error_type as exc:
        code = str(getattr(exc, "code", "") or "")
        status = 409 if code.startswith("attachment_") else (413 if code == "transfer_too_large" else 400)
        deps.send_pairdrop_error(exc, status=status)
