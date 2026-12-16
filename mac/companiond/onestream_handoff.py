"""Strictly typed OneStream -> Pairling handoff storage and HTTP envelope handlers.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Preserves O_NOFOLLOW
directory-descriptor containment, flock serialization, TTL/quota enforcement,
and bounded response projection.
"""

from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import secrets
import stat
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Final, cast

from http_router import error_payload

MAX_TRANSCRIPT_BYTES: Final[int] = 128 * 1024
MAX_PROMPT_BYTES: Final[int] = 8 * 1024
MAX_METADATA_BYTES: Final[int] = 256
MAX_STORED_BYTES: Final[int] = MAX_TRANSCRIPT_BYTES + MAX_PROMPT_BYTES + 4096
MAX_RESPONSE_BYTES: Final[int] = 256 * 1024
MAX_PENDING: Final[int] = 32
MAX_TOTAL_BYTES: Final[int] = 256 * 1024
TTL_SECONDS: Final[int] = 7 * 24 * 60 * 60
MAX_DIRECTORY_SCAN: Final[int] = 1_000
FILENAME_RE: Final[re.Pattern[str]] = re.compile(r"onestream-[0-9a-f]{12}\.json")


@dataclass(frozen=True, slots=True)
class HandoffHttpOutcome:
    """Structured HTTP status + wire body returned by OneStream handoff handlers."""

    status: int
    body: Mapping[str, object]


def handoff_names(directory_fd: int) -> list[str]:
    """Return sorted valid OneStream handoff filenames up to MAX_DIRECTORY_SCAN."""
    names: list[str] = []
    with os.scandir(directory_fd) as entries:
        for index, entry in enumerate(entries):
            if index >= MAX_DIRECTORY_SCAN:
                break
            if FILENAME_RE.fullmatch(entry.name):
                names.append(entry.name)
    names.sort()
    return names


def read_handoff_record(
    directory_fd: int, filename: str,
) -> tuple[dict[str, object], int, float] | None:  # allow-wire-dict
    """Read one bounded, symlink-safe OneStream handoff record relative to directory_fd."""
    if FILENAME_RE.fullmatch(filename) is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        file_fd = os.open(filename, flags, dir_fd=directory_fd)
    except OSError:
        return None
    try:
        metadata = os.fstat(file_fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size < 0
            or metadata.st_size > MAX_STORED_BYTES
        ):
            return None
        chunks: list[bytes] = []
        remaining = MAX_STORED_BYTES + 1
        while remaining > 0:
            chunk = os.read(file_fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return None
    finally:
        os.close(file_fd)
    body = b"".join(chunks)
    if len(body) > MAX_STORED_BYTES:
        return None
    try:
        parsed = cast(object, json.loads(body))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    payload = cast(dict[str, object], parsed)
    expected_id = str(payload.get("handoff_id") or payload.get("handoffId") or "")
    if expected_id != filename[:-5]:
        return None
    return payload, len(body), metadata.st_mtime


def list_handoff_records(
    directory_fd: int, *, cleanup: bool, now_ts: float,
) -> list[tuple[str, dict[str, object], int, float]]:  # allow-wire-dict
    """Return non-expired, unconsumed pending handoff records sorted oldest-first."""
    records: list[tuple[str, dict[str, object], int, float]] = []
    for filename in handoff_names(directory_fd):
        loaded = read_handoff_record(directory_fd, filename)
        if loaded is None:
            continue
        record, byte_count, modified_at = loaded
        raw_created = (
            record.get("received_at")
            or record.get("created_at")
            or record.get("createdAt")
            or modified_at
        )
        if isinstance(raw_created, (int, float, str)) and not isinstance(raw_created, bool):
            try:
                created_at = float(raw_created)
            except ValueError:
                created_at = modified_at
        else:
            created_at = modified_at
        if not math.isfinite(created_at):
            created_at = modified_at
        expired = now_ts - created_at > TTL_SECONDS
        consumed = bool(
            record.get("consumed") or record.get("consumed_at") or record.get("consumedAt")
        )
        if expired or consumed:
            if cleanup:
                with suppress(OSError):
                    os.unlink(filename, dir_fd=directory_fd)
            continue
        records.append((filename, record, byte_count, created_at))
    records.sort(key=lambda item: item[3])
    return records[:MAX_PENDING]


def write_handoff_record(
    filename: str,
    body: bytes,
    *,
    open_dir_fd: Callable[[], int],
    now_ts: float,
) -> None:
    """Atomically flock, quota-check, write, fsync, and replace a handoff record."""
    if FILENAME_RE.fullmatch(filename) is None:
        raise ValueError("invalid handoff filename")
    if len(body) > MAX_STORED_BYTES:
        raise ValueError("handoff record is too large")
    directory_fd = open_dir_fd()
    temp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    temp_exists = False
    lock_fd = -1
    try:
        lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        lock_fd = os.open(".onestream-handoff.lock", lock_flags, 0o600, dir_fd=directory_fd)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise OSError(errno.ELOOP, "unsafe handoff lock")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        records = list_handoff_records(directory_fd, cleanup=True, now_ts=now_ts)
        if len(records) >= MAX_PENDING:
            raise OSError(errno.ENOSPC, "handoff capacity exhausted")
        if sum(r[2] for r in records) + len(body) > MAX_TOTAL_BYTES:
            raise OSError(errno.ENOSPC, "handoff storage quota exhausted")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        file_fd = os.open(temp_name, flags, 0o600, dir_fd=directory_fd)
        temp_exists = True
        try:
            remaining = memoryview(body)
            while remaining:
                written = os.write(file_fd, remaining)
                if written <= 0:
                    raise OSError(errno.EIO, "short handoff write")
                remaining = remaining[written:]
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
        os.replace(temp_name, filename, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        temp_exists = False
        os.fsync(directory_fd)
    finally:
        if temp_exists:
            with suppress(OSError):
                os.unlink(temp_name, dir_fd=directory_fd)
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        os.close(directory_fd)


def handle_handoff_post(
    raw_body: bytes,
    *,
    bounded_utf8_text: Callable[..., str],
    write_record: Callable[[str, bytes], None],
    now_ts: float,
) -> HandoffHttpOutcome:
    """Validate and persist a POST /onestream-handoff schema-v1 payload."""
    try:
        parsed = cast(object, json.loads(raw_body or b"{}"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return HandoffHttpOutcome(400, error_payload("invalid_json", "Invalid JSON body"))
    if not isinstance(parsed, dict):
        return HandoffHttpOutcome(400, error_payload("invalid_payload", "Request body must be an object"))
    payload = cast(dict[str, object], parsed)
    if payload.get("schemaVersion") != 1:
        return HandoffHttpOutcome(
            400, error_payload("unsupported_schema", "Unsupported or missing handoff schemaVersion")
        )
    transcript_value = payload.get("transcriptText")
    if transcript_value is not None and not isinstance(transcript_value, str):
        return HandoffHttpOutcome(
            400, error_payload("invalid_transcript", "transcriptText must be a string")
        )
    try:
        source = bounded_utf8_text(
            payload.get("source") or "OneStream", "source", MAX_METADATA_BYTES, required=True
        )
        suggested_prompt = bounded_utf8_text(
            payload.get("suggestedPrompt"), "suggestedPrompt", MAX_PROMPT_BYTES
        )
        transcript_text = bounded_utf8_text(
            payload.get("transcriptText"), "transcriptText", MAX_TRANSCRIPT_BYTES
        )
        workflow_hint = (
            bounded_utf8_text(payload.get("workflowHint"), "workflowHint", MAX_METADATA_BYTES) or None
        )
        generated_at = (
            bounded_utf8_text(payload.get("generatedAt"), "generatedAt", MAX_METADATA_BYTES) or None
        )
    except (TypeError, ValueError, UnicodeError) as exc:
        return HandoffHttpOutcome(
            400,
            error_payload(
                "invalid_handoff_fields", str(exc)[:300] or "Handoff contains invalid field values"
            ),
        )
    segments = payload.get("segments", [])
    if not isinstance(segments, list):
        return HandoffHttpOutcome(400, error_payload("invalid_segments", "segments must be an array"))
    if not suggested_prompt and not transcript_text:
        return HandoffHttpOutcome(
            400, error_payload("empty_handoff", "Handoff contains no prompt or transcript")
        )
    compose_draft = "\n\n---\n\n".join(part for part in (suggested_prompt, transcript_text) if part)
    handoff_id = f"onestream-{secrets.token_hex(6)}"
    record: dict[str, object] = {
        "handoff_id": handoff_id,
        "schemaVersion": 1,
        "source": source,
        "generatedAt": generated_at,
        "workflowHint": workflow_hint,
        "suggestedPrompt": suggested_prompt,
        "transcriptText": transcript_text,
        "received_at": int(now_ts),
        "consumed": False,
    }
    try:
        record_body = json.dumps(
            record, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        return HandoffHttpOutcome(
            400, error_payload("invalid_handoff_fields", "Handoff contains invalid field values")
        )
    if len(record_body) > MAX_STORED_BYTES:
        return HandoffHttpOutcome(413, error_payload("handoff_too_large", "Handoff record is too large"))
    try:
        write_record(f"{handoff_id}.json", record_body)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            return HandoffHttpOutcome(
                507,
                error_payload(
                    "handoff_quota_exceeded", "Pending OneStream handoffs exceed their storage quota"
                ),
            )
        return HandoffHttpOutcome(
            503, error_payload("handoff_storage_unavailable", "Handoff storage is unavailable")
        )
    return HandoffHttpOutcome(200, {"ok": True, "handoff_id": handoff_id, "composeDraft": compose_draft})


def handle_handoff_get(
    *,
    open_dir_fd: Callable[[], int],
    list_records: Callable[[int], Sequence[tuple[str, Mapping[str, object], int, float]]],
) -> HandoffHttpOutcome:
    """Return bounded JSON projection of pending OneStream handoffs."""
    try:
        directory_fd = open_dir_fd()
    except OSError:
        return HandoffHttpOutcome(
            503, error_payload("handoff_storage_unavailable", "Handoff storage is unavailable")
        )
    try:
        records = list_records(directory_fd)
        items: list[dict[str, object]] = []
        response_size = len(json.dumps({"ok": True, "handoffs": []}).encode())
        for filename, record, _byte_count, _created_at in records:
            raw_sug = record.get("suggestedPrompt", record.get("suggested_prompt", ""))
            suggested = raw_sug if isinstance(raw_sug, str) else ""
            raw_tr = record.get("transcriptText", record.get("transcript_text", ""))
            transcript = raw_tr if isinstance(raw_tr, str) else ""
            raw_gen = record.get("generatedAt", record.get("generated_at"))
            raw_hint = record.get("workflowHint", record.get("workflow_hint"))
            raw_recv = record.get("received_at")
            raw_src = record.get("source")
            item: dict[str, object] = {
                "handoff_id": filename[:-5],
                "source": raw_src if isinstance(raw_src, str) else "OneStream",
                "generatedAt": raw_gen if isinstance(raw_gen, str) else None,
                "workflowHint": raw_hint if isinstance(raw_hint, str) else None,
                "suggestedPrompt": suggested,
                "transcriptText": transcript,
                "composeDraft": "\n\n---\n\n".join(part for part in (suggested, transcript) if part),
                "received_at": (
                    raw_recv if isinstance(raw_recv, int) and not isinstance(raw_recv, bool) else None
                ),
            }
            item_size = len(json.dumps(item).encode("utf-8"))
            sep_size = 2 if items else 0
            if response_size + sep_size + item_size > MAX_RESPONSE_BYTES:
                break
            items.append(item)
            response_size += sep_size + item_size
    finally:
        os.close(directory_fd)
    return HandoffHttpOutcome(200, {"ok": True, "handoffs": items})
