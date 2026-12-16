"""Strictly typed multi-provider transcript analysis, harness cleanup, and stats scanning.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Consolidates:
- Harness block stripping & export text cleanup (precompiled regexes)
- Reverse byte-span JSONL scanning & bounded large-line structural JSON scanning
- ProviderId-matched meaningful-turn & incremental turn-count scanning
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import datetime
from typing import BinaryIO, Final, assert_never, cast

import codex_transcript
from daemon_types import ProviderId

TRANSCRIPT_HARNESS_BLOCK_TAGS: Final[tuple[str, ...]] = (
    "system-reminder",
    "task-notification",
    "persisted-output",
    "command-name",
    "command-message",
    "command-args",
    "local-command-caveat",
    "local-command-stdout",
    "local-command-stderr",
    "oai-mem-citation",
)
_HARNESS_TAG_PATTERNS: Final[tuple[re.Pattern[str], ...]] = tuple(
    re.compile(rf"<{re.escape(tag)}>.*?</{re.escape(tag)}>\s*", re.DOTALL)
    for tag in TRANSCRIPT_HARNESS_BLOCK_TAGS
)
_LOWER_HARNESS_OPEN_TAGS: Final[tuple[str, ...]] = tuple(
    f"<{tag}>" for tag in TRANSCRIPT_HARNESS_BLOCK_TAGS
)
_TRANSCRIPT_EXPORT_CLEANUP_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"\[Image: source: /(?:Users|var|tmp|private)/[^\]]+\]\s*"), ""),
    (re.compile(r"^\s*Output too large.*$\n?", re.MULTILINE), ""),
    (re.compile(r"^\s*Preview \(first.*$\n?", re.MULTILINE), ""),
)
_STANDALONE_DOT_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\.\s*$", re.MULTILINE)
_MULTI_BLANK_RE: Final[re.Pattern[str]] = re.compile(r"\n{3,}")
_SLASH_CMD_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z][A-Za-z0-9_-]*(?::[A-Za-z][A-Za-z0-9_-]*)*"
)
_JSON_TS_PREFIX_RE: Final[re.Pattern[str]] = re.compile(
    r'"(?:timestamp|created_at)"\s*:\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([0-9]+(?:\.[0-9]+)?))'
)
_BLOCK_TYPE_INLINE_RE: Final[re.Pattern[str]] = re.compile(r'(?:\[\{|},\{)"type":"([^"]+)"')
_WS_COMPACT_RE: Final[re.Pattern[str]] = re.compile(r"\s+")
_CONVERSATIONAL_BLOCK_TYPES: Final[frozenset[str]] = frozenset(
    {"text", "input_text", "output_text"}
)
_ABSOLUTE_PATH_ROOT_TOKENS: Final[frozenset[str]] = frozenset({
    "Applications", "Library", "System", "Users", "Volumes", "bin", "dev",
    "etc", "home", "opt", "private", "sbin", "tmp", "usr", "var",
})
REVERSE_JSONL_CHUNK_BYTES: Final[int] = 64 * 1024
MEANINGFUL_LINE_PARSE_MAX_BYTES: Final[int] = 1024 * 1024
MEANINGFUL_LINE_PREFIX_BYTES: Final[int] = 128 * 1024


def _loads_json(raw: str | bytes) -> object:
    return cast(object, json.loads(raw))


def _as_mapping(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else {}


def strip_transcript_harness_blocks(text: str) -> str:
    """Remove Pairling/harness XML wrapper blocks from transcript text."""
    if "<" not in text:
        return text
    for pat in _HARNESS_TAG_PATTERNS:
        text = pat.sub("", text)
    return text


def clean_transcript_export_text(text: object) -> str:
    """Sanitize transcript text for human-readable markdown/HTML export."""
    if not isinstance(text, str):
        return ""
    cleaned = strip_transcript_harness_blocks(text)
    for pat, repl in _TRANSCRIPT_EXPORT_CLEANUP_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = _STANDALONE_DOT_RE.sub("", cleaned)
    return _MULTI_BLANK_RE.sub("\n\n", cleaned).strip()


def is_direct_slash_invocation_text(text: str) -> bool:
    """Identify single-line slash commands that need keystroke rather than paste semantics."""
    if "\n" in text or not text.startswith("/") or text.startswith("//"):
        return False
    token = text.split(maxsplit=1)[0]
    if "/" in token[1:]:
        return False
    command = token[1:]
    if not command or command in _ABSOLUTE_PATH_ROOT_TOKENS:
        return False
    return bool(_SLASH_CMD_RE.fullmatch(command))


def transcript_timestamp_epoch(value: object) -> float | None:
    """Parse an epoch float/int or ISO-8601 timestamp string into Unix epoch seconds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) if value > 0 else None
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def meaningful_transcript_turn_at(row: Mapping[str, object]) -> float | None:
    """Return timestamp for provider-authored assistant conversational text."""
    message = _as_mapping(row.get("message"))
    role = str(message.get("role") or row.get("type") or "").lower()
    if role != "assistant":
        return None
    content = message.get("content")
    texts: list[str] = []
    if isinstance(content, str):
        texts.append(content)
    elif isinstance(content, list):
        for raw_block in cast(list[object], content):
            if not isinstance(raw_block, Mapping):
                continue
            block = cast(Mapping[str, object], raw_block)
            if str(block.get("type") or "text") not in _CONVERSATIONAL_BLOCK_TYPES:
                continue
            text = block.get("text") or block.get("content")
            if isinstance(text, str):
                texts.append(text)
    for text in texts:
        cleaned = strip_transcript_harness_blocks(text).strip()
        if cleaned and cleaned != ".":
            return transcript_timestamp_epoch(row.get("timestamp"))
    return None


def antigravity_meaningful_turn_at(
    row: object,
    *,
    extract_user_text: Callable[[object], str],
) -> float | None:
    """Return timestamp for a meaningful Antigravity user input or planner reply."""
    if not isinstance(row, Mapping):
        return None
    row_map = cast(Mapping[str, object], row)
    source_kind = str(row_map.get("source") or "").strip().upper()
    step_type = str(row_map.get("type") or "").strip().upper()
    if source_kind == "USER_EXPLICIT" and step_type == "USER_INPUT":
        if not extract_user_text(row_map.get("content")):
            return None
        return transcript_timestamp_epoch(row_map.get("created_at"))
    if source_kind == "MODEL" and step_type == "PLANNER_RESPONSE":
        content = row_map.get("content")
        if isinstance(content, str) and content.strip():
            return transcript_timestamp_epoch(row_map.get("created_at"))
    return None


def reverse_jsonl_line_spans(
    handle: BinaryIO,
    *,
    chunk_bytes: int = REVERSE_JSONL_CHUNK_BYTES,
) -> Iterator[tuple[int, int]]:
    """Yield non-empty JSONL byte ranges from newest to oldest."""
    _ = handle.seek(0, os.SEEK_END)
    size = handle.tell()
    cursor = size
    line_end = size
    while cursor > 0:
        start = max(0, cursor - chunk_bytes)
        _ = handle.seek(start)
        chunk = handle.read(cursor - start)
        for index in range(len(chunk) - 1, -1, -1):
            if chunk[index] != 0x0A:
                continue
            newline = start + index
            if newline + 1 < line_end:
                yield newline + 1, line_end
            line_end = newline
        cursor = start
    if line_end > 0:
        yield 0, line_end


def timestamp_from_json_prefix(prefix: str) -> float | None:
    """Extract timestamp/created_at from a bounded JSON line prefix without full parsing."""
    match = _JSON_TS_PREFIX_RE.search(prefix)
    if match is None:
        return None
    quoted, numeric = match.group(1), match.group(2)
    value: object = quoted if quoted is not None else numeric
    if quoted is not None:
        try:
            value = _loads_json(f'"{quoted}"')
        except (ValueError, json.JSONDecodeError):
            return None
    return transcript_timestamp_epoch(value)


def _require_supported_provider(
    raw_provider: str,
    unsupported_error: type[Exception],
) -> ProviderId:
    parsed = ProviderId.parse(raw_provider)
    if parsed is None:
        raise unsupported_error(str(raw_provider or "").strip().lower())
    return parsed


def large_transcript_line_block_types(
    handle: BinaryIO,
    start: int,
    length: int,
    provider: str,
    *,
    unsupported_error: type[Exception],
) -> set[str]:
    """Stream JSON structure of an oversized line to collect content-array block types."""
    pid = _require_supported_provider(provider, unsupported_error)
    match pid:
        case ProviderId.CODEX:
            target_container = "payload"
        case ProviderId.CLAUDE | ProviderId.OMP:
            target_container = "message"
        case ProviderId.ANTIGRAVITY:
            return set()
        case _:
            assert_never(pid)

    frames: list[dict[str, object]] = []
    block_types: set[str] = set()
    candidate_key: str | None = None
    token = bytearray()
    token_truncated = False
    in_string = False
    escaped = False
    remaining = max(0, int(length))
    _ = handle.seek(start)

    def finish_string() -> None:
        nonlocal candidate_key
        value = None if token_truncated else token.decode("ascii", errors="ignore")
        if frames and frames[-1]["kind"] == "object" and frames[-1].get("pending_key") is not None:
            key = frames[-1].pop("pending_key")
            if frames[-1].get("target_block") and key == "type" and value:
                block_types.add(value)
            candidate_key = None
        else:
            candidate_key = value

    while remaining > 0:
        chunk = handle.read(min(REVERSE_JSONL_CHUNK_BYTES, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        for byte in chunk:
            if in_string:
                if escaped:
                    escaped = False
                    if len(token) < 128:
                        token.append(byte)
                    else:
                        token_truncated = True
                    continue
                if byte == 0x5C:
                    escaped = True
                    continue
                if byte == 0x22:
                    in_string = False
                    finish_string()
                    continue
                if len(token) < 128:
                    token.append(byte)
                else:
                    token_truncated = True
                continue
            if byte in b" \t\r\n":
                continue
            if byte == 0x22:
                in_string, escaped, token_truncated = True, False, False
                token.clear()
                continue
            if byte == 0x3A:
                if frames and frames[-1]["kind"] == "object" and candidate_key is not None:
                    frames[-1]["pending_key"] = candidate_key
                candidate_key = None
                continue
            if byte in (0x7B, 0x5B):
                opened_by: object = (
                    frames[-1].pop("pending_key", None)
                    if frames and frames[-1]["kind"] == "object"
                    else None
                )
                parent = frames[-1] if frames else None
                kind = "object" if byte == 0x7B else "array"
                target_content = bool(
                    kind == "array"
                    and opened_by == "content"
                    and parent is not None
                    and parent.get("opened_by") == target_container
                )
                target_block = bool(
                    kind == "object" and parent is not None and parent.get("target_content")
                )
                frames.append({
                    "kind": kind,
                    "opened_by": opened_by,
                    "target_content": target_content,
                    "target_block": target_block,
                })
                candidate_key = None
                continue
            if byte in (0x7D, 0x5D):
                if frames:
                    _ = frames.pop()
                candidate_key = None
                continue
            if byte == 0x2C:
                if frames and frames[-1]["kind"] == "object":
                    _ = frames[-1].pop("pending_key", None)
                candidate_key = None
                continue
            candidate_key = None
    return block_types


def large_transcript_line_meaningful_at(
    prefix: str,
    provider: str,
    block_types: set[str] | None = None,
    *,
    unsupported_error: type[Exception],
) -> float | None:
    """Classify an oversized transcript row from bounded prefix metadata."""
    compact = _WS_COMPACT_RE.sub("", prefix)
    timestamp = timestamp_from_json_prefix(prefix)
    if timestamp is None:
        return None
    pid = _require_supported_provider(provider, unsupported_error)
    match pid:
        case ProviderId.CODEX:
            if '"type":"response_item"' not in compact:
                return None
            payload_at = compact.find('"payload":')
            payload = compact[payload_at:] if payload_at >= 0 else ""
            if '"type":"message"' not in payload or '"role":"assistant"' not in payload:
                return None
            resolved_types = block_types or set(_BLOCK_TYPE_INLINE_RE.findall(payload))
            if not resolved_types.intersection(_CONVERSATIONAL_BLOCK_TYPES):
                return None
        case ProviderId.CLAUDE | ProviderId.OMP:
            expected_type = '"type":"assistant"' if pid is ProviderId.CLAUDE else '"type":"message"'
            if expected_type not in compact:
                return None
            message_at = compact.find('"message":')
            message = compact[message_at:] if message_at >= 0 else ""
            if '"role":"assistant"' not in message:
                return None
            content_at = message.find('"content":')
            content = message[content_at:] if content_at >= 0 else ""
            resolved_types = block_types or set(_BLOCK_TYPE_INLINE_RE.findall(content))
            if not content.startswith('"content":"') and not resolved_types.intersection(
                _CONVERSATIONAL_BLOCK_TYPES
            ):
                return None
        case ProviderId.ANTIGRAVITY:
            is_user = '"source":"USER_EXPLICIT"' in compact and '"type":"USER_INPUT"' in compact
            is_reply = (
                '"source":"MODEL"' in compact
                and '"type":"PLANNER_RESPONSE"' in compact
                and '"content":"' in compact
            )
            if not is_user and not is_reply:
                return None
        case _:
            assert_never(pid)
    lowered = prefix.lower()
    if any(tag in lowered for tag in _LOWER_HARNESS_OPEN_TAGS):
        return None
    return timestamp


def large_transcript_line_is_provider_text_candidate(
    prefix: str,
    provider: str,
    *,
    unsupported_error: type[Exception],
) -> bool:
    """Return True if an oversized line's envelope can contain provider-authored text."""
    compact = _WS_COMPACT_RE.sub("", prefix)
    lowered = prefix.lower()
    if any(tag in lowered for tag in _LOWER_HARNESS_OPEN_TAGS):
        return False
    pid = _require_supported_provider(provider, unsupported_error)
    match pid:
        case ProviderId.CODEX:
            if '"type":"response_item"' not in compact:
                return False
            payload_at = compact.find('"payload":')
            payload = compact[payload_at:] if payload_at >= 0 else ""
            return '"type":"message"' in payload and '"role":"assistant"' in payload
        case ProviderId.CLAUDE | ProviderId.OMP:
            expected_type = '"type":"assistant"' if pid is ProviderId.CLAUDE else '"type":"message"'
            if expected_type not in compact:
                return False
            message_at = compact.find('"message":')
            message = compact[message_at:] if message_at >= 0 else ""
            return '"role":"assistant"' in message
        case ProviderId.ANTIGRAVITY:
            return False
        case _:
            assert_never(pid)


def scan_last_meaningful_turn_from_handle(
    handle: BinaryIO,
    *,
    provider: str,
    native_id: str,
    qualified_session_id: str,
    extract_antigravity_user_text: Callable[[object], str],
    unsupported_error: type[Exception],
) -> float | None:
    """Reverse-scan an open transcript handle for the latest meaningful turn timestamp."""
    pid = _require_supported_provider(provider, unsupported_error)
    for start, end in reverse_jsonl_line_spans(handle):
        length = max(0, end - start)
        if length <= 0:
            continue
        _ = handle.seek(start)
        if length > MEANINGFUL_LINE_PARSE_MAX_BYTES:
            prefix = handle.read(min(length, MEANINGFUL_LINE_PREFIX_BYTES)).decode(
                "utf-8", errors="replace"
            )
            meaningful = large_transcript_line_meaningful_at(
                prefix, pid.value, unsupported_error=unsupported_error
            )
            if meaningful is not None:
                return meaningful
            if not large_transcript_line_is_provider_text_candidate(
                prefix, pid.value, unsupported_error=unsupported_error
            ):
                continue
            block_types = large_transcript_line_block_types(
                handle, start, length, pid.value, unsupported_error=unsupported_error
            )
            meaningful = large_transcript_line_meaningful_at(
                prefix, pid.value, block_types, unsupported_error=unsupported_error
            )
            if meaningful is not None:
                return meaningful
            continue
        raw = handle.read(length).decode("utf-8", errors="replace")
        match pid:
            case ProviderId.CODEX:
                for row in codex_transcript.normalize_codex_line(
                    raw, native_id, qualified_session_id=qualified_session_id
                ):
                    meaningful = meaningful_transcript_turn_at(row)
                    if meaningful is not None:
                        return meaningful
            case ProviderId.CLAUDE | ProviderId.OMP:
                try:
                    parsed = _loads_json(raw)
                except (ValueError, json.JSONDecodeError):
                    continue
                if isinstance(parsed, Mapping):
                    meaningful = meaningful_transcript_turn_at(cast(Mapping[str, object], parsed))
                    if meaningful is not None:
                        return meaningful
            case ProviderId.ANTIGRAVITY:
                try:
                    parsed = _loads_json(raw)
                except (ValueError, json.JSONDecodeError):
                    continue
                meaningful = antigravity_meaningful_turn_at(
                    parsed, extract_user_text=extract_antigravity_user_text
                )
                if meaningful is not None:
                    return meaningful
            case _:
                assert_never(pid)
    return None


def scan_transcript_lines_for_stats(
    lines: Iterable[str | bytes],
    *,
    provider: str,
    native_id: str,
    qualified_session_id: str,
    turns: int,
    last_meaningful_turn_at: float | None,
    extract_antigravity_user_text: Callable[[object], str],
    unsupported_error: type[Exception],
) -> tuple[int, float | None]:
    """Fold transcript lines into (turns, last_meaningful_turn_at) using ProviderId dispatch."""
    pid = _require_supported_provider(provider, unsupported_error)
    for raw in lines:
        if not raw.strip():
            continue
        match pid:
            case ProviderId.CODEX:
                for row in codex_transcript.normalize_codex_line(
                    raw, native_id, qualified_session_id=qualified_session_id
                ):
                    if _as_mapping(row.get("message")).get("role") == "user":
                        turns += 1
                    meaningful_at = meaningful_transcript_turn_at(row)
                    if meaningful_at is not None:
                        last_meaningful_turn_at = max(
                            last_meaningful_turn_at or meaningful_at, meaningful_at
                        )
            case ProviderId.CLAUDE | ProviderId.OMP:
                try:
                    parsed = _loads_json(raw)
                except (ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(parsed, Mapping):
                    continue
                obj = cast(Mapping[str, object], parsed)
                user_type = "user" if pid is ProviderId.CLAUDE else "message"
                if (
                    obj.get("type") == user_type
                    and _as_mapping(obj.get("message")).get("role") == "user"
                ):
                    turns += 1
                meaningful_at = meaningful_transcript_turn_at(obj)
                if meaningful_at is not None:
                    last_meaningful_turn_at = max(
                        last_meaningful_turn_at or meaningful_at, meaningful_at
                    )
            case ProviderId.ANTIGRAVITY:
                try:
                    parsed = _loads_json(raw)
                except (ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(parsed, Mapping):
                    continue
                obj = cast(Mapping[str, object], parsed)
                if (
                    str(obj.get("source") or "").strip().upper() == "USER_EXPLICIT"
                    and str(obj.get("type") or "").strip().upper() == "USER_INPUT"
                ):
                    turns += 1
                meaningful_at = antigravity_meaningful_turn_at(
                    obj, extract_user_text=extract_antigravity_user_text
                )
                if meaningful_at is not None:
                    last_meaningful_turn_at = max(
                        last_meaningful_turn_at or meaningful_at, meaningful_at
                    )
            case _:
                assert_never(pid)
    return turns, last_meaningful_turn_at
