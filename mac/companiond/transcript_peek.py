"""Strictly typed transcript peeking, bounded prefix/tail I/O, and Claude usage parsing.

Pure Python 3.12 stdlib module extracted from pairlingd.py.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Iterator, Mapping, MutableMapping
from pathlib import Path
from typing import BinaryIO, Final, TypedDict, cast

_PEEK_SKIP_TAGS: Final[tuple[str, ...]] = (
    "<local-command-caveat>",
    "<local-command-stdout>",
    "<local-command-stderr>",
    "<system-reminder>",
    "<command-name>",
    "<command-message>",
    "<command-args>",
    "<task-notification>",
    "<persisted-output>",
)
_CONVERSATIONAL_BLOCK_TYPES: Final[frozenset[str]] = frozenset(
    {"text", "input_text", "output_text"}
)
_XML_TAG_RE: Final[re.Pattern[str]] = re.compile(r"<[^>]+>")


class ClaudeUsageSnapshot(TypedDict):
    input_tokens: int
    uncached_input_tokens: int
    cache_read_input_tokens: int
    cache_creation_input_tokens: int
    output_tokens: int
    total_tokens: int
    context_window: int
    model: str


def _loads_json_mapping(raw: str | bytes) -> Mapping[str, object] | None:
    try:
        parsed = cast(object, json.loads(raw))
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    return cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else None


def _as_mapping(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else {}


def _int_or_zero(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float, str)):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def read_file_tail_utf8(path: Path, *, max_bytes: int = 256 * 1024) -> str | None:
    """Read up to the final max_bytes of a file decoded as UTF-8."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                _ = fh.seek(size - max_bytes)
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None


def extract_latest_claude_usage(path: Path) -> ClaudeUsageSnapshot | None:
    """Extract the most recent non-zero Claude token usage snapshot from a transcript tail."""
    tail = read_file_tail_utf8(path)
    if tail is None:
        return None
    for raw in reversed(tail.splitlines()):
        line = raw.strip()
        if not line or '"usage"' not in line:
            continue
        obj = _loads_json_mapping(line)
        if obj is None:
            continue
        msg = _as_mapping(obj.get("message"))
        usage = _as_mapping(msg.get("usage"))
        if not usage:
            continue
        inp = _int_or_zero(usage.get("input_tokens"))
        cache_read = _int_or_zero(usage.get("cache_read_input_tokens"))
        cache_create = _int_or_zero(usage.get("cache_creation_input_tokens"))
        out = _int_or_zero(usage.get("output_tokens"))
        total = inp + cache_read + cache_create + out
        if total > 0:
            model_raw = str(msg.get("model") or "")
            window = 1_000_000 if "[1m]" in model_raw.lower() else 200_000
            return {
                "input_tokens": inp + cache_read + cache_create,
                "uncached_input_tokens": inp,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": cache_create,
                "output_tokens": out,
                "total_tokens": total,
                "context_window": window,
                "model": model_raw,
            }
    return None


def tail_lines_from_handle(
    handle: BinaryIO,
    *,
    max_lines: int = 240,
    max_bytes: int = 262_144,
) -> list[bytes]:
    """Read at most max_lines trailing byte lines within max_bytes from an open handle."""
    size = os.fstat(handle.fileno()).st_size
    start = max(0, size - max_bytes)
    _ = handle.seek(start)
    data = handle.read(min(size, max_bytes))
    if start > 0:
        first_newline = data.find(b"\n")
        data = data[first_newline + 1:] if first_newline >= 0 else b""
    return data.splitlines()[-max_lines:]


def iter_jsonl_prefix_lines_from_handle(
    handle: BinaryIO,
    *,
    max_lines: int,
    max_bytes: int,
    scan_status: MutableMapping[str, str] | None = None,
) -> Iterator[str]:
    """Yield UTF-8 prefix lines bounded by both max_lines and max_bytes."""
    def stop(reason: str) -> None:
        if scan_status is not None:
            scan_status["stop_reason"] = reason

    stop("unknown")
    remaining = max(1, int(max_bytes))
    for _ in range(max(1, int(max_lines))):
        raw = handle.readline(remaining + 1)
        if not raw:
            stop("eof")
            return
        if len(raw) > remaining:
            stop("byte_limit")
            return
        remaining -= len(raw)
        yield raw.decode("utf-8", errors="replace")
        if remaining <= 0:
            stop("eof" if not handle.read(1) else "byte_limit")
            return
    stop("eof" if not handle.read(1) else "line_limit")


def peek_cwd_from_lines(lines: Iterable[str]) -> str:
    """Return the first non-empty cwd string found in transcript prefix lines."""
    for line in lines:
        obj = _loads_json_mapping(line)
        if obj is not None:
            cwd = obj.get("cwd")
            if isinstance(cwd, str) and cwd:
                return cwd
    return ""


def peek_first_prompt_from_lines(lines: Iterable[str], *, max_chars: int = 200) -> str | None:
    """Return the first real (non-harness, non-empty) user prompt snippet from Claude lines."""
    for line in lines:
        obj = _loads_json_mapping(line)
        if obj is None or obj.get("type") != "user":
            continue
        content = _as_mapping(obj.get("message")).get("content")
        text: str | None = content if isinstance(content, str) else None
        if isinstance(content, list):
            pieces: list[str] = []
            for raw_block in cast(list[object], content):
                if not isinstance(raw_block, Mapping):
                    continue
                block = cast(Mapping[str, object], raw_block)
                if str(block.get("type") or "text") not in _CONVERSATIONAL_BLOCK_TYPES:
                    continue
                value = block.get("text") or block.get("content")
                if isinstance(value, str):
                    pieces.append(value)
            text = "\n".join(pieces) if pieces else None
        if not text:
            continue
        stripped = text.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if any(tag in lower for tag in _PEEK_SKIP_TAGS):
            continue
        cleaned = _XML_TAG_RE.sub("", stripped).strip()
        if len(cleaned) < 4:
            continue
        first_line = cleaned.split("\n", 1)[0].strip()
        return first_line[:max_chars] if first_line else None
    return None


def extract_assistant_text_from_jsonl_line(raw_line: bytes | str) -> str | None:
    """Extract joined assistant text blocks from a single Claude transcript JSONL line."""
    obj = _loads_json_mapping(raw_line)
    if obj is None or obj.get("type") != "assistant":
        return None
    content = _as_mapping(obj.get("message")).get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for raw_block in cast(list[object], content):
            if isinstance(raw_block, Mapping):
                block = cast(Mapping[str, object], raw_block)
                if block.get("type") == "text":
                    t = block.get("text")
                    if isinstance(t, str) and t:
                        parts.append(t)
        joined = "\n\n".join(parts)
        return joined if joined else None
    if isinstance(content, str) and content:
        return content
    return None


def scan_last_assistant_text_from_handle(
    handle: BinaryIO,
    file_size: int,
    *,
    max_chars: int = 4000,
    tail_window: int = 262_144,
) -> str | None:
    """Scan tail (with full-file fallback on giant tool results) for latest assistant text."""
    start = max(0, file_size - tail_window)
    _ = handle.seek(start)
    chunk = handle.read(min(file_size, tail_window))
    if start > 0:
        nl = chunk.find(b"\n")
        chunk = chunk[nl + 1:] if nl >= 0 else b""
    for raw_line in reversed(chunk.splitlines()):
        extracted = extract_assistant_text_from_jsonl_line(raw_line)
        if extracted:
            return extracted[:max_chars]
    if start > 0:
        last_text: str | None = None
        _ = handle.seek(0)
        for raw_line in handle:
            extracted = extract_assistant_text_from_jsonl_line(raw_line)
            if extracted:
                last_text = extracted[:max_chars]
        return last_text
    return None
