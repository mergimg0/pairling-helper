"""Fast reverse-scan and binary-chunk readers for Claude pickers and session metadata.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import os
from typing import IO, TYPE_CHECKING, Final, cast

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

_HEAD_LINES_CAP: Final[int] = 120
_META_CHUNK_BYTES: Final[int] = 256 * 1024
_PREVIEW_CHUNK_BYTES: Final[int] = 64 * 1024
_RESUME_PREVIEW_SCAN_CAP_BYTES: Final[int] = 8 * 1024 * 1024
_RESUME_PREVIEW_MAX_CHARS: Final[int] = 2000


def _extract_claude_user_preview(raw_line: bytes) -> str:
    if b'"user"' not in raw_line:
        return ""
    try:
        obj = cast("object", json.loads(raw_line))
    except ValueError:
        return ""
    if not isinstance(obj, dict):
        return ""
    rec = cast("Mapping[str, object]", obj)
    if rec.get("type") != "user":
        return ""
    msg_obj = rec.get("message")
    if not isinstance(msg_obj, dict):
        return ""
    content = cast("Mapping[str, object]", msg_obj).get("content")
    text = ""
    if isinstance(content, str):
        text = content
    elif isinstance(content, list):
        for blk in cast("list[object]", content):
            if isinstance(blk, dict):
                bd = cast("Mapping[str, object]", blk)
                if bd.get("type") == "text":
                    text = str(bd.get("text") or "")
                    break
    return text.replace("\n", " ").strip()[:120]


def _extract_claude_user_text_from_rec(rec: Mapping[str, object]) -> str:
    if rec.get("type") != "user":
        return ""
    msg_obj = rec.get("message")
    if not isinstance(msg_obj, dict):
        return ""
    content = cast("Mapping[str, object]", msg_obj).get("content")
    if isinstance(content, str):
        return " ".join(content.split())[:140]
    if isinstance(content, list):
        for blk in cast("list[object]", content):
            if isinstance(blk, dict):
                bd = cast("Mapping[str, object]", blk)
                if bd.get("type") == "text":
                    return " ".join(str(bd.get("text") or "").split())[:140]
    return ""


def _extract_claude_resume_fields(
    raw_line: bytes,
    *,
    need_preview: bool,
    need_cwd: bool,
) -> tuple[str, str]:
    if not need_preview and not need_cwd:
        return "", ""
    if (need_preview and not need_cwd and b'"user"' not in raw_line) or (
        need_cwd and not need_preview and b'"cwd"' not in raw_line
    ):
        return "", ""
    try:
        obj = cast("object", json.loads(raw_line))
    except ValueError:
        return "", ""
    if not isinstance(obj, dict):
        return "", ""
    rec = cast("Mapping[str, object]", obj)
    raw_cwd = rec.get("cwd") if need_cwd else None
    cwd_val = raw_cwd.strip() if isinstance(raw_cwd, str) else ""
    preview_val = _extract_claude_user_text_from_rec(rec) if need_preview else ""
    return preview_val, cwd_val


def fast_claude_resume_summary_with_cwd(
    file_obj: IO[bytes],
    *,
    need_cwd: bool = False,
) -> tuple[int, str, str]:
    """Return `(non_empty_line_count, first_user_preview, detected_cwd)` with binary tail counting."""
    preview = ""
    detected_cwd = ""
    turns = 0
    for raw in file_obj:
        if not raw.strip():
            continue
        turns += 1
        found_preview, found_cwd = _extract_claude_resume_fields(
            raw,
            need_preview=not preview,
            need_cwd=need_cwd and not detected_cwd,
        )
        if found_preview and not preview:
            preview = found_preview
        if found_cwd and not detected_cwd:
            detected_cwd = found_cwd
        if preview and (not need_cwd or detected_cwd):
            break
    trailing_has_data = False
    while True:
        chunk = file_obj.read(_META_CHUNK_BYTES)
        if not chunk:
            break
        turns += chunk.count(b"\n")
        trailing_has_data = not chunk.endswith(b"\n")
    if trailing_has_data:
        turns += 1
    return turns, preview, detected_cwd


def fast_claude_resume_summary(file_obj: IO[bytes]) -> tuple[int, str]:
    """Return `(non_empty_line_count, first_user_preview)` without JSON-parsing the whole file."""
    preview = ""
    turns = 0
    for raw in file_obj:
        if not raw.strip():
            continue
        turns += 1
        if not preview:
            preview = _extract_claude_user_preview(raw)
        if preview:
            break
    trailing_has_data = False
    while True:
        chunk = file_obj.read(_META_CHUNK_BYTES)
        if not chunk:
            break
        turns += chunk.count(b"\n")
        trailing_has_data = not chunk.endswith(b"\n")
    if trailing_has_data:
        turns += 1
    return turns, preview


def fast_session_meta_head_and_count(file_obj: IO[bytes]) -> tuple[str, int]:
    """Read first 120 lines as UTF-8 and count total lines via binary chunks."""
    head_lines: list[str] = []
    line_count = 0
    while line_count < _HEAD_LINES_CAP:
        raw = file_obj.readline()
        if not raw:
            return "".join(head_lines), line_count
        head_lines.append(raw.decode("utf-8", errors="replace"))
        line_count += 1
    trailing = False
    while True:
        chunk = file_obj.read(_META_CHUNK_BYTES)
        if not chunk:
            break
        line_count += chunk.count(b"\n")
        trailing = not chunk.endswith(b"\n")
    if trailing:
        line_count += 1
    return "".join(head_lines), line_count


def _assistant_content_chunks(content: object) -> list[str]:
    if isinstance(content, str):
        return [content] if content.strip() else []
    if not isinstance(content, list):
        return []
    chunks: list[str] = []
    for blk in cast("list[object]", content):
        if isinstance(blk, dict):
            bd = cast("Mapping[str, object]", blk)
            txt = bd.get("text")
            if bd.get("type") == "text" and isinstance(txt, str) and txt.strip():
                chunks.append(txt)
    return chunks


def _extract_claude_assistant_text(raw_line: bytes) -> tuple[str, str]:
    """Return `(role, text)` for user/assistant JSONL lines, or `('', '')`."""
    if b'"assistant"' not in raw_line and b'"user"' not in raw_line:
        return "", ""
    try:
        obj = cast("object", json.loads(raw_line))
    except ValueError:
        return "", ""
    if not isinstance(obj, dict):
        return "", ""
    rec = cast("Mapping[str, object]", obj)
    role = str(rec.get("type") or "")
    if role == "user":
        return "user", ""
    msg = rec.get("message") if role == "assistant" else None
    chunks = (
        _assistant_content_chunks(cast("Mapping[str, object]", msg).get("content"))
        if isinstance(msg, dict)
        else []
    )
    return ("assistant", "\n".join(chunks)) if chunks else ("", "")


def _iter_lines_reversed(file_obj: IO[bytes], max_scan_bytes: int) -> Iterator[bytes]:
    """Yield raw lines from EOF backward lazily up to `max_scan_bytes`."""
    _ = file_obj.seek(0, os.SEEK_END)
    pos = file_obj.tell()
    floor = max(0, pos - max_scan_bytes)
    remainder = b""
    while pos > floor:
        step = min(_PREVIEW_CHUNK_BYTES, pos - floor)
        pos -= step
        _ = file_obj.seek(pos, os.SEEK_SET)
        chunk = file_obj.read(step) + remainder
        parts = chunk.split(b"\n")
        remainder = parts[0]
        for line in reversed(parts[1:]):
            if line.strip():
                yield line
    if remainder.strip():
        yield remainder


def _cap_resume_preview(text: str) -> str:
    if len(text) > _RESUME_PREVIEW_MAX_CHARS:
        return text[:1000] + "\n\n…[truncated]…\n\n" + text[-1000:]
    return text


def reverse_claude_resume_preview(file_obj: IO[bytes], n: int) -> list[str]:
    """Collect the last `n` assistant turns by scanning backward from EOF."""
    target_turns = max(1, min(n, 5))
    completed_rev: list[str] = []
    current_rev: list[str] = []
    for raw in _iter_lines_reversed(file_obj, _RESUME_PREVIEW_SCAN_CAP_BYTES):
        role, text = _extract_claude_assistant_text(raw)
        if role == "user":
            if current_rev:
                current_rev.reverse()
                completed_rev.append(_cap_resume_preview("\n\n".join(current_rev)))
                current_rev = []
                if len(completed_rev) >= target_turns:
                    break
        elif role == "assistant" and text:
            current_rev.append(text)
    if current_rev and len(completed_rev) < target_turns:
        current_rev.reverse()
        completed_rev.append(_cap_resume_preview("\n\n".join(current_rev)))
    completed_rev.reverse()
    return completed_rev
