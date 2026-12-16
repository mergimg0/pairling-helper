"""Strictly typed Codex rollout JSONL normalization, indexing, and usage parsing.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Zero dependency on
daemon module globals; all path authorization and caching policy stays explicit.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Final, Protocol, TypedDict, cast, runtime_checkable

_COMPACT_SEPARATORS: Final[tuple[str, str]] = (",", ":")
_TEXT_BLOCK_TYPES: Final[frozenset[str]] = frozenset({"text", "output_text", "input_text"})
_TERMINAL_TOOL_STATUSES: Final[frozenset[str]] = frozenset({"completed", "failed", "cancelled"})


class CodexRolloutMeta(TypedDict):
    id: str
    cwd: str
    timestamp: object
    model: object
    source: object
    originator: object


class CodexUsageSnapshot(TypedDict):
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    total_tokens: int
    context_window: int


def compact_json_text(value: object) -> str:
    """Serialize arbitrary JSON-ish data compactly, falling back to str()."""
    try:
        return json.dumps(value, ensure_ascii=False, separators=_COMPACT_SEPARATORS)
    except (TypeError, ValueError):
        return str(value)


def _loads_json(raw: str | bytes) -> object:
    return cast(object, json.loads(raw))


def _as_mapping(value: object) -> Mapping[str, object]:
    if isinstance(value, Mapping):
        return cast(Mapping[str, object], value)
    return {}


def text_from_codex_value(value: object) -> str:
    """Flatten Codex payload values (str, block list, or dict) into plain text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        pieces: list[str] = []
        for item in cast(list[object], value):
            if isinstance(item, Mapping):
                item_map = cast(Mapping[str, object], item)
                raw = item_map.get("text") or item_map.get("content") or item_map.get("output_text")
                if isinstance(raw, str):
                    pieces.append(raw)
            elif isinstance(item, str):
                pieces.append(item)
        return "\n".join(pieces) if pieces else compact_json_text(cast(object, value))
    if isinstance(value, Mapping):
        mapping = cast(Mapping[str, object], value)
        for key in ("text", "message", "content", "output_text"):
            candidate = mapping.get(key)
            if isinstance(candidate, str):
                return candidate
        try:
            return json.dumps({k: v for k, v in mapping.items()}, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(cast(object, value))
    return str(value)


def codex_content_blocks(content: object) -> list[dict[str, object]]:  # allow-wire-dict
    """Normalize Codex message content into Claude-compatible content block dicts."""
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    if isinstance(content, list):
        blocks: list[dict[str, object]] = []
        for item in cast(list[object], content):
            if not isinstance(item, Mapping):
                if isinstance(item, str):
                    blocks.append({"type": "text", "text": item})
                continue
            item_map = cast(Mapping[str, object], item)
            typ = item_map.get("type")
            if isinstance(typ, str) and typ in _TEXT_BLOCK_TYPES:
                text = item_map.get("text") or item_map.get("content") or ""
                if text:
                    blocks.append({"type": "text", "text": text})
            elif typ == "reasoning":
                text = text_from_codex_value(item_map.get("summary") or item_map.get("content"))
                if text:
                    blocks.append({"type": "thinking", "thinking": text})
            else:
                text = item_map.get("text") or item_map.get("content")
                if isinstance(text, str) and text:
                    blocks.append({"type": "text", "text": text})
        return blocks
    text = text_from_codex_value(content)
    return [{"type": "text", "text": text}] if text else []


def codex_tool_input(value: object) -> dict[str, object]:  # allow-wire-dict
    """Coerce Codex tool arguments/input into a JSON-object dictionary."""
    if isinstance(value, Mapping):
        return dict(cast(Mapping[str, object], value))
    if isinstance(value, str):
        try:
            parsed = _loads_json(value)
        except (ValueError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            return cast(dict[str, object], parsed)
        if parsed is not None:
            return {"input": parsed}
        return {"input": value}
    if value is None:
        return {}
    return {"input": value}


def codex_row_semantic_key(role: str, blocks: Sequence[Mapping[str, object]]) -> str:
    """Compute a 24-hex semantic deduplication digest for a normalized Codex row."""
    parts: list[str] = [role]
    for block in blocks:
        btype = str(block.get("type") or "")
        parts.append(btype)
        if btype == "text":
            parts.append(text_from_codex_value(block.get("text")).strip())
        elif btype == "thinking":
            parts.append(text_from_codex_value(block.get("thinking")).strip())
        elif btype == "tool_use":
            parts.append(str(block.get("id") or ""))
            parts.append(str(block.get("name") or ""))
        elif btype == "tool_result":
            parts.append(str(block.get("tool_use_id") or ""))
            parts.append(text_from_codex_value(block.get("content")).strip())
        else:
            parts.append(text_from_codex_value(block).strip())
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8", errors="replace")).hexdigest()
    return digest[:24]


def strip_codex_row_metadata(row: Mapping[str, object]) -> dict[str, object]:  # allow-wire-dict
    """Strip internal deduplication keys before emitting normalized NDJSON rows."""
    if "_codex_source" not in row and "_codex_semantic_key" not in row:
        return dict(row)
    clean = dict(row)
    _ = clean.pop("_codex_source", None)
    _ = clean.pop("_codex_semantic_key", None)
    return clean


def _short_sha(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:16]


def normalize_codex_line(  # allow-wire-dict
    line: str | bytes,
    session_id: str,
    *,
    qualified_session_id: str,
    include_event_messages: bool = False,
    with_metadata: bool = False,
) -> list[dict[str, object]]:
    """Normalize a single Codex JSONL rollout record into 0+ Pairling transcript rows."""
    text_line = line.decode("utf-8", errors="replace") if isinstance(line, bytes) else line
    if not text_line.strip():
        return []
    try:
        parsed = _loads_json(text_line)
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(parsed, Mapping):
        return []
    obj = cast(Mapping[str, object], parsed)
    ts = obj.get("timestamp")
    payload = _as_mapping(obj.get("payload"))
    typ = obj.get("type")
    rows: list[dict[str, object]] = []

    def emit(role: str, blocks: Sequence[Mapping[str, object]], suffix: str, source: str) -> None:
        if not blocks:
            return
        out: dict[str, object] = {
            "uuid": f"codex-{_short_sha(text_line + suffix)}",
            "type": role,
            "timestamp": ts,
            "sessionId": qualified_session_id,
            "message": {"role": role, "content": list(blocks)},
        }
        if with_metadata:
            out["_codex_source"] = source
            out["_codex_semantic_key"] = codex_row_semantic_key(role, blocks)
        rows.append(out)

    if typ == "event_msg":
        if not include_event_messages:
            return rows
        event_type = payload.get("type")
        if event_type == "user_message":
            msg_text = text_from_codex_value(
                payload.get("message") or payload.get("text") or payload.get("content")
            )
            emit("user", [{"type": "text", "text": msg_text}], "user", "event_msg")
        elif event_type == "agent_message":
            msg_text = text_from_codex_value(
                payload.get("message") or payload.get("text") or payload.get("content")
            )
            emit("assistant", [{"type": "text", "text": msg_text}], "agent", "event_msg")
        elif event_type == "exec_command_end":
            msg_text = text_from_codex_value(
                payload.get("aggregated_output") or payload.get("stdout") or payload
            )
            emit(
                "assistant",
                [{"type": "tool_result", "tool_use_id": payload.get("call_id"), "content": msg_text}],
                "exec-end",
                "event_msg",
            )
        return rows

    if typ != "response_item":
        return rows

    item_type = payload.get("type")
    if item_type == "message":
        role = payload.get("role")
        if role not in ("user", "assistant"):
            return rows
        emit(str(role), codex_content_blocks(payload.get("content")), "message", "response_item")
    elif item_type == "reasoning":
        rtext = text_from_codex_value(payload.get("summary") or payload.get("content"))
        if rtext:
            emit("assistant", [{"type": "thinking", "thinking": rtext}], "reasoning", "response_item")
    elif item_type == "function_call":
        args: object = payload.get("arguments") or payload.get("input") or {}
        if isinstance(args, str):
            try:
                args = _loads_json(args)
            except (ValueError, json.JSONDecodeError):
                args = {"arguments": args}
        emit(
            "assistant",
            [{
                "type": "tool_use",
                "id": payload.get("call_id") or payload.get("id"),
                "name": payload.get("name") or payload.get("tool_name") or "tool",
                "input": args,
            }],
            "tool-use",
            "response_item",
        )
    elif item_type == "function_call_output":
        content = payload.get("output") or payload.get("content") or payload.get("tool_response")
        emit(
            "assistant",
            [{
                "type": "tool_result",
                "tool_use_id": payload.get("call_id") or payload.get("tool_use_id"),
                "content": text_from_codex_value(content),
            }],
            "tool-result",
            "response_item",
        )
    elif item_type in ("custom_tool_call", "tool_search_call"):
        call_id = payload.get("call_id") or payload.get("id")
        name = payload.get("name") or ("tool_search" if item_type == "tool_search_call" else "tool")
        tool_input = payload.get("input")
        if tool_input is None:
            tool_input = payload.get("arguments") or payload.get("execution")
        emit(
            "assistant",
            [{"type": "tool_use", "id": call_id, "name": name, "input": codex_tool_input(tool_input)}],
            f"{item_type}-call",
            "response_item",
        )
    elif item_type in ("custom_tool_call_output", "tool_search_output"):
        content = payload.get("output")
        if content is None:
            content = payload.get("tools") or payload.get("execution") or payload
        emit(
            "assistant",
            [{
                "type": "tool_result",
                "tool_use_id": payload.get("call_id") or payload.get("id"),
                "content": text_from_codex_value(content),
            }],
            f"{item_type}-result",
            "response_item",
        )
    elif item_type == "web_search_call":
        call_id = payload.get("id") or payload.get("call_id")
        if not call_id:
            call_id = f"codex-web-{_short_sha(text_line + 'web-search-call')}"
        blocks: list[dict[str, object]] = [{
            "type": "tool_use",
            "id": call_id,
            "name": "web_search",
            "input": codex_tool_input(payload.get("action")),
        }]
        status = payload.get("status")
        if isinstance(status, str) and status in _TERMINAL_TOOL_STATUSES:
            blocks.append({
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": f"Search {status}.",
                "is_error": status == "failed",
            })
        emit("assistant", blocks, "web-search", "response_item")
    elif item_type == "agent_message":
        content = text_from_codex_value(payload.get("content"))
        author = str(payload.get("author") or "agent")
        recipient = str(payload.get("recipient") or "")
        direction = f"{author} to {recipient}" if recipient else author
        if content:
            emit(
                "assistant",
                [{"type": "text", "text": f"{direction}: {content}"}],
                "agent-message",
                "response_item",
            )
    elif item_type:
        call_id = payload.get("call_id") or payload.get("id") or f"codex-{item_type}"
        visible = {
            key: value
            for key, value in payload.items()
            if key not in ("type", "internal_chat_message_metadata_passthrough")
        }
        blocks = [{"type": "tool_use", "id": call_id, "name": str(item_type), "input": visible}]
        status = payload.get("status")
        if isinstance(status, str) and status in _TERMINAL_TOOL_STATUSES:
            result = (
                payload.get("output")
                or payload.get("summary")
                or payload.get("error")
                or status
            )
            blocks.append({
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": text_from_codex_value(result),
                "is_error": status == "failed",
            })
        emit("assistant", blocks, f"generic-{item_type}", "response_item")
    _ = session_id
    return rows


@runtime_checkable
class _SeekableStream(Protocol):
    def seekable(self) -> bool: ...
    def tell(self) -> int: ...
    def seek(self, offset: int, whence: int = 0, /) -> int: ...


def _strip_line_ending(raw: bytes | str) -> bytes | str:
    return raw.rstrip(b"\r\n") if isinstance(raw, bytes) else raw.rstrip("\r\n")


def _row_is_deduped_event(row: Mapping[str, object], canonical_keys: set[str]) -> bool:
    key = row.get("_codex_semantic_key")
    return row.get("_codex_source") == "event_msg" and isinstance(key, str) and key in canonical_keys


def iter_codex_rows(  # allow-wire-dict
    fh: Iterable[bytes | str], session_id: str, *,
    qualified_session_id: str | None = None, include_event_fallback: bool = True,
) -> Iterator[dict[str, object]]:
    """Stream normalized Codex rows from a line iterable, deduplicating fallback event_msg rows."""
    qsid = qualified_session_id or (session_id if ":" in session_id else f"codex:{session_id}")
    if not include_event_fallback:
        for raw in fh:
            yield from normalize_codex_line(_strip_line_ending(raw), session_id, qualified_session_id=qsid)
        return
    if isinstance(fh, _SeekableStream) and fh.seekable():
        start_pos, canonical_keys = fh.tell(), set[str]()
        for raw in fh:
            if (b"response_item" not in raw) if isinstance(raw, bytes) else ("response_item" not in raw):
                continue
            for row in normalize_codex_line(_strip_line_ending(raw), session_id, qualified_session_id=qsid, with_metadata=True):
                if isinstance(key := row.get("_codex_semantic_key"), str):
                    canonical_keys.add(key)
        _ = fh.seek(start_pos)
        for raw in fh:
            for row in normalize_codex_line(
                _strip_line_ending(raw), session_id, qualified_session_id=qsid, include_event_messages=True, with_metadata=True
            ):
                if not _row_is_deduped_event(row, canonical_keys):
                    yield strip_codex_row_metadata(row)
        return
    buffered, canonical_keys = list[dict[str, object]](), set[str]()
    for raw in fh:
        for row in normalize_codex_line(
            _strip_line_ending(raw), session_id, qualified_session_id=qsid, include_event_messages=True, with_metadata=True
        ):
            if row.get("_codex_source") != "event_msg" and isinstance(key := row.get("_codex_semantic_key"), str):
                canonical_keys.add(key)
            buffered.append(row)
    for row in buffered:
        if not _row_is_deduped_event(row, canonical_keys):
            yield strip_codex_row_metadata(row)


def normalize_codex_ndjson(
    data: bytes | str, session_id: str, *, qualified_session_id: str, include_event_fallback: bool = True,
) -> str:
    """Normalize a full Codex rollout NDJSON chunk, deduplicating fallback event_msg rows."""
    stream: Iterable[bytes | str] = io.BytesIO(data) if isinstance(data, bytes) else io.StringIO(data)
    out = [
        json.dumps(row, ensure_ascii=False)
        for row in iter_codex_rows(stream, session_id, qualified_session_id=qualified_session_id, include_event_fallback=include_event_fallback)
    ]
    return "\n".join(out) + ("\n" if out else "")


def parse_codex_rollout_meta_line(first_line: str) -> CodexRolloutMeta | None:
    """Parse the session metadata header from line 1 of a Codex rollout JSONL file."""
    if not first_line:
        return None
    try:
        parsed = _loads_json(first_line)
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    obj = cast(Mapping[str, object], parsed)
    payload = _as_mapping(obj.get("payload"))
    sid = payload.get("id") or obj.get("id")
    cwd = payload.get("cwd") or obj.get("cwd")
    if not isinstance(sid, str) or not sid or not isinstance(cwd, str) or not cwd:
        return None
    return {
        "id": sid,
        "cwd": cwd,
        "timestamp": payload.get("timestamp") or obj.get("timestamp"),
        "model": payload.get("model"),
        "source": payload.get("source") or obj.get("source"),
        "originator": payload.get("originator") or obj.get("originator"),
    }


def scan_codex_rollout_paths(root: Path) -> list[Path]:
    """Walk root without following symlinks and return rollout-*.jsonl files newest-first."""
    timed_paths: list[tuple[float, Path]] = []

    def scan_dir(dir_path: str) -> None:
        try:
            with os.scandir(dir_path) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        scan_dir(entry.path)
                    elif (
                        stat.S_ISREG(st.st_mode)
                        and entry.name.startswith("rollout-")
                        and entry.name.endswith(".jsonl")
                    ):
                        timed_paths.append((st.st_mtime, Path(entry.path)))
        except OSError:
            return

    scan_dir(str(root))
    timed_paths.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in timed_paths]


def codex_rollout_file_identity(path: Path) -> tuple[str, int, int, int, int, int] | None:
    """Return an immutable (path, link_dev, link_ino, mode, target_dev, target_ino) fingerprint."""
    try:
        link_stat = path.lstat()
        target_stat = path.stat() if stat.S_ISLNK(link_stat.st_mode) else link_stat
    except OSError:
        return None
    return (
        str(path),
        int(link_stat.st_dev),
        int(link_stat.st_ino),
        int(link_stat.st_mode),
        int(target_stat.st_dev),
        int(target_stat.st_ino),
    )


def extract_codex_usage_from_tail(tail: str) -> CodexUsageSnapshot | None:
    """Extract the most recent Codex token_count usage block from a UTF-8 tail chunk."""
    for raw in reversed(tail.splitlines()):
        line = raw.strip()
        if not line or "token_count" not in line:
            continue
        try:
            parsed = _loads_json(line)
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(parsed, Mapping):
            continue
        payload = _as_mapping(cast(Mapping[str, object], parsed).get("payload"))
        info = _as_mapping(payload.get("info"))
        usage = _as_mapping(info.get("last_token_usage") or info.get("total_token_usage"))
        if not usage:
            continue
        inp = _int_or_zero(usage.get("input_tokens"))
        cached = _int_or_zero(usage.get("cached_input_tokens"))
        out = _int_or_zero(usage.get("output_tokens")) + _int_or_zero(
            usage.get("reasoning_output_tokens")
        )
        total = _int_or_zero(usage.get("total_tokens")) or (inp + out)
        window = _int_or_zero(info.get("model_context_window")) or 200_000
        if total > 0:
            return {
                "input_tokens": inp,
                "cached_input_tokens": cached,
                "output_tokens": out,
                "total_tokens": total,
                "context_window": window,
            }
    return None


def _int_or_zero(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float, str)):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def scan_codex_first_prompt(
    lines: Iterable[str],
    *,
    session_id: str,
    qualified_session_id: str,
    max_chars: int = 500,
) -> tuple[str | None, bool]:
    """Scan prefix lines of a Codex rollout for the first non-injected user prompt."""
    malformed_before_prompt = False
    for line in lines:
        if not line.strip():
            continue
        try:
            parsed = _loads_json(line)
        except (ValueError, json.JSONDecodeError):
            malformed_before_prompt = True
            break
        if not isinstance(parsed, Mapping):
            malformed_before_prompt = True
            break
        obj = cast(Mapping[str, object], parsed)
        payload = _as_mapping(obj.get("payload"))
        if obj.get("type") == "event_msg" and payload.get("type") == "user_message":
            text = text_from_codex_value(
                payload.get("message") or payload.get("text") or payload.get("content")
            ).strip()
            if text:
                return text[:max_chars], False
        for row in normalize_codex_line(
            line, session_id, qualified_session_id=qualified_session_id
        ):
            msg = _as_mapping(row.get("message"))
            if msg.get("role") != "user":
                continue
            content = msg.get("content")
            if not isinstance(content, list) or not content:
                continue
            first = cast(list[object], content)[0]
            if not isinstance(first, Mapping):
                continue
            raw_text = cast(Mapping[str, object], first).get("text")
            if isinstance(raw_text, str) and raw_text.strip():
                candidate = raw_text.strip()
                is_injected = (
                    candidate.startswith("# AGENTS.md instructions for ")
                    and "\n\n<INSTRUCTIONS>\n" in candidate
                )
                if not is_injected:
                    return candidate[:max_chars], False
    return None, malformed_before_prompt
