"""Strictly typed session transcript export renderers (Markdown, JSONL, HTML).

Replaces the inline Codex/Claude export loops and 5x duplicated download
response blocks in Handler._handle_session_export with pure, testable functions
returning a frozen ExportArtifact. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import html
import json
import re
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, Protocol, cast

type ExportFormat = Literal["md", "json", "html"]
type ExportVerbosity = Literal["prose", "clean", "full"]

_SPOOL_MAX_BYTES: Final[int] = 256 * 1024
_STREAM_CHUNK_CHARS: Final[int] = 65536


class _BinaryWriter(Protocol):
    def write(self, data: bytes, /) -> int: ...

CODE_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"```(\w*)\n(.*?)\n```", flags=re.DOTALL)

CODEX_HTML_STYLE: Final[str] = (
    "<style>body{font:14px -apple-system,BlinkMacSystemFont,sans-serif;max-width:880px;"
    "margin:32px auto;padding:0 18px;line-height:1.45}"
    "pre{white-space:pre-wrap;background:#f6f6f6;padding:12px;border-radius:8px}</style>"
)

CLAUDE_HTML_CSS: Final[str] = """
        body { background:#000; color:#DFDFDF; font-family:Menlo,Monaco,monospace;
               padding:24px; max-width:920px; margin:0 auto; line-height:1.5; }
        h1 { color:#ECECEC; border-bottom:1px solid #1F2933; padding-bottom:8px; }
        h2 { color:#ECECEC; margin-top:32px; font-size:15px; }
        h2.user { color:#66B5EC; }
        h2.assistant { color:#7BCACD; }
        pre { background:#0A0A0A; padding:12px; overflow-x:auto;
              border:1px solid #1F2933; }
        code { color:#66B5EC; }
        blockquote { border-left:2px solid #465C6C; padding-left:12px;
                     color:#6B7680; font-style:italic; }
        strong { color:#ECECEC; }
        """


@dataclass(frozen=True, slots=True)
class ExportArtifact:
    filename: str
    content_type: str
    data: bytes


def append_launch_frontmatter(
    front: list[str],
    launch_context: Mapping[str, object] | None,
) -> None:
    if not isinstance(launch_context, Mapping):
        return
    strategy = str(launch_context.get("strategy") or "").strip()
    if not strategy:
        return
    front.append(f"launch_strategy: {strategy}")
    if strategy != "aperture_cli":
        return
    fields = (
        ("aperture_endpoint", launch_context.get("endpoint_url")),
        ("aperture_provider", launch_context.get("aperture_provider_id")),
        ("aperture_backend", launch_context.get("backend_id")),
        ("model", launch_context.get("model")),
        ("danger_mode", "true" if launch_context.get("danger_mode") is True else "false"),
    )
    for key, value in fields:
        if value is None:
            continue
        text = str(value).replace("\n", " ").strip()
        if text:
            front.append(f"{key}: {text}")


def _extract_codex_block_part(
    block: Mapping[str, object],
    *,
    verbosity: ExportVerbosity,
    clean_text: Callable[[str], str],
) -> str | None:
    btype = block.get("type")
    if verbosity == "prose" and btype in ("tool_use", "tool_result"):
        return None
    if btype == "text":
        t = block.get("text")
        if isinstance(t, str) and t.strip():
            return clean_text(t) or None
        return None
    if btype == "thinking" and verbosity == "full":
        t = block.get("thinking") or block.get("text")
        if isinstance(t, str) and t.strip():
            cleaned = clean_text(t)
            return f"[thinking]\n{cleaned}" if cleaned else None
        return None
    if btype == "tool_use":
        name = block.get("name") or "tool"
        if verbosity == "full":
            args = json.dumps(block.get("input") or {}, indent=2, sort_keys=True)
            return f"[tool use: {name}]\n```json\n{args}\n```"
        if verbosity == "clean":
            return f"[tool use: {name}]"
        return None
    if btype == "tool_result" and verbosity == "full":
        t = block.get("content")
        if isinstance(t, str) and t.strip():
            cleaned = clean_text(t)
            return f"[tool result]\n```\n{cleaned[:8000]}\n```" if cleaned else None
    return None


def _extract_codex_row_section(
    obj: Mapping[str, object],
    *,
    verbosity: ExportVerbosity,
    clean_text: Callable[[str], str],
) -> tuple[str, str, str | None] | None:
    role = obj.get("type")
    if role not in ("user", "assistant"):
        return None
    ts_raw = obj.get("timestamp")
    ts = ts_raw if isinstance(ts_raw, str) else None
    raw_msg = obj.get("message")
    msg: Mapping[str, object] = cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
    content = msg.get("content")
    parts: list[str] = []
    if isinstance(content, str):
        cleaned = clean_text(content)
        if cleaned:
            parts.append(cleaned)
    elif isinstance(content, list):
        for raw_block in cast(list[object], content):
            if isinstance(raw_block, Mapping):
                part = _extract_codex_block_part(
                    cast(Mapping[str, object], raw_block), verbosity=verbosity, clean_text=clean_text,
                )
                if part:
                    parts.append(part)
    return str(role), "\n\n".join(p for p in parts if p).strip(), ts


def _iter_normalized_json_rows(normalized: str) -> Iterator[Mapping[str, object]]:
    for raw in normalized.splitlines():
        try:
            loaded = cast(object, json.loads(raw))
        except (ValueError, json.JSONDecodeError):
            continue
        if isinstance(loaded, dict):
            yield cast(Mapping[str, object], loaded)


def write_codex_export_stream(
    rows: Iterable[Mapping[str, object]], out: _BinaryWriter, *, native_id: str,
    source_filename: str, fmt: ExportFormat, verbosity: ExportVerbosity,
    launch_context: Mapping[str, object] | None, clean_text: Callable[[str], str],
) -> tuple[str, str]:
    """Stream normalized Codex rows directly into Markdown, HTML, or JSONL output."""
    if fmt == "json":
        for row in rows:
            _ = out.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8"))
        return f"codex-{native_id}.jsonl", "application/x-ndjson"
    first_ts: str | None = None
    last_ts: str | None = None
    with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES, mode="w+", encoding="utf-8") as body_buf:
        for obj in rows:
            extracted = _extract_codex_row_section(obj, verbosity=verbosity, clean_text=clean_text)
            if extracted is None:
                continue
            role, text, ts = extracted
            if ts is not None:
                first_ts = ts if first_ts is None else first_ts
                last_ts = ts
            if text:
                _ = body_buf.write(f"\n\n## {'User' if role == 'user' else 'Assistant'}\n\n{text}")
        title = f"Codex transcript {native_id}"
        front = ["---", f"title: {title}", f"session_id: codex:{native_id}", "provider: codex", f"source_file: {source_filename}"]
        append_launch_frontmatter(front, launch_context)
        if first_ts:
            front.append(f"started_at: {first_ts}")
        if last_ts:
            front.append(f"last_event_at: {last_ts}")
        front.append("---")
        frontmatter = "\n".join(front)
        _ = body_buf.seek(0)
        if fmt == "md":
            _ = out.write(frontmatter.encode("utf-8"))
            while chunk := body_buf.read(_STREAM_CHUNK_CHARS):
                _ = out.write(chunk.encode("utf-8"))
            _ = out.write(b"\n")
            return f"codex-{native_id}.md", "text/markdown; charset=utf-8"
        _ = out.write(f'<!doctype html><meta charset="utf-8">{CODEX_HTML_STYLE}<title>{html.escape(title)}</title><pre>'.encode("utf-8"))
        _ = out.write(html.escape(frontmatter).encode("utf-8"))
        while chunk := body_buf.read(_STREAM_CHUNK_CHARS):
            _ = out.write(html.escape(chunk).encode("utf-8"))
        _ = out.write(b"\n</pre>")
        return f"codex-{native_id}.html", "text/html; charset=utf-8"


def render_codex_export_from_rows(
    rows: Iterable[Mapping[str, object]], *, native_id: str, source_filename: str, fmt: ExportFormat,
    verbosity: ExportVerbosity, launch_context: Mapping[str, object] | None, clean_text: Callable[[str], str],
) -> ExportArtifact:
    """Render an ExportArtifact by streaming normalized Codex rows through a spooled buffer."""
    with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES, mode="w+b") as out_buf:
        filename, content_type = write_codex_export_stream(
            rows, out_buf, native_id=native_id, source_filename=source_filename,
            fmt=fmt, verbosity=verbosity, launch_context=launch_context, clean_text=clean_text,
        )
        _ = out_buf.seek(0)
        return ExportArtifact(filename=filename, content_type=content_type, data=out_buf.read())


def render_codex_export(
    *, normalized: str, native_id: str, source_filename: str, fmt: ExportFormat,
    verbosity: ExportVerbosity, launch_context: Mapping[str, object] | None, clean_text: Callable[[str], str],
) -> ExportArtifact:
    if fmt == "json":
        return ExportArtifact(filename=f"codex-{native_id}.jsonl", content_type="application/x-ndjson", data=normalized.encode("utf-8"))
    return render_codex_export_from_rows(
        _iter_normalized_json_rows(normalized), native_id=native_id, source_filename=source_filename,
        fmt=fmt, verbosity=verbosity, launch_context=launch_context, clean_text=clean_text,
    )


def _format_claude_tool_use(block: Mapping[str, object], *, verbosity: ExportVerbosity) -> str | None:
    if verbosity == "prose":
        return None
    name = block.get("name") or "tool"
    raw_inp = block.get("input")
    inp: Mapping[str, object] = cast(Mapping[str, object], raw_inp) if isinstance(raw_inp, Mapping) else {}
    if verbosity == "full":
        try:
            args = json.dumps(dict(inp), indent=2)[:2000]
        except (TypeError, ValueError):
            args = "{}"
        return f"**→ {name}**\n\n```json\n{args}\n```"
    desc_val = (
        inp.get("description")
        or inp.get("toolSummary")
        or inp.get("command")
        or inp.get("CommandLine")
        or inp.get("path")
        or inp.get("file_path")
        or inp.get("Path")
        or inp.get("TargetFile")
        or inp.get("query")
        or inp.get("pattern")
        or inp.get("Prompt")
        or ""
    )
    desc = desc_val.replace("\n", " ").strip()[:120] if isinstance(desc_val, str) else ""
    return f"*{name}: {desc}*" if desc else f"*{name}*"


def _clean_antigravity_generic_output(raw_text: object) -> str:
    if not isinstance(raw_text, str) or not raw_text.strip():
        return ""
    kept = [
        ln
        for ln in raw_text.splitlines()
        if not ln.startswith("Created At: ") and not ln.startswith("Completed At: ")
    ]
    return "\n".join(kept).strip()


def _format_antigravity_tool_call(
    call: Mapping[str, object],
    *,
    verbosity: ExportVerbosity,
    normalize_tool_input: Callable[[str, object], Mapping[str, object]] | None,
) -> str:
    name = str(call.get("name") or "tool").strip() or "tool"
    raw_args = call.get("args")
    if normalize_tool_input is not None:
        inp: Mapping[str, object] = normalize_tool_input(name, raw_args)
    elif isinstance(raw_args, Mapping):
        inp = cast(Mapping[str, object], raw_args)
    elif isinstance(raw_args, str):
        try:
            parsed = cast(object, json.loads(raw_args))
            inp = cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
        except (TypeError, ValueError):
            inp = {}
    else:
        inp = {}
    if verbosity == "full":
        try:
            args_str = json.dumps(dict(inp), indent=2)[:2000]
        except (TypeError, ValueError):
            args_str = "{}"
        return f"**→ {name}**\n\n```json\n{args_str}\n```"
    return _format_claude_tool_use({"name": name, "input": inp}, verbosity=verbosity) or f"*{name}*"


def _append_antigravity_section(
    obj: Mapping[str, object],
    sections: list[tuple[str, list[str]]],
    *,
    verbosity: ExportVerbosity,
    clean_text: Callable[[str], str],
    extract_user_text: Callable[[object], str] | None,
    normalize_tool_input: Callable[[str, object], Mapping[str, object]] | None,
    seen_model: str | None,
) -> str | None:
    step_type = str(obj.get("type") or "").strip().upper()
    source_kind = str(obj.get("source") or "").strip().upper()
    if step_type == "USER_INPUT" and (not source_kind or source_kind == "USER_EXPLICIT"):
        if extract_user_text is not None:
            user_txt = extract_user_text(obj.get("content")) or ""
        else:
            raw_content = str(obj.get("content") or "")
            m_req = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", raw_content, re.DOTALL)
            user_txt = m_req.group(1) if m_req else raw_content
        cleaned = clean_text(user_txt)
        if cleaned:
            sections.append(("user", [cleaned]))
        return seen_model
    if step_type == "PLANNER_RESPONSE":
        if seen_model is None:
            m = obj.get("model")
            if isinstance(m, str) and m.strip():
                seen_model = m.strip()
        parts: list[str] = []
        if verbosity == "full":
            thinking = obj.get("thinking")
            if isinstance(thinking, str) and thinking.strip():
                t = thinking.strip()
                parts.append(f"_(thinking)_\n\n> {t.replace(chr(10), chr(10) + '> ')}")
        content_txt = obj.get("content")
        if isinstance(content_txt, str) and content_txt.strip():
            cleaned = clean_text(content_txt)
            if cleaned:
                parts.append(cleaned)
        if verbosity != "prose":
            raw_calls: object = obj.get("tool_calls")
            if isinstance(raw_calls, str):
                try:
                    raw_calls = cast(object, json.loads(raw_calls))
                except (TypeError, ValueError):
                    raw_calls = []
            if isinstance(raw_calls, list):
                for raw_call in cast(list[object], raw_calls):
                    if isinstance(raw_call, Mapping):
                        parts.append(
                            _format_antigravity_tool_call(
                                cast(Mapping[str, object], raw_call),
                                verbosity=verbosity,
                                normalize_tool_input=normalize_tool_input,
                            )
                        )
        if parts:
            sections.append(("assistant", parts))
        return seen_model
    if step_type == "GENERIC" and verbosity == "full":
        out_txt = _clean_antigravity_generic_output(obj.get("content"))
        if not out_txt and isinstance(obj.get("error"), str):
            out_txt = str(obj.get("error") or "").strip()
        cleaned = clean_text(out_txt[:4000])
        if cleaned:
            sections.append(("assistant", [f"**← result**\n\n```\n{cleaned}\n```"]))
    return seen_model


def _extract_claude_block_part(
    block: Mapping[str, object],
    *,
    verbosity: ExportVerbosity,
    clean_text: Callable[[str], str],
) -> str | None:
    btype = block.get("type")
    if btype == "text":
        raw_text = block.get("text")
        cleaned = clean_text(raw_text if isinstance(raw_text, str) else "")
        return cleaned or None
    if btype == "thinking":
        if verbosity != "full":
            return None
        raw_think = block.get("thinking") or block.get("text") or ""
        t = raw_think.strip() if isinstance(raw_think, str) else ""
        return f"_(thinking)_\n\n> {t.replace(chr(10), chr(10) + '> ')}" if t else None
    if btype == "tool_use":
        return _format_claude_tool_use(block, verbosity=verbosity)
    if btype == "tool_result":
        if verbosity != "full":
            return None
        c = block.get("content")
        txt = ""
        if isinstance(c, str):
            txt = c
        elif isinstance(c, list):
            txt = "\n".join(
                str(cast(Mapping[str, object], b).get("text") or "")
                for b in cast(list[object], c)
                if isinstance(b, Mapping)
            )
        cleaned = clean_text(txt[:4000])
        return f"**← result**\n\n```\n{cleaned}\n```" if cleaned else None
    if btype == "image":
        return "*(image attached)*"
    return None


def _collect_claude_sections(
    path: Path,
    *,
    provider: str = "claude",
    verbosity: ExportVerbosity,
    clean_text: Callable[[str], str],
    extract_antigravity_user_text: Callable[[object], str] | None = None,
    normalize_antigravity_tool_input: Callable[[str, object], Mapping[str, object]] | None = None,
) -> tuple[list[tuple[str, list[str]]], str | None, str | None, str | None]:
    sections: list[tuple[str, list[str]]] = []
    first_ts: str | None = None
    last_ts: str | None = None
    seen_model: str | None = None
    with path.open("rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                loaded = cast(object, json.loads(raw))
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(loaded, dict):
                continue
            obj = cast(Mapping[str, object], loaded)
            if provider == "antigravity":
                ts = obj.get("created_at") or obj.get("timestamp")
                if isinstance(ts, str) and ts:
                    if first_ts is None:
                        first_ts = ts
                    last_ts = ts
                seen_model = _append_antigravity_section(
                    obj,
                    sections,
                    verbosity=verbosity,
                    clean_text=clean_text,
                    extract_user_text=extract_antigravity_user_text,
                    normalize_tool_input=normalize_antigravity_tool_input,
                    seen_model=seen_model,
                )
                continue
            line_kind = obj.get("type")
            ts = obj.get("timestamp")
            if isinstance(ts, str):
                if first_ts is None:
                    first_ts = ts
                last_ts = ts
            if line_kind not in ("user", "assistant"):
                continue
            raw_msg = obj.get("message")
            msg: Mapping[str, object] = cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
            if seen_model is None and line_kind == "assistant":
                m = msg.get("model")
                if isinstance(m, str) and m:
                    seen_model = m
            content = msg.get("content")
            parts: list[str] = []
            if isinstance(content, str):
                cleaned = clean_text(content)
                if cleaned:
                    parts.append(cleaned)
            elif isinstance(content, list):
                for raw_blk in cast(list[object], content):
                    if isinstance(raw_blk, Mapping):
                        part = _extract_claude_block_part(
                            cast(Mapping[str, object], raw_blk),
                            verbosity=verbosity,
                            clean_text=clean_text,
                        )
                        if part:
                            parts.append(part)
            if parts:
                sections.append((str(line_kind), parts))
    merged: list[tuple[str, list[str]]] = []
    for role, parts in sections:
        if merged and merged[-1][0] == role:
            merged[-1][1].extend(parts)
        else:
            merged.append((role, list(parts)))
    return merged, first_ts, last_ts, seen_model


def _html_escape_basic(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_ASSISTANT_LABELS: Final[dict[str, str]] = {
    "claude": "Claude",
    "codex": "Codex",
    "omp": "OMP",
    "antigravity": "Antigravity",
}


def render_claude_export(
    *,
    path: Path,
    session_id: str,
    fmt: ExportFormat,
    verbosity: ExportVerbosity,
    launch_context: Mapping[str, object] | None,
    clean_text: Callable[[str], str],
    provider: str = "claude",
    extract_antigravity_user_text: Callable[[object], str] | None = None,
    normalize_antigravity_tool_input: Callable[[str, object], Mapping[str, object]] | None = None,
) -> ExportArtifact:
    safe_stem = session_id.replace(":", "-")
    if fmt == "json":
        return ExportArtifact(
            filename=f"{safe_stem}.jsonl",
            content_type="application/x-ndjson",
            data=path.read_bytes(),
        )
    merged, first_ts, last_ts, seen_model = _collect_claude_sections(
        path,
        provider=provider,
        verbosity=verbosity,
        clean_text=clean_text,
        extract_antigravity_user_text=extract_antigravity_user_text,
        normalize_antigravity_tool_input=normalize_antigravity_tool_input,
    )
    assistant_label = _ASSISTANT_LABELS.get(
        provider, provider.replace("_", " ").title() if provider else "Assistant"
    )
    if fmt == "md":
        front = ["---", f"session: {session_id}"]
        if first_ts:
            front.append(f"started: {first_ts}")
        if last_ts:
            front.append(f"ended: {last_ts}")
        front.append(f"turns: {len(merged)}")
        if seen_model:
            front.append(f"model: {seen_model}")
        append_launch_frontmatter(front, launch_context)
        front.extend([f"verbosity: {verbosity}", "---", ""])
        lines = [*front, f"# Session {session_id}", ""]
        for role, parts in merged:
            heading = "### You" if role == "user" else f"### {assistant_label}"
            lines.extend([heading, "", "\n\n".join(parts), ""])
        return ExportArtifact(
            filename=f"{safe_stem}.md",
            content_type="text/markdown; charset=utf-8",
            data=("\n".join(lines).rstrip() + "\n").encode("utf-8"),
        )
    body_parts = [f"<h1>Session {_html_escape_basic(session_id)}</h1>"]
    for role, parts in merged:
        klass = "user" if role == "user" else "assistant"
        heading_text = "You" if role == "user" else assistant_label
        body_parts.append(f'<h2 class="{klass}">{_html_escape_basic(heading_text)}</h2>')
        escaped = _html_escape_basic("\n\n".join(parts))
        rendered = CODE_FENCE_RE.sub(lambda m: f"<pre><code>{m.group(2)}</code></pre>", escaped)
        body_parts.append(f"<p>{rendered.replace(chr(10) * 2, '</p><p>')}</p>")
    html_doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>Session {_html_escape_basic(session_id)}</title>"
        f"<style>{CLAUDE_HTML_CSS}</style></head><body>"
        + "\n".join(body_parts)
        + "</body></html>"
    )
    return ExportArtifact(
        filename=f"{safe_stem}.html",
        content_type="text/html; charset=utf-8",
        data=html_doc.encode("utf-8"),
    )
