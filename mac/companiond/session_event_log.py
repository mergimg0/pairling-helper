"""Durable per-session event log and the provider-neutral schema (contract v2).

Phase 2 of the session viewer evolution. Provider adapters parse transcript
lines ONCE on the Mac into neutral events; everything downstream (live
streams, archive reads, search, export, push triggers) reads this log, so
live and history stop being two code paths. The raw provider line rides along
on the first event parsed from it. Records beyond the safe parse cap live in a
private file-backed store so retrieval stays exact without putting the whole
record in memory. Inline attachment bytes are redacted from parsed copies
because the source transcript remains their canonical store.

Neutral kinds: block_text, block_thinking, tool_call, tool_result,
lifecycle, plus PARTIAL_TEXT_KIND reserved for managed sessions that can
stream token deltas. Interactive sessions can never emit partial_text from
the file adapter, because a JSONL line does not exist until it is complete.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
import weakref
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
import state_sidecars

PARTIAL_TEXT_KIND = "partial_text"
VISIBLE_BLOCK_TEXT_MAX = 2048
RAW_BLOB_COPY_CHUNK = 1024 * 1024
SESSION_EVENT_ROW_OVERHEAD = 512
DEFAULT_SESSION_EVENT_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_SESSION_EVENT_PER_SESSION_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_SESSION_EVENT_MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_SESSION_EVENT_RETENTION_DAYS = 30
DEFAULT_SESSION_EVENT_RAW_RETENTION_DAYS = 7
DEFAULT_SESSION_EVENT_SOFT_MAX_BYTES = 1 * 1024 * 1024 * 1024

KINDS = (
    "block_text",
    "block_thinking",
    "tool_call",
    "tool_result",
    "lifecycle",
    PARTIAL_TEXT_KIND,
)


class SessionEventStorageLimitError(OSError):
    """A durable event write would exceed a configured or physical budget."""


def _positive_byte_setting(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, ""))
    except (TypeError, ValueError):
        return int(default)
    return value if value > 0 else int(default)


def _nonnegative_int_setting(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return int(default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return int(default)
    return value if value >= 0 else int(default)


def source_file_version(info) -> tuple[int, int, int, int, int]:
    """The stable fields used to reject an in-place transcript rewrite."""
    return (
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_size),
        int(info.st_mtime_ns),
        int(info.st_ctime_ns),
    )


def _bounded_visible_text(value, limit: int = VISIBLE_BLOCK_TEXT_MAX) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            value = str(value)
    text = " ".join(value.split())
    if text.startswith("data:"):
        return "[inline data omitted]"
    if len(text) <= limit:
        return text
    return text[:max(0, limit - 3)] + "..."


def _attachment_label(kind: str, block: dict) -> str:
    source = block.get("source") if isinstance(block.get("source"), dict) else {}
    details: list[str] = []
    name = block.get("title") or block.get("name") or block.get("filename")
    if name:
        details.append(_bounded_visible_text(name, 160))
    media_type = source.get("media_type") or block.get("media_type")
    if media_type:
        details.append(_bounded_visible_text(media_type, 80))
    suffix = f" ({', '.join(details)})" if details else ""
    return _bounded_visible_text(f"[{kind} attachment{suffix}]")


def _fallback_label(block: dict) -> str:
    source = block.get("from") if isinstance(block.get("from"), dict) else {}
    destination = block.get("to") if isinstance(block.get("to"), dict) else {}
    from_model = _bounded_visible_text(source.get("model"), 120)
    to_model = _bounded_visible_text(destination.get("model"), 120)
    if from_model and to_model:
        return f"[Model fallback: {from_model} to {to_model}]"
    return "[Model fallback]"


def _unknown_block_label(block_type: str, block: dict) -> str:
    safe_type = _bounded_visible_text(block_type or "unknown", 80)
    candidate = block.get("text") or block.get("content")
    if isinstance(candidate, str) and candidate:
        prefix = f"[Unsupported content block: {safe_type}] "
        return prefix + _bounded_visible_text(candidate, VISIBLE_BLOCK_TEXT_MAX - len(prefix))
    return f"[Unsupported content block: {safe_type}]"


def _redact_inline_binary(value):
    if isinstance(value, list):
        changed_list = False
        redacted_items = []
        for item in value:
            redacted_item = _redact_inline_binary(item)
            if redacted_item is not item:
                changed_list = True
            redacted_items.append(redacted_item)
        return redacted_items if changed_list else value
    if isinstance(value, str):
        if value.startswith("data:"):
            return f"[data URL omitted: {len(value)} chars]"
        return value
    if not isinstance(value, dict):
        return value
    changed_dict = False
    result = {}
    source_type = str(value.get("type") or "")
    for key, item in value.items():
        if key == "data" and isinstance(item, str) and (
            source_type == "base64" or len(item) > 256
        ):
            result[key] = f"[base64 omitted: {len(item)} chars]"
            changed_dict = True
        elif key in ("image_url", "url") and isinstance(item, str) and item.startswith("data:"):
            result[key] = f"[data URL omitted: {len(item)} chars]"
            changed_dict = True
        else:
            redacted_item = _redact_inline_binary(item)
            if redacted_item is not item:
                changed_dict = True
            result[key] = redacted_item
    return result if changed_dict else value


# An edit's diff rides with its result up to this size; a larger one is left out.
TOOL_DIFF_MAX_CHARS = 32 * 1024


def _claude_edit_diff(result) -> str | None:
    """Claude Code's own record of an edit as numbered lines, in the shape OMP
    records one: ` 12|kept`, `-13|old`, `+13|new`, a blank line between hunks.
    A removed line keeps its old number; every other line has the number it
    has in the file now."""
    hunks = result.get("structuredPatch") if isinstance(result, dict) else None
    if not isinstance(hunks, list):
        return None
    lines: list[str] = []
    try:
        for hunk in hunks:
            old, new = int(hunk["oldStart"]), int(hunk["newStart"])
            if lines:
                lines.append("")
            for line in hunk["lines"]:
                sign, text = line[:1], line[1:]
                if sign == "+":
                    lines.append(f"+{new}|{text}")
                    new += 1
                elif sign == "-":
                    lines.append(f"-{old}|{text}")
                    old += 1
                elif sign == " ":
                    lines.append(f" {new}|{text}")
                    old += 1
                    new += 1
                # "\ No newline at end of file" is not a line of the file.
    except (KeyError, TypeError, ValueError):
        return None
    diff = "\n".join(lines)
    return diff if 0 < len(diff) <= TOOL_DIFF_MAX_CHARS else None


# ----- what a tool call asks the person ------------------------------------
# Each provider's question tool is read into the same rows here, so the phone
# draws one card and never parses a form. A row is a note, or a question of
# kind single, multiple or text with the options it offers, or a hidden field
# the form carries for the agent. A row also keeps what OMP's own dialog would
# answer with (what starts chosen, what is required), so an answer given from
# the phone can be the one that dialog would have produced.
_QUESTION_TOOLS = frozenset({"ask", "askuserquestion", "request_user_input", "ask_question"})
_QUESTION_KINDS = frozenset({"note", "single", "multiple", "text", "hidden"})
_QUESTION_ROWS_MAX = 40
_QUESTION_OPTIONS_MAX = 24
_QUESTION_TEXT_MAX = 400
# ponytail: a text field's own starting text is cut here, on the phone and in
# the answer alike. Raise it if agents start proposing long drafts in forms.
_QUESTION_VALUE_MAX = 8000
_QUESTION_TEXT_TAGS = frozenset({"p", "li", "pre", "legend", "td", "th", "option"})
# Input types OMP's dialog leaves out. Every other type is typed as text.
_QUESTION_UNASKED_INPUTS = frozenset({"button", "file", "image", "reset", "submit"})
_QUESTION_LIMITS = ("min", "max", "minlength", "maxlength")
# A group of choices takes a typed answer too, unless it offers its own.
_QUESTION_OWN_OTHER = re.compile(
    r"\s*(?:other|write[\s-]?in|type\s+something)\b",
    re.IGNORECASE,
)


def _question_text(value) -> str:
    return " ".join(str(value or "").split())[:_QUESTION_TEXT_MAX]


def _question_number(value) -> int | float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return int(number) if number.is_integer() else number


_ERROR_LINE_MAX_CHARS = 140
_ERROR_MESSAGE = re.compile(r'"message"\s*:\s*"((?:[^"\\]|\\.)+)"')


def error_line(value) -> str:
    """Why a provider stopped a turn, as one line a person can read. An API
    error arrives as a status and a JSON body, and its own message says it."""
    text = value if isinstance(value, str) else ""
    stated = _ERROR_MESSAGE.search(text)
    if stated:
        try:
            text = str(json.loads(f'"{stated.group(1)}"'))
        except ValueError:
            text = stated.group(1)
    line = next((part.strip() for part in text.splitlines() if part.strip()), "")
    return line[:_ERROR_LINE_MAX_CHARS] or "The turn stopped on an error."


class _QuestionFormReader(HTMLParser):
    """Reads the plain HTML form OMP's ask tool takes, in the order the person
    sees it, with the fields, values and starting choices OMP's dialog uses."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[dict] = []
        self._text: list[str] | None = None   # the open paragraph, legend, cell or option
        self._label: list[str] | None = None  # the open label's own words
        self._control: dict | None = None     # what the open label wraps
        self._fieldset: dict | None = None
        self._select: dict | None = None
        self._textarea: dict | None = None
        self._cells: list[str] | None = None
        self._groups: dict[tuple[str, str], dict] = {}

    def _prompt_before(self) -> str:
        # A paragraph right before a group is that group's question.
        if self.rows and self.rows[-1]["kind"] == "note":
            return self.rows.pop()["question"]
        return ""

    def _prompt(self, label: str) -> str:
        return label or (self._fieldset or {}).get("question") or self._prompt_before()

    def _add(self, control: dict, label: str) -> None:
        kind = control["type"]
        if control["tag"] == "select":
            options = control["options"][:_QUESTION_OPTIONS_MAX]
            if not control["multiple"] and not any(option.get("checked") for option in options):
                # A list that takes one answer starts on its first choice.
                first = next((option for option in options if not option.get("disabled")), None)
                if first is not None:
                    first["checked"] = True
            row = {
                "name": control["name"],
                "question": self._prompt(label),
                "kind": "multiple" if control["multiple"] else "single",
                "options": options,
            }
        elif kind in ("radio", "checkbox"):
            # Boxes that share a name are one question, wherever they sit.
            key = (kind, control["name"])
            row = self._groups.get(key)
            if row is None:
                if self._fieldset is not None and not self._fieldset["kind"]:
                    row = self._fieldset
                else:
                    row = {"name": "", "question": self._prompt_before(), "kind": "",
                           "options": [], "custom": True}
                    self.rows.append(row)
                row["name"] = control["name"]
                row["kind"] = "single" if kind == "radio" else "multiple"
                self._groups[key] = row
            value = str(control["value"] if control["value"] is not None else "on")
            option = {"value": value, "label": label or value}
            for flag in ("checked", "disabled"):
                if control[flag]:
                    option[flag] = True
            if len(row["options"]) < _QUESTION_OPTIONS_MAX:
                row["options"].append(option)
            if control["required"]:
                row["required"] = True
            return
        elif kind == "hidden":
            if control["name"]:
                self.rows.append({"kind": "hidden", "name": control["name"],
                                  "value": str(control["value"] or "")})
            return
        elif kind in _QUESTION_UNASKED_INPUTS:
            return
        else:
            row = {
                "name": control["name"],
                "question": self._prompt(label) or re.sub(r"[_-]+", " ", control["name"]),
                "kind": "text",
            }
            placeholder = _question_text(control["placeholder"])
            if placeholder:
                row["placeholder"] = placeholder
            starts_as = str(control["value"] or "")[:_QUESTION_VALUE_MAX]
            if starts_as:
                row["value"] = starts_as
            typed = "textarea" if control["tag"] == "textarea" else kind
            if typed not in ("", "text"):
                row["input"] = typed
            for limit in _QUESTION_LIMITS:
                number = _question_number(control[limit])
                if number is not None:
                    row[limit] = number
            if control["pattern"]:
                row["pattern"] = str(control["pattern"])[:_QUESTION_TEXT_MAX]
        if control["required"]:
            row["required"] = True
        self.rows.append(row)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in _QUESTION_TEXT_TAGS:
            self._text = []
            if tag == "option" and self._select is not None:
                self._select["option"] = attrs
        elif tag == "tr":
            self._cells = []
        elif tag == "fieldset":
            self._fieldset = {"name": "", "question": "", "kind": "", "options": [], "custom": True}
            self.rows.append(self._fieldset)
        elif tag == "label":
            self._label, self._control = [], None
        elif tag in ("select", "input", "textarea"):
            control = {
                "tag": tag, "type": str(attrs.get("type") or "").lower(),
                "name": attrs.get("name") or "", "value": attrs.get("value"),
                "placeholder": attrs.get("placeholder"), "pattern": attrs.get("pattern"),
                "multiple": "multiple" in attrs, "options": [], "text": [],
                **{flag: flag in attrs for flag in ("checked", "disabled", "required")},
                **{limit: attrs.get(limit) for limit in _QUESTION_LIMITS},
            }
            if tag == "select":
                self._select = control
            elif tag == "textarea":
                self._textarea = control
            elif self._label is None:
                self._add(control, "")
            else:
                self._control = control

    def handle_data(self, data):
        if self._textarea is not None:
            self._textarea["text"].append(data)
        elif self._text is not None:
            self._text.append(data)
        elif self._label is not None:
            self._label.append(data)

    def handle_endtag(self, tag):
        if tag in _QUESTION_TEXT_TAGS:
            text, self._text = _question_text("".join(self._text or [])), None
            if tag == "legend":
                if self._fieldset is not None:
                    self._fieldset["question"] = text
            elif tag == "option":
                if self._select is not None:
                    attrs = self._select.pop("option", {})
                    value = attrs.get("value")
                    option = {"value": str(value if value is not None else text),
                              "label": text or str(value or "")}
                    if "selected" in attrs:
                        option["checked"] = True
                    if "disabled" in attrs:
                        option["disabled"] = True
                    self._select["options"].append(option)
            elif tag in ("td", "th"):
                if self._cells is not None:
                    self._cells.append(text)
            elif text:
                self.rows.append({"kind": "note", "question": text})
        elif tag == "tr" and self._cells is not None:
            line, self._cells = " | ".join(cell for cell in self._cells if cell), None
            if line:
                self.rows.append({"kind": "note", "question": line})
        elif tag in ("select", "textarea"):
            control = self._select if tag == "select" else self._textarea
            if control is None:
                return
            if tag == "select":
                self._select = None
            else:
                self._textarea = None
                # What a text area holds is where its answer starts.
                control["value"] = re.sub(r"^\r?\n", "", "".join(control["text"]))
            if self._label is None:
                self._add(control, "")
            else:
                self._control = control
        elif tag == "label" and self._label is not None:
            label, control = _question_text("".join(self._label)), self._control
            self._label = self._control = None
            if control is not None:
                self._add(control, label)
            elif label:
                self.rows.append({"kind": "note", "question": label})
        elif tag == "fieldset" and self._fieldset is not None:
            group, self._fieldset = self._fieldset, None
            if group["options"]:
                return
            # Its fields are rows of their own. The legend stays as a note
            # unless one of them took it as its question.
            index = next(i for i, row in enumerate(self.rows) if row is group)
            legend = group["question"]
            if legend and all(row.get("question") != legend for row in self.rows[index + 1:]):
                self.rows[index] = {"kind": "note", "question": legend}
            else:
                del self.rows[index]


def _listed_question(item, index: int = 0, *, tool_name: str = "") -> dict | None:
    """One question of Claude Code's AskUserQuestion, Codex's
    request_user_input, or Antigravity's ask_question, which list their
    questions instead of drawing a form."""
    if not isinstance(item, dict):
        return None
    options = []
    listed = item.get("options")
    for option in listed if isinstance(listed, list) else []:
        described = isinstance(option, dict)
        label = _question_text(option.get("label") if described else option)
        detail = _question_text(option.get("description")) if described else ""
        if label:
            options.append({"value": label, "label": f"{label}: {detail}" if detail else label})
    name = str(item.get("id") or item.get("header") or "").strip() or f"q{index}"
    row: dict = {
        "name": name,
        "question": _question_text(item.get("question") or item.get("header")),
        "kind": "text" if not options else (
            "multiple" if (item.get("multiSelect") or item.get("multiple") or item.get("is_multi_select")) else "single"
        ),
        "options": options[:_QUESTION_OPTIONS_MAX],
    }
    tool_key = str(tool_name or "").strip().lower()
    if options and tool_key in ("ask_question", "askuserquestion", "request_user_input"):
        explicit_other = (
            item.get("isOther")
            if "isOther" in item
            else item.get("allow_other")
            if "allow_other" in item
            else item.get("custom")
        )
        if explicit_other is not False:
            row["custom"] = True
            if tool_key == "ask_question":
                row["custom_label"] = "Write-in..."
    return row


def agent_questions(name, tool_input) -> list[dict] | None:
    """What a tool call asks the person: notes and questions in the order
    shown, in one shape for every provider. None when it asks nothing."""
    tool_key = str(name or "").strip().lower()
    if tool_key not in _QUESTION_TOOLS or not isinstance(tool_input, dict):
        return None
    form = tool_input.get("html")
    is_html_form = isinstance(form, str)
    if is_html_form:
        reader = _QuestionFormReader()
        try:
            reader.feed(form)
            reader.close()
        except Exception:
            return None
        rows = reader.rows
    else:
        listed = tool_input.get("questions")
        if isinstance(listed, str):
            try:
                listed = json.loads(listed)
            except (TypeError, ValueError):
                listed = None
        rows = [
            _listed_question(item, index, tool_name=tool_key)
            for index, item in enumerate(listed)
        ] if isinstance(listed, list) else []
    rows = [
        row for row in rows
        if row and row.get("kind") in _QUESTION_KINDS
        and (row.get("question") or row.get("options") or row["kind"] == "hidden")
    ][:_QUESTION_ROWS_MAX]
    for row in rows:
        if "custom" in row and (
            (is_html_form and len(row["options"]) < 2)
            or any(_QUESTION_OWN_OTHER.match(option["label"]) for option in row["options"])
        ):
            del row["custom"]
            row.pop("custom_label", None)
    asks = any(row["kind"] in ("single", "multiple", "text") for row in rows)
    return rows if asks else None


_QUESTION_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_CLAUDE_ANSWERED_PREFIX_RE = re.compile(
    r"^(?:User has answered your questions|Your questions have been answered|The user answered)\s*:\s*",
)
_CLAUDE_ANSWERED_SUFFIX_RE = re.compile(
    r"\.\s+(?:You can now continue|Read the answers carefully).*$",
    re.DOTALL,
)


def _stringify_question_answer(value) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        for key in ("answers", "answer", "value", "selected"):
            if key in value:
                value = value.get(key)
                break
    if isinstance(value, list):
        parts = [_question_text(part) for part in value]
        return _question_text(", ".join(part for part in parts if part))
    return _question_text(value)


def _question_meta_rows(questions) -> list[tuple[str, str]]:
    if not isinstance(questions, list):
        return []
    meta: list[tuple[str, str]] = []
    for index, item in enumerate(questions[:_QUESTION_ROWS_MAX]):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("id") or item.get("header") or "").strip() or f"q{index}"
        q_text = _question_text(item.get("question") or item.get("header"))
        meta.append((name, q_text))
    return meta


def normalize_question_answers(value, *, questions: list[dict] | None = None) -> list[dict] | None:
    """Normalize provider answer payloads (list of rows, list of answer values,
    or dict mapping field/question -> answer) into the canonical wire shape
    `[{"name": ..., "question": ..., "answer": ...}, ...]`."""
    meta = _question_meta_rows(questions)
    by_name = {name: (name, q_text) for name, q_text in meta if name}
    by_question = {q_text: (name, q_text) for name, q_text in meta if q_text}

    if isinstance(value, list):
        rows: list[dict] = []
        for index, item in enumerate(value[:_QUESTION_ROWS_MAX]):
            if isinstance(item, dict):
                raw_answer = (
                    item.get("answer")
                    if "answer" in item
                    else item.get("answers", item.get("value"))
                )
                answer_text = _stringify_question_answer(raw_answer)
                raw_name = str(item.get("name") or item.get("id") or item.get("header") or "").strip()
                q_text = _question_text(item.get("question"))
                if raw_name and raw_name in by_name:
                    matched_name, matched_q = by_name[raw_name]
                    raw_name = matched_name
                    q_text = q_text or matched_q
                elif not raw_name and q_text and q_text in by_question:
                    raw_name, q_text = by_question[q_text]
                elif not raw_name and not q_text:
                    if index < len(meta):
                        raw_name, q_text = meta[index]
                    else:
                        raw_name = f"q{index}"
                rows.append({
                    "name": raw_name,
                    "question": q_text,
                    "answer": answer_text,
                })
            elif item is not None:
                answer_text = _stringify_question_answer(item)
                if index < len(meta):
                    name, q_text = meta[index]
                else:
                    name, q_text = f"q{index}", ""
                rows.append({
                    "name": name,
                    "question": q_text,
                    "answer": answer_text,
                })
        return rows or None

    if isinstance(value, dict):
        rows = []
        for raw_key, raw_val in list(value.items())[:_QUESTION_ROWS_MAX]:
            key = str(raw_key or "").strip()
            if not key:
                continue
            norm_key = _question_text(key)
            answer_text = _stringify_question_answer(raw_val)
            if key in by_name:
                name, q_text = by_name[key]
            elif norm_key in by_question:
                name, q_text = by_question[norm_key]
            elif _QUESTION_FIELD_NAME_RE.fullmatch(key):
                name, q_text = key, ""
            else:
                name, q_text = "", norm_key
            rows.append({
                "name": name,
                "question": q_text,
                "answer": answer_text,
            })
        return rows or None

    return None


def _question_answers(value) -> list[dict] | None:
    """The answers recorded beside a question tool's result, one row per question."""
    return normalize_question_answers(value)


def _claude_question_answers(result, *, questions: list[dict] | None = None) -> list[dict] | None:
    """Extract normalized answers from Claude Code's `toolUseResult` object."""
    if not isinstance(result, dict):
        return None
    raw_answers = result.get("answers")
    if raw_answers is None:
        return None
    result_questions = result.get("questions") if isinstance(result.get("questions"), list) else questions
    return normalize_question_answers(raw_answers, questions=result_questions)


def _claude_answered_text_answers(text: str, *, questions: list[dict] | None = None) -> list[dict] | None:
    """Fallback parser for Claude AskUserQuestion plain-text tool_result payloads."""
    if not isinstance(text, str) or not text:
        return None
    match = _CLAUDE_ANSWERED_PREFIX_RE.match(text.strip())
    if not match:
        return None
    body = _CLAUDE_ANSWERED_SUFFIX_RE.sub("", text.strip()[match.end():]).strip()
    if not (body.startswith('"') and body.endswith('"')):
        return None
    parts = body.split('", "')
    merged: list[str] = []
    for idx, part in enumerate(parts):
        piece = part
        if idx > 0:
            piece = '"' + piece
        if idx < len(parts) - 1:
            piece = piece + '"'
        if merged and '"="' not in piece:
            merged[-1] = merged[-1][:-1] + '", "' + piece[1:]
        else:
            merged.append(piece)
    mapping: dict[str, str] = {}
    for item in merged:
        sep = item.find('"="')
        if sep < 0 or not item.startswith('"') or not item.endswith('"'):
            continue
        q = item[1:sep].replace('\\"', '"')
        a = item[sep + 3:-1].replace('\\"', '"')
        if q:
            mapping[q] = a
    if not mapping:
        return None
    return normalize_question_answers(mapping, questions=questions)


_PLAN_ROWS_MAX = 40
# A phase longer than this shows what is left, and what is done as one line.
_PLAN_ROWS_WHOLE = 8
_PLAN_STATUSES = {"completed": "completed", "in_progress": "in_progress",
                  "pending": "pending", "blocked": "pending"}


def _plan_rows(value) -> list[dict] | None:
    """The list an OMP todo call left behind, as the rows a reader checks: the
    tasks of the phase being worked on, each done, under way or still to do.
    Finished phases are left to the result's own text."""
    phases = [
        [task for task in phase.get("tasks") or []
         if isinstance(task, dict) and isinstance(task.get("status"), str)
         and task["status"] in _PLAN_STATUSES]
        for phase in (value if isinstance(value, list) else [])
        if isinstance(phase, dict)
    ]

    def has(status: str):
        return lambda tasks: any(task["status"] == status for task in tasks)

    current = (
        next(filter(has("in_progress"), phases), None)
        or next(filter(has("pending"), phases), None)
        or next((tasks for tasks in reversed(phases) if tasks), None)
    )
    rows = [
        {"title": title, "status": _PLAN_STATUSES[task["status"]]}
        for task in current or []
        if (title := _question_text(task.get("content")))
    ]
    if len(rows) > _PLAN_ROWS_WHOLE:
        left = [row for row in rows if row["status"] != "completed"]
        done = len(rows) - len(left)
        rows = ([{"title": f"{done} done", "status": "completed"}] if done else []) + left
    return rows[:_PLAN_ROWS_MAX] or None


def _tool_result_text(content) -> str:
    """Text of a tool result. Text blocks read as their text and an image as
    a labelled attachment. Any other shape stays compact JSON, so nothing in
    it is hidden."""
    if isinstance(content, str):
        return content
    if isinstance(content, list) and content:
        parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                break
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
            elif block.get("type") == "image":
                parts.append(_attachment_label("Image", block))
            else:
                break
        else:
            return "\n".join(parts)
    return json.dumps(content, ensure_ascii=False, separators=(",", ":"))


def parse_claude_transcript_entry(entry: dict, *, raw: str | None = None) -> list[dict]:
    """Map an already-parsed Claude-shaped transcript object to neutral events."""
    entry_type = str(entry.get("type") or "unknown")
    source_uuid = entry.get("uuid")
    ts = entry.get("timestamp")
    message = entry.get("message") if isinstance(entry.get("message"), dict) else None

    # Claude Code logs each API request beside the conversation. Those rows carry a
    # message with a user or system role, but they are not transcript turns.
    if message is None or entry_type.startswith("api-request"):
        raw_text = (
            raw
            if raw is not None
            else json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        )
        return [{
            "kind": "lifecycle",
            "subtype": entry_type,
            "source_uuid": source_uuid,
            "role": None,
            "ts": ts,
            "raw": raw_text,
        }]

    role = message.get("role") or entry_type
    content = message.get("content")
    events: list[dict] = []

    def _base() -> dict:
        return {"source_uuid": source_uuid, "role": role, "ts": ts, "raw": None}

    if isinstance(content, str):
        if content:
            events.append({**_base(), "kind": "block_text", "block_index": 0, "text": content})
    elif isinstance(content, list):
        for block_index, block in enumerate(content):
            if not isinstance(block, dict):
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": "[Unsupported content block]"})
                continue
            block_type = str(block.get("type") or "")
            if block_type == "text":
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": str(block.get("text") or "")})
            elif block_type == "thinking":
                events.append({**_base(), "kind": "block_thinking", "block_index": block_index,
                               "text": str(block.get("thinking") or block.get("text") or "")})
            elif block_type == "tool_use":
                call = {**_base(), "kind": "tool_call", "block_index": block_index,
                        "call_id": block.get("id"),
                        "name": block.get("name"),
                        "input": block.get("input")}
                questions = agent_questions(block.get("name"), block.get("input"))
                if questions:
                    call["questions"] = questions
                events.append(call)
            elif block_type == "tool_result":
                block_content = _tool_result_text(_redact_inline_binary(block.get("content")))
                event = {**_base(), "kind": "tool_result", "block_index": block_index,
                         "call_id": block.get("tool_use_id"),
                         "content": block_content,
                         "is_error": bool(block.get("is_error"))}
                diff = block.get("diff")
                if not isinstance(diff, str) and len(content) == 1:
                    # Claude Code records an edit beside the one result it belongs to.
                    diff = _claude_edit_diff(entry.get("toolUseResult"))
                if isinstance(diff, str):
                    event["diff"] = diff
                answers = _question_answers(block.get("answers"))
                if not answers and len(content) == 1:
                    answers = _claude_question_answers(entry.get("toolUseResult"))
                if not answers and not event["is_error"]:
                    answers = _claude_answered_text_answers(block_content)
                if answers:
                    event["answers"] = answers
                plan = _plan_rows(block.get("plan"))
                if plan:
                    event["plan"] = plan
                events.append(event)
            elif block_type == "image":
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": _attachment_label("Image", block)})
            elif block_type == "document":
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": _attachment_label("Document", block)})
            elif block_type == "fallback":
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": _fallback_label(block)})
            else:
                events.append({**_base(), "kind": "block_text", "block_index": block_index,
                               "text": _unknown_block_label(block_type, block)})

    if not events:
        events.append({**_base(), "kind": "lifecycle", "subtype": entry_type, "block_index": 0})
    events = [dict(_redact_inline_binary(event)) for event in events]
    redacted_entry = _redact_inline_binary(entry)
    if redacted_entry is not entry or raw is None:
        events[0]["raw"] = json.dumps(
            redacted_entry, ensure_ascii=False, separators=(",", ":")
        )
    else:
        events[0]["raw"] = raw
    return events


def parse_claude_transcript_line(line: str) -> list[dict]:
    """Map one provider JSONL line to neutral events. Never raises: anything
    unparseable becomes an explicit lifecycle event carrying the raw line."""
    raw = line.rstrip("\n")
    try:
        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError("not an object")
    except Exception:
        return [{
            "kind": "lifecycle",
            "subtype": "unparsed",
            "source_uuid": None,
            "role": None,
            "ts": None,
            "raw": raw,
        }]
    return parse_claude_transcript_entry(entry, raw=raw)


_SESSION_LOG_SCHEMA_LOCK = threading.Lock()
_SESSION_LOG_BOOTSTRAPPED_INODES: set[tuple[str, int]] = set()


class _ThreadConnOwner:
    """Per-thread sentinel whose GC triggers automatic SQLite connection cleanup."""

    __slots__ = ("__weakref__",)


def _safe_close_sqlite(conn: sqlite3.Connection) -> None:
    try:
        conn.close()
    except Exception:
        pass


def _close_sqlite_conn(
    conn: sqlite3.Connection,
    open_connections: set[sqlite3.Connection],
    connections_lock: threading.Lock,
) -> None:
    with connections_lock:
        open_connections.discard(conn)
    _safe_close_sqlite(conn)


class SessionEventLog:
    """Append-only per-session event log in SQLite (WAL). seq is a dense
    monotonic counter per session_key; readers resume from any seq."""

    def __init__(
        self,
        db_path,
        *,
        max_total_bytes: int | None = None,
        max_session_bytes: int | None = None,
        min_free_bytes: int | None = None,
        disk_free_provider=None,
    ) -> None:
        db_path = Path(db_path).expanduser()
        self._db_path = str(db_path)
        self._resolved_db_path = str(db_path.resolve(strict=False))
        self._blob_dir = db_path.parent / f".{db_path.name}.raw"
        self._lock = threading.Lock()
        self._local = threading.local()
        self._connections_lock = threading.Lock()
        self._open_connections: set[sqlite3.Connection] = set()
        self._max_total_bytes = int(max_total_bytes or _positive_byte_setting(
            "PAIRLING_SESSION_EVENT_TOTAL_MAX_BYTES",
            DEFAULT_SESSION_EVENT_TOTAL_BYTES,
        ))
        self._max_session_bytes = int(max_session_bytes or _positive_byte_setting(
            "PAIRLING_SESSION_EVENT_SESSION_MAX_BYTES",
            DEFAULT_SESSION_EVENT_PER_SESSION_BYTES,
        ))
        self._min_free_bytes = max(0, int(
            DEFAULT_SESSION_EVENT_MIN_FREE_BYTES
            if min_free_bytes is None else min_free_bytes
        ))
        if min_free_bytes is None:
            self._min_free_bytes = _positive_byte_setting(
                "PAIRLING_SESSION_EVENT_MIN_FREE_BYTES",
                DEFAULT_SESSION_EVENT_MIN_FREE_BYTES,
            )
        self._disk_free_provider = disk_free_provider or (
            lambda path: int(shutil.disk_usage(path).free)
        )
        self._reserved_total_bytes = 0
        self._reserved_session_bytes: dict[str, int] = {}
        self._ensure_private_blob_dir()
        self._bootstrap_database_if_needed()
        self._prune_orphaned_blobs()

    def _bootstrap_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_events ("
            " session_key TEXT NOT NULL,"
            " seq INTEGER NOT NULL,"
            " ingested_at REAL NOT NULL,"
            " kind TEXT NOT NULL,"
            " payload TEXT NOT NULL,"
            " raw TEXT,"
            " PRIMARY KEY (session_key, seq))"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ingest_cursors ("
            " session_key TEXT PRIMARY KEY,"
            " byte_offset INTEGER NOT NULL,"
            " parser_version INTEGER NOT NULL DEFAULT 1,"
            " generation INTEGER NOT NULL DEFAULT 1,"
            " source_dev INTEGER,"
            " source_ino INTEGER)"
        )
        cursor_columns = {
            str(row["name"]) for row in conn.execute("PRAGMA table_info(ingest_cursors)").fetchall()
        }
        if "parser_version" not in cursor_columns:
            conn.execute(
                "ALTER TABLE ingest_cursors ADD COLUMN parser_version INTEGER NOT NULL DEFAULT 1"
            )
        if "generation" not in cursor_columns:
            conn.execute(
                "ALTER TABLE ingest_cursors ADD COLUMN generation INTEGER NOT NULL DEFAULT 1"
            )
        if "source_dev" not in cursor_columns:
            conn.execute("ALTER TABLE ingest_cursors ADD COLUMN source_dev INTEGER")
        if "source_ino" not in cursor_columns:
            conn.execute("ALTER TABLE ingest_cursors ADD COLUMN source_ino INTEGER")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_event_raw_blobs ("
            " session_key TEXT NOT NULL,"
            " generation INTEGER NOT NULL,"
            " seq INTEGER NOT NULL,"
            " blob_name TEXT NOT NULL UNIQUE,"
            " byte_count INTEGER NOT NULL,"
            " sha256 TEXT NOT NULL,"
            " PRIMARY KEY (session_key, generation, seq))"
        )
        usage_tracked = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='session_event_storage_usage'"
        ).fetchone() is not None
        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_event_storage_usage ("
            " session_key TEXT PRIMARY KEY,"
            " byte_count INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_generation_floors ("
            " session_key TEXT PRIMARY KEY,"
            " min_generation INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_read_cursors ("
            " device_id TEXT NOT NULL,"
            " session_key TEXT NOT NULL,"
            " generation INTEGER NOT NULL,"
            " last_seen_seq INTEGER NOT NULL,"
            " updated_at REAL NOT NULL,"
            " PRIMARY KEY (device_id, session_key)) WITHOUT ROWID"
        )
        if not usage_tracked:
            self._rebuild_storage_usage(conn)
        conn.commit()

    def _bootstrap_database_if_needed(self) -> None:
        try:
            ino = int(os.stat(self._db_path).st_ino)
        except OSError:
            ino = None
        if ino is not None and (self._resolved_db_path, ino) in _SESSION_LOG_BOOTSTRAPPED_INODES:
            with self._read_connect() as conn:
                ready_count = int(conn.execute(
                    "SELECT COUNT(*) AS cnt FROM sqlite_master WHERE type='table' "
                    "AND name IN ("
                    "'session_event_storage_usage', "
                    "'session_generation_floors', "
                    "'session_read_cursors'"
                    ")"
                ).fetchone()["cnt"] or 0)
            if ready_count == 3:
                return
        with _SESSION_LOG_SCHEMA_LOCK:
            with self._connect() as conn:
                current_ino = int(os.stat(self._db_path).st_ino)
                key = (self._resolved_db_path, current_ino)
                self._bootstrap_schema(conn)
                if len(_SESSION_LOG_BOOTSTRAPPED_INODES) >= 256:
                    _SESSION_LOG_BOOTSTRAPPED_INODES.clear()
                _SESSION_LOG_BOOTSTRAPPED_INODES.add(key)

    def close(self) -> None:
        finalizer = getattr(self._local, "finalizer", None)
        self._local.conn = None
        self._local.conn_ino = None
        self._local.conn_owner = None
        self._local.finalizer = None
        self._local.in_use = False
        if finalizer is not None:
            try:
                finalizer.detach()
            except Exception:
                pass
        with self._connections_lock:
            conns = list(self._open_connections)
            self._open_connections.clear()
        for conn in conns:
            _safe_close_sqlite(conn)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @staticmethod
    def _serialized_event(event: dict) -> tuple[str, str, object, int]:
        payload = {key: value for key, value in event.items() if key != "raw"}
        payload_json = json.dumps(payload, ensure_ascii=False)
        raw = event.get("raw")
        raw_bytes = len(raw.encode("utf-8")) if isinstance(raw, str) else 0
        stored_bytes = (
            len(payload_json.encode("utf-8"))
            + raw_bytes
            + SESSION_EVENT_ROW_OVERHEAD
        )
        return str(event.get("kind") or "lifecycle"), payload_json, raw, stored_bytes

    def _rebuild_storage_usage(self, conn) -> None:
        usage: dict[str, int] = {}
        for row in conn.execute(
            "SELECT session_key, "
            "COALESCE(SUM(length(CAST(payload AS BLOB)) + "
            "COALESCE(length(CAST(raw AS BLOB)), 0) + ?), 0) AS bytes "
            "FROM session_events GROUP BY session_key",
            (SESSION_EVENT_ROW_OVERHEAD,),
        ).fetchall():
            usage[str(row["session_key"])] = int(row["bytes"] or 0)
        for row in conn.execute(
            "SELECT session_key, COALESCE(SUM(byte_count), 0) AS bytes "
            "FROM session_event_raw_blobs GROUP BY session_key"
        ).fetchall():
            key = str(row["session_key"])
            usage[key] = usage.get(key, 0) + int(row["bytes"] or 0)
        conn.execute("DELETE FROM session_event_storage_usage")
        conn.executemany(
            "INSERT INTO session_event_storage_usage (session_key, byte_count) VALUES (?, ?)",
            sorted(usage.items()),
        )

    @staticmethod
    def _session_usage_locked(conn, session_key: str) -> int:
        row = conn.execute(
            "SELECT byte_count FROM session_event_storage_usage WHERE session_key=?",
            (session_key,),
        ).fetchone()
        return max(0, int(row["byte_count"])) if row else 0

    @staticmethod
    def _total_usage_locked(conn) -> int:
        row = conn.execute(
            "SELECT COALESCE(SUM(byte_count), 0) AS bytes FROM session_event_storage_usage"
        ).fetchone()
        return max(0, int(row["bytes"] or 0))

    @staticmethod
    def _increment_usage_locked(conn, session_key: str, added_bytes: int) -> None:
        conn.execute(
            "INSERT INTO session_event_storage_usage (session_key, byte_count) VALUES (?, ?) "
            "ON CONFLICT(session_key) DO UPDATE SET byte_count=byte_count+excluded.byte_count",
            (session_key, max(0, int(added_bytes))),
        )

    @staticmethod
    def _clear_usage_locked(conn, session_key: str) -> None:
        conn.execute(
            "DELETE FROM session_event_storage_usage WHERE session_key=?",
            (session_key,),
        )

    def _check_storage_capacity_locked(
        self,
        conn,
        session_key: str,
        added_bytes: int,
    ) -> None:
        added = max(0, int(added_bytes))
        session_reserved = self._reserved_session_bytes.get(session_key, 0)
        session_projected = (
            self._session_usage_locked(conn, session_key)
            + session_reserved
            + added
        )
        if session_projected > self._max_session_bytes:
            raise SessionEventStorageLimitError(
                "session event storage limit reached for this session; "
                "delete an old session or raise PAIRLING_SESSION_EVENT_SESSION_MAX_BYTES"
            )
        total_projected = (
            self._total_usage_locked(conn)
            + self._reserved_total_bytes
            + added
        )
        if total_projected > self._max_total_bytes:
            raise SessionEventStorageLimitError(
                "session event storage limit reached; delete old sessions or raise "
                "PAIRLING_SESSION_EVENT_TOTAL_MAX_BYTES"
            )
        try:
            available = int(self._disk_free_provider(self._blob_dir))
        except Exception as error:
            raise SessionEventStorageLimitError(
                "could not verify free disk space for the session event log"
            ) from error
        if available < self._min_free_bytes + self._reserved_total_bytes + added:
            raise SessionEventStorageLimitError(
                "the Mac does not have enough free space to preserve more session history"
            )

    @contextmanager
    def _storage_reservation(self, session_key: str, byte_count: int):
        reserved = max(0, int(byte_count))
        with self._lock, self._connect() as conn:
            self._check_storage_capacity_locked(conn, session_key, reserved)
            self._reserved_total_bytes += reserved
            self._reserved_session_bytes[session_key] = (
                self._reserved_session_bytes.get(session_key, 0) + reserved
            )
        try:
            yield
        finally:
            with self._lock:
                self._reserved_total_bytes = max(
                    0, self._reserved_total_bytes - reserved
                )
                remaining = max(
                    0,
                    self._reserved_session_bytes.get(session_key, 0) - reserved,
                )
                if remaining:
                    self._reserved_session_bytes[session_key] = remaining
                else:
                    self._reserved_session_bytes.pop(session_key, None)

    def storage_status(self) -> dict:
        with self._read_connect() as conn:
            return {
                "used_bytes": self._total_usage_locked(conn),
                "reserved_bytes": self._reserved_total_bytes,
                "max_total_bytes": self._max_total_bytes,
                "max_session_bytes": self._max_session_bytes,
                "min_free_bytes": self._min_free_bytes,
            }

    def _ensure_private_blob_dir(self) -> None:
        try:
            os.mkdir(self._blob_dir, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(self._blob_dir)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise OSError("session event raw store is not a private directory")
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            raise PermissionError("session event raw store has the wrong owner")
        os.chmod(self._blob_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions - owner was verified above and 0700 is the required private mode.

    @staticmethod
    def _valid_blob_name(name: str, suffix: str = ".raw") -> bool:
        if not isinstance(name, str) or not name.endswith(suffix):
            return False
        token = name[:-len(suffix)]
        return len(token) == 64 and all(char in "0123456789abcdef" for char in token)

    def _blob_path(self, name: str, *, suffix: str = ".raw") -> Path:
        if not self._valid_blob_name(name, suffix):
            raise ValueError("invalid session event raw identifier")
        return self._blob_dir / name

    def _open_blob_for_read(self, name: str, expected_size: int):
        path = self._blob_path(name)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("session event raw object is not a private regular file")
            if hasattr(os, "getuid") and info.st_uid != os.getuid():
                raise PermissionError("session event raw object has the wrong owner")
            if int(info.st_size) != int(expected_size):
                raise OSError("session event raw object size does not match its record")
            return os.fdopen(descriptor, "rb", closefd=True)
        except Exception:
            os.close(descriptor)
            raise

    def _prune_orphaned_blobs(self) -> None:
        with self._connect() as conn:
            referenced = {
                str(row["blob_name"])
                for row in conn.execute(
                    "SELECT blob_name FROM session_event_raw_blobs"
                ).fetchall()
            }
        with os.scandir(self._blob_dir) as entries:
            for entry in entries:
                name = entry.name
                is_managed = (
                    self._valid_blob_name(name)
                    or self._valid_blob_name(name, ".tmp")
                )
                if not is_managed or name in referenced:
                    continue
                try:
                    os.unlink(entry.path)
                except FileNotFoundError:
                    pass

    @staticmethod
    def _blob_names_for_session(conn, session_key: str) -> list[str]:
        return [
            str(row["blob_name"])
            for row in conn.execute(
                "SELECT blob_name FROM session_event_raw_blobs WHERE session_key=?",
                (session_key,),
            ).fetchall()
        ]

    def _remove_blob_files(self, blob_names: list[str]) -> None:
        first_error = None
        for name in blob_names:
            try:
                path = self._blob_path(name)
                os.unlink(path)
            except FileNotFoundError:
                pass
            except (OSError, ValueError) as error:
                if first_error is None:
                    first_error = error
        if first_error is not None:
            raise OSError(
                "one or more session event raw objects could not be removed"
            ) from first_error

    def _open_raw_connection(self) -> tuple[sqlite3.Connection, int]:
        conn = sqlite3.connect(self._db_path, timeout=3.0, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA journal_size_limit=33554432")
            conn.execute("PRAGMA busy_timeout=3000")
            conn.execute("PRAGMA synchronous=NORMAL")
            ino = int(os.stat(self._db_path).st_ino)
            return conn, ino
        except BaseException:
            conn.close()
            raise

    @contextmanager
    def _lease_connection(self):
        try:
            current_ino: int | None = int(os.stat(self._db_path).st_ino)
        except OSError:
            current_ino = None
        cached: sqlite3.Connection | None = getattr(self._local, "conn", None)
        cached_ino: int | None = getattr(self._local, "conn_ino", None)
        in_use = bool(getattr(self._local, "in_use", False))
        if in_use:
            ephemeral, _ = self._open_raw_connection()
            try:
                yield ephemeral
            finally:
                ephemeral.close()
            return
        if cached is not None and current_ino is not None and cached_ino == current_ino:
            conn = cached
        else:
            if cached is not None:
                self.close_thread_connection()
            conn, ino = self._open_raw_connection()
            owner = _ThreadConnOwner()
            finalizer = weakref.finalize(
                owner,
                _close_sqlite_conn,
                conn,
                self._open_connections,
                self._connections_lock,
            )
            self._local.conn = conn
            self._local.conn_ino = ino
            self._local.conn_owner = owner
            self._local.finalizer = finalizer
            with self._connections_lock:
                self._open_connections.add(conn)
        self._local.in_use = True
        try:
            if conn.in_transaction:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    self.close_thread_connection()
                    raise
            yield conn
        finally:
            try:
                if getattr(self._local, "conn", None) is conn and conn.in_transaction:
                    conn.rollback()
            except sqlite3.Error:
                self.close_thread_connection()
            finally:
                self._local.in_use = False

    def close_thread_connection(self) -> None:
        cached: sqlite3.Connection | None = getattr(self._local, "conn", None)
        finalizer = getattr(self._local, "finalizer", None)
        self._local.conn = None
        self._local.conn_ino = None
        self._local.conn_owner = None
        self._local.finalizer = None
        self._local.in_use = False
        if finalizer is not None:
            try:
                finalizer.detach()
            except Exception:
                pass
        if cached is not None:
            _close_sqlite_conn(cached, self._open_connections, self._connections_lock)

    @contextmanager
    def _connect(self):
        with self._lease_connection() as conn:
            with conn:
                yield conn

    @contextmanager
    def _read_connect(self):
        with self._lease_connection() as conn:
            conn.execute("BEGIN")
            try:
                yield conn
            finally:
                if conn.in_transaction:
                    conn.commit()

    def append(self, session_key: str, events: list[dict]) -> int:
        if not events:
            return self.last_seq(session_key)
        import time as _time
        now = _time.time()
        serialized = [self._serialized_event(event) for event in events]
        added_bytes = sum(item[3] for item in serialized)
        with self._lock, self._connect() as conn:
            self._check_storage_capacity_locked(conn, session_key, added_bytes)
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
            seq = int(row["last"])
            for kind, payload_json, raw, _stored_bytes in serialized:
                seq += 1
                conn.execute(
                    "INSERT INTO session_events (session_key, seq, ingested_at, kind, payload, raw)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (session_key, seq, now, kind, payload_json, raw),
                )
            self._increment_usage_locked(conn, session_key, added_bytes)
            conn.commit()
            return seq

    def append_and_advance(self, session_key: str, events: list[dict],
                           byte_offset: int, *, expected_byte_offset: int,
                           expected_source_identity: tuple[int, int] | None = None) -> int | None:
        """Append parsed events and advance the source cursor in one commit.

        The expected cursor makes a stale concurrent drain a no-op. Without
        this check, two readers can parse the same transcript bytes and append
        duplicate events before either one advances the durable cursor.
        """
        import time as _time
        now = _time.time()
        serialized = [self._serialized_event(event) for event in events]
        added_bytes = sum(item[3] for item in serialized)
        with self._lock, self._connect() as conn:
            cursor_row = conn.execute(
                "SELECT byte_offset, source_dev, source_ino FROM ingest_cursors WHERE session_key=?",
                (session_key,),
            ).fetchone()
            current_offset = int(cursor_row["byte_offset"]) if cursor_row else 0
            if current_offset != int(expected_byte_offset):
                return None
            if expected_source_identity is not None:
                current_identity = None
                if cursor_row and cursor_row["source_dev"] is not None and cursor_row["source_ino"] is not None:
                    current_identity = (int(cursor_row["source_dev"]), int(cursor_row["source_ino"]))
                if current_identity != tuple(expected_source_identity):
                    return None
            self._check_storage_capacity_locked(conn, session_key, added_bytes)
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
            seq = int(row["last"])
            for kind, payload_json, raw, _stored_bytes in serialized:
                seq += 1
                conn.execute(
                    "INSERT INTO session_events (session_key, seq, ingested_at, kind, payload, raw)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (session_key, seq, now, kind, payload_json, raw),
                )
            init_gen = self._initial_generation_for_cursor(conn, session_key)
            conn.execute(
                "INSERT INTO ingest_cursors (session_key, byte_offset, generation) VALUES (?, ?, ?)"
                " ON CONFLICT(session_key) DO UPDATE SET byte_offset=excluded.byte_offset",
                (session_key, int(byte_offset), init_gen),
            )
            self._increment_usage_locked(conn, session_key, added_bytes)
            conn.commit()
            return seq

    def append_preserved_raw_and_advance(
        self,
        session_key: str,
        event: dict,
        byte_offset: int,
        *,
        expected_byte_offset: int,
        expected_source_identity: tuple[int, int],
        source_handle,
        source_start: int,
        source_bytes: int,
        expected_source_version: tuple[int, int, int, int, int] | None = None,
    ) -> int | None:
        """Copy one beyond-parse-cap source record without loading it whole.

        The private object and its SQLite reference are committed only if the
        source cursor still matches. The metadata row binds later reads to the
        exact session generation and event sequence.
        """
        byte_count = max(0, int(source_bytes))
        if byte_count <= 0:
            raise ValueError("source_bytes must be positive")
        source_position = max(0, int(source_start))
        initial_version = source_file_version(os.fstat(source_handle.fileno()))
        if initial_version[:2] != tuple(expected_source_identity):
            return None
        if (expected_source_version is not None
                and initial_version != tuple(expected_source_version)):
            return None
        if source_position + byte_count > initial_version[2]:
            return None
        reserved_event = dict(event)
        reserved_event["raw"] = None
        reserved_event["raw_preserved"] = True
        reserved_event["raw_bytes"] = byte_count
        reserved_event["raw_sha256"] = "0" * 64
        reserved_inline_bytes = self._serialized_event(reserved_event)[3]
        reservation_bytes = reserved_inline_bytes + byte_count
        with self._storage_reservation(session_key, reservation_bytes):
            return self._copy_preserved_raw_and_advance(
                session_key=session_key,
                event=event,
                byte_offset=byte_offset,
                expected_byte_offset=expected_byte_offset,
                expected_source_identity=expected_source_identity,
                source_handle=source_handle,
                source_position=source_position,
                byte_count=byte_count,
                initial_version=initial_version,
                reservation_bytes=reservation_bytes,
            )

    def _copy_preserved_raw_and_advance(
        self,
        *,
        session_key: str,
        event: dict,
        byte_offset: int,
        expected_byte_offset: int,
        expected_source_identity: tuple[int, int],
        source_handle,
        source_position: int,
        byte_count: int,
        initial_version: tuple[int, int, int, int, int],
        reservation_bytes: int,
    ) -> int | None:
        token = secrets.token_hex(32)
        temporary_name = f"{token}.tmp"
        blob_name = f"{token}.raw"
        temporary_path = self._blob_path(temporary_name, suffix=".tmp")
        blob_path = self._blob_path(blob_name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temporary_path, flags, 0o600)
        digest = hashlib.sha256()
        remaining = byte_count
        try:
            try:
                os.fchmod(descriptor, 0o600)
                while remaining:
                    chunk = os.pread(
                        source_handle.fileno(),
                        min(RAW_BLOB_COPY_CHUNK, remaining),
                        source_position,
                    )
                    if not chunk:
                        raise OSError("transcript ended while preserving a large record")
                    digest.update(chunk)
                    view = memoryview(chunk)
                    while view:
                        written = os.write(descriptor, view)
                        if written <= 0:
                            raise OSError("could not preserve a large transcript record")
                        view = view[written:]
                    source_position += len(chunk)
                    remaining -= len(chunk)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except Exception:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            raise

        try:
            copied_version = source_file_version(os.fstat(source_handle.fileno()))
        except Exception:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            raise
        if copied_version != initial_version:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            return None

        checksum = digest.hexdigest()
        committed = False
        try:
            import time as _time
            now = _time.time()
            with self._lock, self._connect() as conn:
                cursor_row = conn.execute(
                    "SELECT byte_offset, generation, source_dev, source_ino "
                    "FROM ingest_cursors WHERE session_key=?",
                    (session_key,),
                ).fetchone()
                current_offset = int(cursor_row["byte_offset"]) if cursor_row else 0
                current_identity = None
                if (cursor_row is not None
                        and cursor_row["source_dev"] is not None
                        and cursor_row["source_ino"] is not None):
                    current_identity = (
                        int(cursor_row["source_dev"]),
                        int(cursor_row["source_ino"]),
                    )
                if (current_offset != int(expected_byte_offset)
                        or current_identity != tuple(expected_source_identity)):
                    return None
                if source_file_version(os.fstat(source_handle.fileno())) != initial_version:
                    return None
                generation = max(1, int(cursor_row["generation"]))
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                    (session_key,),
                ).fetchone()
                seq = int(row["last"]) + 1
                event_with_reference = dict(event)
                event_with_reference["raw"] = None
                event_with_reference["raw_preserved"] = True
                event_with_reference["raw_bytes"] = byte_count
                event_with_reference["raw_sha256"] = checksum
                kind, payload_json, _raw, inline_bytes = self._serialized_event(
                    event_with_reference
                )
                stored_bytes = inline_bytes + byte_count
                if stored_bytes > reservation_bytes:
                    raise SessionEventStorageLimitError(
                        "session event storage reservation changed before commit"
                    )
                os.rename(temporary_path, blob_path)
                conn.execute(
                    "INSERT INTO session_events (session_key, seq, ingested_at, kind, payload, raw)"
                    " VALUES (?, ?, ?, ?, ?, NULL)",
                    (
                        session_key,
                        seq,
                        now,
                        kind,
                        payload_json,
                    ),
                )
                conn.execute(
                    "INSERT INTO session_event_raw_blobs "
                    "(session_key, generation, seq, blob_name, byte_count, sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (session_key, generation, seq, blob_name, byte_count, checksum),
                )
                conn.execute(
                    "UPDATE ingest_cursors SET byte_offset=? WHERE session_key=?",
                    (int(byte_offset), session_key),
                )
                self._increment_usage_locked(conn, session_key, stored_bytes)
                conn.commit()
                committed = True
                return seq
        finally:
            for candidate in (temporary_path, blob_path if not committed else None):
                if candidate is None:
                    continue
                try:
                    os.unlink(candidate)
                except FileNotFoundError:
                    pass

    @contextmanager
    def open_raw_at_generation(self, session_key: str, generation: int, seq: int):
        """Open raw bytes after checking their session, generation, and seq.

        External records stay file-backed so the caller can stream them with a
        fixed buffer. No storage name or path leaves this class.
        """
        stream = None
        byte_count = 0
        checksum = None
        with self._read_connect() as conn:
            current = self._current_generation_locked(conn, session_key)
            if int(generation) == current:
                row = conn.execute(
                    "SELECT raw FROM session_events WHERE session_key=? AND seq=?",
                    (session_key, int(seq)),
                ).fetchone()
                if row is not None and row["raw"] is not None:
                    body = str(row["raw"]).encode("utf-8", errors="replace")
                    stream = io.BytesIO(body)
                    byte_count = len(body)
                    checksum = hashlib.sha256(body).hexdigest()
                elif row is not None:
                    blob = conn.execute(
                        "SELECT blob_name, byte_count, sha256 "
                        "FROM session_event_raw_blobs "
                        "WHERE session_key=? AND generation=? AND seq=?",
                        (session_key, current, int(seq)),
                    ).fetchone()
                    if blob is not None:
                        byte_count = int(blob["byte_count"])
                        checksum = str(blob["sha256"])
                        stream = self._open_blob_for_read(
                            str(blob["blob_name"]), byte_count
                        )
        try:
            yield current, stream, byte_count, checksum
        finally:
            if stream is not None:
                stream.close()

    def read(self, session_key: str, since_seq: int = 0, limit: int = 500) -> list[dict]:
        with self._read_connect() as conn:
            rows = conn.execute(
                "SELECT seq, ingested_at, kind, payload, raw FROM session_events"
                " WHERE session_key=? AND seq>? ORDER BY seq ASC LIMIT ?",
                (session_key, int(since_seq), max(1, int(limit))),
            ).fetchall()
        return self._decode_rows(rows)

    def read_at_generation(self, session_key: str, generation: int,
                           since_seq: int = 0, limit: int = 500) -> tuple[int, list[dict]]:
        """Check generation and read rows in one consistent WAL read snapshot.
        This prevents a rebuilt seq from being mistaken for the row a client saw."""
        with self._read_connect() as conn:
            current = self._current_generation_locked(conn, session_key)
            if int(generation) != current:
                return current, []
            rows = conn.execute(
                "SELECT seq, ingested_at, kind, payload, raw FROM session_events"
                " WHERE session_key=? AND seq>? ORDER BY seq ASC LIMIT ?",
                (session_key, int(since_seq), max(1, int(limit))),
            ).fetchall()
        return current, self._decode_rows(rows)

    def read_with_generation(self, session_key: str, since_seq: int = 0,
                             limit: int = 500) -> tuple[int, list[dict], int]:
        """Read the generation, page, and last seq from one WAL read snapshot."""
        with self._read_connect() as conn:
            generation = self._current_generation_locked(conn, session_key)
            rows = conn.execute(
                "SELECT seq, ingested_at, kind, payload, raw FROM session_events"
                " WHERE session_key=? AND seq>? ORDER BY seq ASC LIMIT ?",
                (session_key, int(since_seq), max(1, int(limit))),
            ).fetchall()
            last_row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
        return generation, self._decode_rows(rows), int(last_row["last"])

    def read_with_generation_bounded(
        self,
        session_key: str,
        since_seq: int = 0,
        limit: int = 500,
        source_byte_limit: int = 8 * 1024 * 1024,
        include_raw: bool = True,
    ) -> tuple[int, list[dict], int, int, bool]:
        """Read a forward page without first materializing every large row.

        The byte limit applies to the SQLite payload and raw columns before
        JSON decoding. One row is always allowed so a single large provider
        record cannot leave the cursor stuck forever.
        """
        row_limit = max(1, int(limit))
        byte_limit = max(1, int(source_byte_limit))
        select_sql = (
            "SELECT seq, ingested_at, kind, payload, raw, "
            "length(CAST(payload AS BLOB)) + "
            "COALESCE(length(CAST(raw AS BLOB)), 0) AS source_bytes "
            "FROM session_events WHERE session_key=? AND seq>? "
            "ORDER BY seq ASC LIMIT ?"
            if include_raw
            else "SELECT seq, ingested_at, kind, payload, NULL AS raw, "
            "length(CAST(payload AS BLOB)) AS source_bytes "
            "FROM session_events WHERE session_key=? AND seq>? "
            "ORDER BY seq ASC LIMIT ?"
        )
        with self._read_connect() as conn:
            generation = self._current_generation_locked(conn, session_key)
            cursor = conn.execute(
                select_sql,
                (session_key, int(since_seq), row_limit + 1),
            )
            try:
                selected = []
                selected_bytes = 0
                source_limited = False
                while len(selected) < row_limit:
                    row = cursor.fetchone()
                    if row is None:
                        break
                    row_bytes = max(0, int(row["source_bytes"] or 0))
                    if selected and selected_bytes + row_bytes > byte_limit:
                        source_limited = True
                        break
                    selected.append(row)
                    selected_bytes += row_bytes
                if not source_limited and len(selected) >= row_limit:
                    source_limited = cursor.fetchone() is not None
            finally:
                cursor.close()
            last_row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
        return (
            generation,
            self._decode_rows(selected),
            int(last_row["last"]),
            selected_bytes,
            source_limited,
        )

    def read_history_page_bounded(
        self,
        session_key: str,
        since_seq: int = 0,
        limit: int = 500,
        source_byte_limit: int = 8 * 1024 * 1024,
        include_raw: bool = True,
    ) -> tuple[int, list[dict], int, int, bool]:
        """Read the suffix of one requested history range within a byte cap.

        History pages must keep the rows nearest the phone's current oldest
        row. Reading in descending order lets SQLite stop before older large
        rows are decoded, then the result is reversed back to transcript order.
        """
        row_limit = max(1, int(limit))
        byte_limit = max(1, int(source_byte_limit))
        start = max(0, int(since_seq))
        end = start + row_limit
        select_sql = (
            "SELECT seq, ingested_at, kind, payload, raw, "
            "length(CAST(payload AS BLOB)) + "
            "COALESCE(length(CAST(raw AS BLOB)), 0) AS source_bytes "
            "FROM session_events WHERE session_key=? AND seq>? AND seq<=? "
            "ORDER BY seq DESC LIMIT ?"
            if include_raw
            else "SELECT seq, ingested_at, kind, payload, NULL AS raw, "
            "length(CAST(payload AS BLOB)) AS source_bytes "
            "FROM session_events WHERE session_key=? AND seq>? AND seq<=? "
            "ORDER BY seq DESC LIMIT ?"
        )
        with self._read_connect() as conn:
            generation = self._current_generation_locked(conn, session_key)
            cursor = conn.execute(
                select_sql,
                (session_key, start, end, row_limit + 1),
            )
            try:
                selected = []
                selected_bytes = 0
                source_limited = False
                while len(selected) < row_limit:
                    row = cursor.fetchone()
                    if row is None:
                        break
                    row_bytes = max(0, int(row["source_bytes"] or 0))
                    if selected and selected_bytes + row_bytes > byte_limit:
                        source_limited = True
                        break
                    selected.append(row)
                    selected_bytes += row_bytes
                if not source_limited and len(selected) >= row_limit:
                    source_limited = cursor.fetchone() is not None
            finally:
                cursor.close()
            last_row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
        selected.reverse()
        return (
            generation,
            self._decode_rows(selected),
            int(last_row["last"]),
            selected_bytes,
            source_limited,
        )

    @staticmethod
    def _decode_rows(rows) -> list[dict]:
        result = []
        for row in rows:
            try:
                payload = json.loads(row["payload"])
            except Exception:
                payload = {}
            result.append({
                "seq": int(row["seq"]),
                "ingested_at": float(row["ingested_at"]),
                "kind": row["kind"],
                "payload": payload,
                "raw": row["raw"],
            })
        return result

    def last_seq(self, session_key: str) -> int:
        with self._read_connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key=?",
                (session_key,),
            ).fetchone()
            return int(row["last"])

    def get_ingest_offset(self, session_key: str) -> int:
        with self._read_connect() as conn:
            row = conn.execute(
                "SELECT byte_offset FROM ingest_cursors WHERE session_key=?",
                (session_key,),
            ).fetchone()
            return int(row["byte_offset"]) if row else 0

    @staticmethod
    def _initial_generation_for_cursor(conn: sqlite3.Connection, session_key: str) -> int:
        floor_row = conn.execute(
            "SELECT min_generation FROM session_generation_floors WHERE session_key=?",
            (session_key,),
        ).fetchone()
        if floor_row is None:
            return 1
        return max(1, int(floor_row["min_generation"]) + 1)

    @classmethod
    def _current_generation_locked(cls, conn: sqlite3.Connection, session_key: str) -> int:
        row = conn.execute(
            "SELECT generation FROM ingest_cursors WHERE session_key=?",
            (session_key,),
        ).fetchone()
        if row is not None:
            return max(1, int(row["generation"]))
        return cls._initial_generation_for_cursor(conn, session_key)

    @classmethod
    def _record_generation_floor_locked(
        cls,
        conn: sqlite3.Connection,
        session_key: str,
        *,
        floor_generation: int | None = None,
    ) -> int:
        floor_val = (
            cls._current_generation_locked(conn, session_key)
            if floor_generation is None
            else max(1, int(floor_generation))
        )
        conn.execute(
            "INSERT INTO session_generation_floors (session_key, min_generation) VALUES (?, ?) "
            "ON CONFLICT(session_key) DO UPDATE SET "
            "min_generation=MAX(session_generation_floors.min_generation, excluded.min_generation)",
            (session_key, floor_val),
        )
        return floor_val

    @staticmethod
    def _decode_read_cursor_row(row: sqlite3.Row) -> dict:
        return {
            "device_id": str(row["device_id"]),
            "session_key": str(row["session_key"]),
            "generation": int(row["generation"]),
            "last_seen_seq": int(row["last_seen_seq"]),
            "updated_at": float(row["updated_at"]),
        }

    def get_read_cursor(self, device_id: str, session_key: str) -> dict | None:
        dev = str(device_id or "").strip()
        skey = str(session_key or "").strip()
        if not dev or not skey:
            return None
        with self._read_connect() as conn:
            row = conn.execute(
                "SELECT device_id, session_key, generation, last_seen_seq, updated_at "
                "FROM session_read_cursors WHERE device_id=? AND session_key=?",
                (dev, skey),
            ).fetchone()
        return self._decode_read_cursor_row(row) if row is not None else None

    def advance_read_cursor(
        self,
        device_id: str,
        session_key: str,
        *,
        generation: int,
        last_seen_seq: int,
        updated_at: float | None = None,
    ) -> dict:
        dev = str(device_id or "").strip()
        skey = str(session_key or "").strip()
        if not dev:
            raise ValueError("device_id is required")
        if not skey:
            raise ValueError("session_key is required")
        incoming_gen = int(generation)
        clamped_seq = max(0, int(last_seen_seq))
        ts = float(time.time() if updated_at is None else updated_at)
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT device_id, session_key, generation, last_seen_seq, updated_at "
                "FROM session_read_cursors WHERE device_id=? AND session_key=?",
                (dev, skey),
            ).fetchone()
            if existing is not None:
                existing_gen = int(existing["generation"])
                existing_seq = int(existing["last_seen_seq"])
                if incoming_gen < existing_gen or (
                    incoming_gen == existing_gen and clamped_seq <= existing_seq
                ):
                    return self._decode_read_cursor_row(existing)
            target_gen = max(1, incoming_gen) if existing is None else incoming_gen
            conn.execute(
                "INSERT INTO session_read_cursors "
                "(device_id, session_key, generation, last_seen_seq, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(device_id, session_key) DO UPDATE SET "
                "generation = CASE "
                "    WHEN excluded.generation > session_read_cursors.generation "
                "    THEN excluded.generation "
                "    ELSE session_read_cursors.generation "
                "END, "
                "last_seen_seq = CASE "
                "    WHEN excluded.generation > session_read_cursors.generation "
                "    THEN excluded.last_seen_seq "
                "    WHEN excluded.generation = session_read_cursors.generation "
                "         AND excluded.last_seen_seq > session_read_cursors.last_seen_seq "
                "    THEN excluded.last_seen_seq "
                "    ELSE session_read_cursors.last_seen_seq "
                "END, "
                "updated_at = excluded.updated_at "
                "WHERE excluded.generation > session_read_cursors.generation "
                "   OR (excluded.generation = session_read_cursors.generation "
                "       AND excluded.last_seen_seq > session_read_cursors.last_seen_seq)",
                (dev, skey, target_gen, clamped_seq, ts),
            )
            row = conn.execute(
                "SELECT device_id, session_key, generation, last_seen_seq, updated_at "
                "FROM session_read_cursors WHERE device_id=? AND session_key=?",
                (dev, skey),
            ).fetchone()
            conn.commit()
            assert row is not None
            return self._decode_read_cursor_row(row)

    def get_read_cursors_for_device(
        self,
        device_id: str,
        session_keys: list[str] | None = None,
    ) -> dict[str, dict]:
        dev = str(device_id or "").strip()
        if not dev:
            return {}
        if session_keys is None:
            with self._read_connect() as conn:
                rows = conn.execute(
                    "SELECT device_id, session_key, generation, last_seen_seq, updated_at "
                    "FROM session_read_cursors WHERE device_id=?",
                    (dev,),
                ).fetchall()
            return {
                str(row["session_key"]): self._decode_read_cursor_row(row)
                for row in rows
            }
        keys = list(dict.fromkeys(str(k).strip() for k in session_keys if str(k or "").strip()))
        if not keys:
            return {}
        out: dict[str, dict] = {}
        with self._read_connect() as conn:
            for start in range(0, len(keys), 500):
                batch = keys[start : start + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = conn.execute(
                    "SELECT device_id, session_key, generation, last_seen_seq, updated_at "
                    f"FROM session_read_cursors WHERE device_id=? AND session_key IN ({placeholders})",
                    (dev, *batch),
                ).fetchall()
                for row in rows:
                    out[str(row["session_key"])] = self._decode_read_cursor_row(row)
        return out

    def reconcile_ingest_source(self, session_key: str, source_identity: tuple[int, int],
                                *, observed_size: int, force_reset: bool = False) -> tuple[int, int | None]:
        """Bind a cursor to the opened source file and detect replacements.

        Source identity lives beside the byte cursor so a daemon restart does
        not forget which inode produced the existing durable rows. A changed
        inode, a truncated file, or an explicit rotation resets the log before
        any bytes from the new source can be mixed into the old generation.
        """
        source_dev, source_ino = (int(source_identity[0]), int(source_identity[1]))
        blob_names: list[str] = []
        result: tuple[int, int | None]
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT byte_offset, generation, source_dev, source_ino "
                    "FROM ingest_cursors WHERE session_key=?",
                    (session_key,),
                ).fetchone()
                if row is None:
                    initial_gen = self._initial_generation_for_cursor(conn, session_key)
                    conn.execute(
                        "INSERT INTO ingest_cursors "
                        "(session_key, byte_offset, parser_version, generation, source_dev, source_ino) "
                        "VALUES (?, 0, 1, ?, ?, ?)",
                        (session_key, initial_gen, source_dev, source_ino),
                    )
                    conn.commit()
                    result = (0, None)
                else:
                    offset = int(row["byte_offset"])
                    stored_identity = None
                    if row["source_dev"] is not None and row["source_ino"] is not None:
                        stored_identity = (int(row["source_dev"]), int(row["source_ino"]))
                    must_reset = (
                        bool(force_reset)
                        or offset > max(0, int(observed_size))
                        or (stored_identity is not None and stored_identity != (source_dev, source_ino))
                    )
                    if must_reset:
                        generation = max(
                            self._initial_generation_for_cursor(conn, session_key),
                            max(1, int(row["generation"])) + 1,
                        )
                        blob_names = self._blob_names_for_session(conn, session_key)
                        conn.execute(
                            "DELETE FROM session_event_raw_blobs WHERE session_key=?",
                            (session_key,),
                        )
                        conn.execute("DELETE FROM session_events WHERE session_key=?", (session_key,))
                        self._clear_usage_locked(conn, session_key)
                        conn.execute(
                            "UPDATE ingest_cursors SET byte_offset=0, generation=?, source_dev=?, source_ino=? "
                            "WHERE session_key=?",
                            (generation, source_dev, source_ino, session_key),
                        )
                        conn.commit()
                        result = (0, generation)
                    else:
                        if stored_identity is None:
                            conn.execute(
                                "UPDATE ingest_cursors SET source_dev=?, source_ino=? WHERE session_key=?",
                                (source_dev, source_ino, session_key),
                            )
                            conn.commit()
                        result = (offset, None)
            self._remove_blob_files(blob_names)
        return result

    def get_generation(self, session_key: str) -> int:
        with self._read_connect() as conn:
            return self._current_generation_locked(conn, session_key)

    def get_generations_and_last_seqs(self, session_keys: list[str]) -> dict[str, tuple[int, int]]:
        with self._read_connect() as conn:
            return state_sidecars.batch_generations_and_last_seqs(conn, session_keys)

    def prepare_ingest(self, session_key: str, parser_version: int) -> int:
        """Return parser cursor; parser changes rebuild from byte zero."""
        version = max(1, int(parser_version))
        blob_names: list[str] = []
        result = 0
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT byte_offset, parser_version, generation FROM ingest_cursors WHERE session_key=?",
                    (session_key,),
                ).fetchone()
                if row is None:
                    initial_gen = self._initial_generation_for_cursor(conn, session_key)
                    conn.execute(
                        "INSERT INTO ingest_cursors "
                        "(session_key, byte_offset, parser_version, generation) VALUES (?, 0, ?, ?)",
                        (session_key, version, initial_gen),
                    )
                    conn.commit()
                elif int(row["parser_version"]) == version:
                    result = int(row["byte_offset"])
                else:
                    next_gen = max(
                        self._initial_generation_for_cursor(conn, session_key),
                        max(1, int(row["generation"])) + 1,
                    )
                    blob_names = self._blob_names_for_session(conn, session_key)
                    conn.execute(
                        "DELETE FROM session_event_raw_blobs WHERE session_key=?",
                        (session_key,),
                    )
                    conn.execute("DELETE FROM session_events WHERE session_key=?", (session_key,))
                    self._clear_usage_locked(conn, session_key)
                    conn.execute(
                        "UPDATE ingest_cursors SET byte_offset=0, parser_version=?, generation=? "
                        "WHERE session_key=?",
                        (version, next_gen, session_key),
                    )
                    conn.commit()
            self._remove_blob_files(blob_names)
        return result

    def reset_ingest(self, session_key: str) -> int:
        """Atomically discard mixed history after a source rewrite and move
        the generation forward so every connected or resumed reader resets."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT generation FROM ingest_cursors WHERE session_key=?",
                    (session_key,),
                ).fetchone()
                floor_next = self._initial_generation_for_cursor(conn, session_key)
                generation = (
                    max(floor_next, max(1, int(row["generation"])) + 1)
                    if row is not None
                    else max(2, floor_next)
                )
                blob_names = self._blob_names_for_session(conn, session_key)
                conn.execute(
                    "DELETE FROM session_event_raw_blobs WHERE session_key=?",
                    (session_key,),
                )
                conn.execute("DELETE FROM session_events WHERE session_key=?", (session_key,))
                self._clear_usage_locked(conn, session_key)
                if row is None:
                    conn.execute(
                        "INSERT INTO ingest_cursors "
                        "(session_key, byte_offset, parser_version, generation) VALUES (?, 0, 1, ?)",
                        (session_key, generation),
                    )
                else:
                    conn.execute(
                        "UPDATE ingest_cursors SET byte_offset=0, generation=?, source_dev=NULL, source_ino=NULL "
                        "WHERE session_key=?",
                        (generation, session_key),
                    )
                conn.commit()
            self._remove_blob_files(blob_names)
        return generation

    def set_ingest_offset(self, session_key: str, byte_offset: int) -> None:
        with self._lock, self._connect() as conn:
            init_gen = self._initial_generation_for_cursor(conn, session_key)
            conn.execute(
                "INSERT INTO ingest_cursors (session_key, byte_offset, generation) VALUES (?, ?, ?)"
                " ON CONFLICT(session_key) DO UPDATE SET byte_offset=excluded.byte_offset",
                (session_key, int(byte_offset), init_gen),
            )
            conn.commit()

    def purge_session(self, session_key: str) -> dict:
        """Remove every durable event and ingest identity for one session."""
        checkpoint_error = None
        blob_cleanup_error = None
        with self._lock:
            with self._connect() as conn:
                try:
                    conn.execute("PRAGMA secure_delete=ON")
                    event_count = int(conn.execute(
                        "SELECT COUNT(*) AS count FROM session_events WHERE session_key=?",
                        (session_key,),
                    ).fetchone()["count"])
                    cursor_count = int(conn.execute(
                        "SELECT COUNT(*) AS count FROM ingest_cursors WHERE session_key=?",
                        (session_key,),
                    ).fetchone()["count"])
                    blob_names = self._blob_names_for_session(conn, session_key)
                    conn.execute(
                        "DELETE FROM session_event_raw_blobs WHERE session_key=?",
                        (session_key,),
                    )
                    conn.execute("DELETE FROM session_events WHERE session_key=?", (session_key,))
                    self._clear_usage_locked(conn, session_key)
                    conn.execute("DELETE FROM ingest_cursors WHERE session_key=?", (session_key,))
                    conn.execute(
                        "DELETE FROM session_generation_floors WHERE session_key=?",
                        (session_key,),
                    )
                    conn.execute(
                        "DELETE FROM session_read_cursors WHERE session_key=?",
                        (session_key,),
                    )
                    conn.commit()
                    try:
                        checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                        if checkpoint is not None and int(checkpoint[0] or 0) != 0:
                            checkpoint_error = sqlite3.OperationalError(
                                "session event log WAL is busy; secure purge is incomplete"
                            )
                    except sqlite3.Error as error:
                        checkpoint_error = error
                finally:
                    try:
                        conn.execute("PRAGMA secure_delete=OFF")
                    except sqlite3.Error:
                        pass
            try:
                self._remove_blob_files(blob_names)
            except OSError as error:
                blob_cleanup_error = error
        if checkpoint_error is not None:
            if blob_cleanup_error is not None:
                raise sqlite3.OperationalError(
                    "session event log checkpoint and raw cleanup are incomplete"
                ) from blob_cleanup_error
            raise checkpoint_error
        if blob_cleanup_error is not None:
            raise blob_cleanup_error
        return {"events": event_count, "cursors": cursor_count}

    def prune_stale_sessions(
        self,
        *,
        now: float | None = None,
        retention_days: int | None = None,
        raw_retention_days: int | None = None,
        soft_max_bytes: int | None = None,
        protected_session_keys=(),
        vacuum: bool = False,
    ) -> dict:
        """Apply bounded retention to inactive sessions without touching __init__.

        1. Evict unprotected sessions whose latest event is older than
           `retention_days` (default 30d; 0 disables).
        2. Strip bulky inline `raw` JSONL payloads and raw blob files from
           unprotected sessions older than `raw_retention_days` (default 7d;
           0 disables) while keeping parsed `payload` events readable.
        3. If total tracked usage still exceeds `soft_max_bytes` (default 1 GiB;
           0 disables), evict oldest unprotected sessions until within budget.

        Protected (active/open) session keys are never evicted or stripped.
        """
        current_now = float(time.time() if now is None else now)
        keep_days = (
            _nonnegative_int_setting(
                "PAIRLING_SESSION_EVENT_RETENTION_DAYS",
                DEFAULT_SESSION_EVENT_RETENTION_DAYS,
            )
            if retention_days is None else max(0, int(retention_days))
        )
        raw_days = (
            _nonnegative_int_setting(
                "PAIRLING_SESSION_EVENT_RAW_RETENTION_DAYS",
                DEFAULT_SESSION_EVENT_RAW_RETENTION_DAYS,
            )
            if raw_retention_days is None else max(0, int(raw_retention_days))
        )
        soft_cap = (
            _nonnegative_int_setting(
                "PAIRLING_SESSION_EVENT_SOFT_MAX_BYTES",
                DEFAULT_SESSION_EVENT_SOFT_MAX_BYTES,
            )
            if soft_max_bytes is None else max(0, int(soft_max_bytes))
        )
        protected = {str(key) for key in (protected_session_keys or ()) if key}

        pruned_sessions = 0
        pruned_events = 0
        raw_stripped_sessions = 0
        raw_stripped_rows = 0
        blob_names: list[str] = []

        with self._lock:
            with self._connect() as conn:
                before_bytes = self._total_usage_locked(conn)
                activity_rows = conn.execute(
                    "SELECT session_key, MAX(ingested_at) AS last_ingested_at, COUNT(*) AS row_count "
                    "FROM session_events GROUP BY session_key ORDER BY last_ingested_at ASC"
                ).fetchall()

                def _evict_session(session_key: str, row_count: int) -> None:
                    nonlocal pruned_sessions, pruned_events
                    blob_names.extend(self._blob_names_for_session(conn, session_key))
                    self._record_generation_floor_locked(conn, session_key)
                    conn.execute(
                        "DELETE FROM session_event_raw_blobs WHERE session_key=?",
                        (session_key,),
                    )
                    conn.execute(
                        "DELETE FROM session_events WHERE session_key=?",
                        (session_key,),
                    )
                    self._clear_usage_locked(conn, session_key)
                    conn.execute(
                        "DELETE FROM ingest_cursors WHERE session_key=?",
                        (session_key,),
                    )
                    pruned_sessions += 1
                    pruned_events += int(row_count)

                remaining: list[tuple[str, float, int]] = []
                age_cutoff = (current_now - keep_days * 86400.0) if keep_days > 0 else None
                for row in activity_rows:
                    key = str(row["session_key"])
                    last_at = float(row["last_ingested_at"] or 0.0)
                    row_count = int(row["row_count"] or 0)
                    if key in protected:
                        continue
                    if age_cutoff is not None and last_at < age_cutoff:
                        _evict_session(key, row_count)
                    else:
                        remaining.append((key, last_at, row_count))

                if raw_days > 0 and remaining:
                    raw_cutoff = current_now - raw_days * 86400.0
                    for key, last_at, _ in remaining:
                        if last_at >= raw_cutoff:
                            continue
                        session_blobs = self._blob_names_for_session(conn, key)
                        raw_stats = conn.execute(
                            "SELECT COUNT(*) AS cnt, COALESCE(SUM(length(CAST(raw AS BLOB))), 0) AS raw_bytes "
                            "FROM session_events WHERE session_key=? AND raw IS NOT NULL",
                            (key,),
                        ).fetchone()
                        cnt = int(raw_stats["cnt"] or 0) if raw_stats else 0
                        raw_bytes = int(raw_stats["raw_bytes"] or 0) if raw_stats else 0
                        blob_bytes_row = conn.execute(
                            "SELECT COALESCE(SUM(byte_count), 0) AS bytes "
                            "FROM session_event_raw_blobs WHERE session_key=?",
                            (key,),
                        ).fetchone()
                        blob_bytes = int(blob_bytes_row["bytes"] or 0) if blob_bytes_row else 0
                        if cnt == 0 and not session_blobs:
                            continue
                        if cnt > 0:
                            conn.execute(
                                "UPDATE session_events SET raw=NULL WHERE session_key=? AND raw IS NOT NULL",
                                (key,),
                            )
                        if session_blobs:
                            blob_names.extend(session_blobs)
                            conn.execute("DELETE FROM session_event_raw_blobs WHERE session_key=?", (key,))
                        reclaimed = raw_bytes + blob_bytes
                        updated_usage = max(0, self._session_usage_locked(conn, key) - reclaimed)
                        conn.execute(
                            "INSERT INTO session_event_storage_usage (session_key, byte_count) VALUES (?, ?) "
                            "ON CONFLICT(session_key) DO UPDATE SET byte_count=excluded.byte_count",
                            (key, updated_usage),
                        )
                        raw_stripped_sessions += 1
                        raw_stripped_rows += cnt

                if soft_cap > 0 and remaining:
                    total_usage = self._total_usage_locked(conn)
                    if total_usage > soft_cap:
                        for key, _, row_count in remaining:
                            if total_usage <= soft_cap:
                                break
                            session_bytes = self._session_usage_locked(conn, key)
                            _evict_session(key, row_count)
                            total_usage = max(0, total_usage - session_bytes)

                conn.commit()
                after_bytes = self._total_usage_locked(conn)
                if pruned_sessions or raw_stripped_sessions:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    except sqlite3.Error:
                        pass
                    if vacuum:
                        try:
                            conn.execute("VACUUM")
                        except sqlite3.Error:
                            pass
            if blob_names:
                self._remove_blob_files(blob_names)

        return {
            "pruned_sessions": pruned_sessions,
            "pruned_events": pruned_events,
            "raw_stripped_sessions": raw_stripped_sessions,
            "raw_stripped_rows": raw_stripped_rows,
            "freed_bytes": max(0, before_bytes - after_bytes),
            "remaining_bytes": after_bytes,
        }
