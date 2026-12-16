"""Pure question answer validation, TUI step compilation, and UTF-8 chunking."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, cast

_QUESTION_TERMINAL_OTHER_RE = re.compile(
    r"^(?:other\b|write[\s-]?in\b|custom(?:\s*(?:\.\.\.|…|:|$)|\s+answer\b)"
    r"|type\s+(?:something\b|your\b|an?\s+answer\b))",
    re.IGNORECASE,
)
_NEWLINE_RE = re.compile(r"(?:\r\n|\r|\n)+")

TuiKeyName = Literal["up", "down", "space", "enter"]


@dataclass(frozen=True, slots=True)
class TuiKeyStep:
    key: TuiKeyName


@dataclass(frozen=True, slots=True)
class TuiTextStep:
    text: str


@dataclass(frozen=True, slots=True)
class TuiPauseStep:
    seconds: float


@dataclass(frozen=True, slots=True)
class TuiAwaitWriteinStep:
    fallback_seconds: float


TuiStep = TuiKeyStep | TuiTextStep | TuiPauseStep | TuiAwaitWriteinStep


def _text(value: object) -> str:
    return str(value or "").strip()


def _coerce_scalar_answer(
    given: object, *, label: str, required: bool, unwrap_list: bool,
) -> str:
    value = given
    if unwrap_list and isinstance(value, list):
        items = cast(list[object], value)
        value = next((item for item in items if item is not None), "")
    if value is None:
        value = ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError(f"{label}: An answer must be text")
    text = str(value)
    if len(text) > 8000 or "\x00" in text:
        raise ValueError(f"{label}: Answer is invalid")
    if required and not text.strip():
        raise ValueError(f"{label}: Required")
    return text


def validate_terminal_question_answers(
    questions: Sequence[Mapping[str, object]],
    values: object,
) -> list[tuple[Mapping[str, object], str | list[str]]]:
    """Validate and order submitted answers for terminal question dispatch."""
    if not isinstance(values, Mapping):
        raise ValueError("answers must be keyed by field name")
    values_map = cast(Mapping[object, object], values)
    asked = [
        row
        for row in questions
        if row.get("kind") in ("single", "multiple", "text") and _text(row.get("name"))
    ]
    if not asked:
        raise ValueError("the form asks nothing")
    valid_names = {str(row["name"]) for row in asked}
    unknown = sorted(str(name) for name in values_map if str(name) not in valid_names)
    if unknown:
        raise ValueError(f"the form has no field named {unknown[0]!r}")

    ordered: list[tuple[Mapping[str, object], str | list[str]]] = []
    for row in asked:
        name = str(row["name"])
        kind = str(row["kind"])
        label = str(row.get("question") or name)
        required = bool(row.get("required"))
        given = values_map.get(name)
        if kind == "multiple":
            items: list[str] = []
            if given is None:
                pass
            elif isinstance(given, list):
                for item in cast(list[object], given):
                    if item is None:
                        continue
                    if isinstance(item, bool) or not isinstance(item, (str, int, float)):
                        raise ValueError(f"{label}: An answer must be text")
                    text = str(item)
                    if len(text) > 8000 or "\x00" in text:
                        raise ValueError(f"{label}: Answer is invalid")
                    if text.strip():
                        items.append(text)
            elif isinstance(given, str):
                if len(given) > 8000 or "\x00" in given:
                    raise ValueError(f"{label}: Answer is invalid")
                if given.strip():
                    items.append(given)
            else:
                raise ValueError(f"{label}: An answer must be text")
            if required and not items:
                raise ValueError(f"{label}: Select at least one")
            ordered.append((row, items))
        else:
            text = _coerce_scalar_answer(
                given, label=label, required=required, unwrap_list=(kind == "single"),
            )
            ordered.append((row, text))
    return ordered


def match_question_option_index(options: Sequence[Mapping[str, object]], answer: str) -> int | None:
    target = str(answer or "")
    target_stripped = target.strip()
    if not target_stripped:
        return None
    for idx, opt in enumerate(options):
        val = str(opt.get("value") or "")
        lbl = str(opt.get("label") or "")
        if (
            target == val
            or target == lbl
            or target_stripped == val.strip()
            or target_stripped == lbl.strip()
        ):
            return idx
    target_lower = target_stripped.lower()
    for idx, opt in enumerate(options):
        val = _text(opt.get("value")).lower()
        lbl = _text(opt.get("label")).lower()
        if target_lower == val or target_lower == lbl:
            return idx
    return None


def question_other_option_index(options: Sequence[Mapping[str, object]]) -> int | None:
    """Return the index of an explicit free-writing (`Other` / `Write-in...`) option, if listed."""
    for idx, opt in enumerate(options):
        label = _text(opt.get("label"))
        value = _text(opt.get("value"))
        if (label and _QUESTION_TERMINAL_OTHER_RE.match(label)) or (
            value and _QUESTION_TERMINAL_OTHER_RE.match(value)
        ):
            return idx
    return None


def normalize_terminal_question_text(
    raw: str,
    sanitize_fn: Callable[[str], tuple[str | None, Mapping[str, object] | None]],
) -> tuple[str | None, dict[str, object] | None]:  # allow-wire-dict
    """Normalize and validate one free-writing question answer for single-line TUI input."""
    text = str(raw or "")
    flattened = _NEWLINE_RE.sub(" ", text)
    sanitized, err = sanitize_fn(flattened)
    if err is not None or sanitized is None:
        return None, dict(err) if err is not None else {
            "code": "invalid_text",
            "message": "Invalid answer text.",
        }
    if text and not sanitized.strip():
        return None, {"code": "invalid_text", "message": "Answer text cannot be blank."}
    return sanitized, None


def chunk_utf8_text(text: str, max_bytes: int = 900) -> list[str]:
    """Split text into UTF-8 chunks <= max_bytes without breaking codepoints."""
    if not text:
        return []
    if len(text.encode("utf-8")) <= max_bytes:
        return [text]
    chunks: list[str] = []
    buf: list[str] = []
    size = 0
    for ch in text:
        ch_len = len(ch.encode("utf-8"))
        if buf and size + ch_len > max_bytes:
            chunks.append("".join(buf))
            buf = [ch]
            size = ch_len
        else:
            buf.append(ch)
            size += ch_len
    if buf:
        chunks.append("".join(buf))
    return chunks


def snapshot_rows_text(snapshot: object) -> list[str]:
    if not isinstance(snapshot, Mapping):
        return []
    snap_map = cast(Mapping[str, object], snapshot)
    raw_rows = snap_map.get("rows")
    if not isinstance(raw_rows, list):
        return []
    out: list[str] = []
    for row in cast(list[object], raw_rows):
        if isinstance(row, str):
            out.append(row)
        elif isinstance(row, Mapping):
            row_map = cast(Mapping[str, object], row)
            text_val = row_map.get("text")
            if isinstance(text_val, str):
                out.append(text_val)
    return out


def _dict_options(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    raw_opts = row.get("options")
    if not isinstance(raw_opts, list):
        return []
    return [
        cast(Mapping[str, object], opt)
        for opt in cast(list[object], raw_opts)
        if isinstance(opt, Mapping)
    ]


def build_terminal_question_steps(
    ordered: Sequence[tuple[Mapping[str, object], str | list[str]]],
    *,
    provider: str,
) -> list[TuiStep]:
    """Compile validated answers into a flat atomic TUI step sequence."""
    inter_question_pause = 0.15 if provider == "antigravity" else 0.06
    writein_open: TuiStep = (
        TuiAwaitWriteinStep(0.12) if provider == "antigravity" else TuiPauseStep(0.12)
    )
    steps: list[TuiStep] = []
    for q_idx, (row, ans) in enumerate(ordered):
        if q_idx > 0:
            steps.append(TuiPauseStep(inter_question_pause))
        kind = str(row.get("kind") or "text")
        options = _dict_options(row)
        if kind == "single":
            ans_str = ans if isinstance(ans, str) else ""
            matched = match_question_option_index(options, ans_str)
            if matched is not None:
                steps.extend(TuiKeyStep("down") for _ in range(matched))
                steps.append(TuiKeyStep("enter"))
            elif ans_str.strip():
                other_idx = question_other_option_index(options)
                if other_idx is not None:
                    steps.extend(TuiKeyStep("down") for _ in range(other_idx))
                    steps.extend((
                        TuiKeyStep("enter"),
                        writein_open,
                        TuiTextStep(ans_str),
                        TuiPauseStep(0.06),
                        TuiKeyStep("enter"),
                    ))
                elif options:
                    steps.extend(TuiKeyStep("down") for _ in range(len(options)))
                    if provider == "antigravity":
                        steps.extend((TuiKeyStep("enter"), writein_open))
                    else:
                        steps.append(TuiPauseStep(0.06))
                    steps.extend((TuiTextStep(ans_str), TuiPauseStep(0.06), TuiKeyStep("enter")))
                else:
                    steps.extend((TuiTextStep(ans_str), TuiKeyStep("enter")))
            else:
                steps.append(TuiKeyStep("enter"))
        elif kind == "multiple":
            selected_items = ans if isinstance(ans, list) else ([ans] if ans else [])
            other_idx = question_other_option_index(options)
            matched_indexes: set[int] = set()
            custom_texts: list[str] = []
            for item in selected_items:
                idx = match_question_option_index(options, item)
                if idx is not None:
                    matched_indexes.add(idx)
                elif item.strip():
                    custom_texts.append(item.strip())
            if custom_texts and other_idx is not None:
                matched_indexes.discard(other_idx)
            for idx in range(len(options)):
                if idx > 0:
                    steps.append(TuiKeyStep("down"))
                if idx in matched_indexes:
                    steps.append(TuiKeyStep("space"))
            if custom_texts:
                if options:
                    if other_idx is not None:
                        steps.extend(
                            TuiKeyStep("up") for _ in range(len(options) - 1 - other_idx)
                        )
                        steps.extend((TuiKeyStep("enter"), writein_open))
                    else:
                        steps.append(TuiKeyStep("down"))
                        if provider == "antigravity":
                            steps.extend((TuiKeyStep("enter"), writein_open))
                        else:
                            steps.append(TuiPauseStep(0.06))
                steps.extend((TuiTextStep(", ".join(custom_texts)), TuiPauseStep(0.06)))
            steps.append(TuiKeyStep("enter"))
        else:
            ans_str = ans if isinstance(ans, str) else ""
            if ans_str:
                steps.append(TuiTextStep(ans_str))
            steps.append(TuiKeyStep("enter"))
    return steps
