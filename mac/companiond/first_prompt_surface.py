"""First-prompt surface readiness checks and exact provider transcript confirmation."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import assert_never, cast

from daemon_types import ProviderId

_CODEX_READY_RE = re.compile(r"(?:^|·)\s*Ready(?:\s*(?:·|$)|…|\.\.\.)", re.IGNORECASE)
_CODEX_BLOCKER_RE = re.compile(
    r"\b(?:starting mcp servers|esc to interrupt|loading model|tab to queue message)\b",
    re.IGNORECASE,
)
_PROMPT_CHOICE_RES: dict[str, re.Pattern[str]] = {
    "›": re.compile(r"^›\s*\d+[.)](?:\s|$)"),
    "❯": re.compile(r"^❯\s*\d+[.)](?:\s|$)"),
}
_ANTIGRAVITY_TRUST_MARKERS = (
    "Do you trust the contents of this project?",
    "Yes, I trust this folder",
    "↑/↓ Navigate",
)


def _text(value: object) -> str:
    return str(value or "").strip()


def first_prompt_content_texts(content: object) -> list[str]:
    if isinstance(content, str):
        return [content]
    if not isinstance(content, list):
        return []
    texts: list[str] = []
    for block in cast(list[object], content):
        if isinstance(block, str):
            texts.append(block)
            continue
        if not isinstance(block, Mapping):
            continue
        bmap = cast(Mapping[str, object], block)
        block_type = str(bmap.get("type") or "text")
        if block_type not in {"text", "input_text"}:
            continue
        value = bmap.get("text") or bmap.get("content")
        if isinstance(value, str):
            texts.append(value)
    return texts


def _decode_json_dict(raw_line: bytes) -> Mapping[str, object] | None:
    try:
        parsed = cast(object, json.loads(raw_line))
    except (ValueError, json.JSONDecodeError):
        return None
    return cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else None


def first_prompt_line_has_exact_user_text(
    provider: str,
    native_id: str,
    raw_line: bytes,
    expected_text: str,
    *,
    normalize_codex_line: Callable[[bytes, str, bool], list[Mapping[str, object]]],
    extract_antigravity_user_text: Callable[[object], str],
) -> bool:
    expected = expected_text.strip()
    if not expected or not raw_line.strip():
        return False
    pid = ProviderId.parse(provider)
    rows: list[Mapping[str, object]]
    match pid:
        case ProviderId.CODEX:
            rows = normalize_codex_line(raw_line, native_id, False)
        case ProviderId.CLAUDE:
            row = _decode_json_dict(raw_line)
            if row is None:
                return False
            raw_msg = row.get("message")
            message: Mapping[str, object] = (
                cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
            )
            rows = [row] if row.get("type") == "user" and message.get("role") == "user" else []
        case ProviderId.OMP:
            row = _decode_json_dict(raw_line)
            if row is None:
                return False
            raw_msg = row.get("message")
            message = cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
            rows = [row] if row.get("type") == "message" and message.get("role") == "user" else []
        case ProviderId.ANTIGRAVITY:
            row = _decode_json_dict(raw_line)
            if row is None or str(row.get("type") or "") != "USER_INPUT":
                return False
            return extract_antigravity_user_text(row.get("content")).strip() == expected
        case None:
            return False
        case _:
            assert_never(pid)

    for row in rows:
        raw_msg = row.get("message")
        message = cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
        if message.get("role") != "user":
            continue
        texts = first_prompt_content_texts(message.get("content"))
        candidates = texts + (["\n".join(texts)] if len(texts) > 1 else [])
        if any(candidate.strip() == expected for candidate in candidates):
            return True
    return False


@dataclass(frozen=True, slots=True)
class ProviderConfirmDeps:
    placeholder_prefixes: tuple[str, ...]
    capture_omp_inventory: Callable[[], object]
    antigravity_reconcile: Callable[[], object]
    transcript_boundary: Callable[[str, str], Mapping[str, object]]
    resolve_native_alias: Callable[[str, str], str]
    line_has_exact_user_text: Callable[[str, str, bytes, str], bool]
    unsupported_provider_error: type[Exception]


def first_prompt_provider_confirmed(
    deps: ProviderConfirmDeps, record: Mapping[str, object],
) -> bool:
    provider = str(record.get("provider") or "")
    native_id = str(record.get("native_id") or "")
    expected_text = str(record.get("text") or "")
    pid = ProviderId.parse(provider)
    if pid is None or not native_id or not expected_text:
        return False
    if pid is ProviderId.OMP and native_id.startswith("pending-"):
        try:
            _ = deps.capture_omp_inventory()
        except (OSError, RuntimeError):
            return False
    if pid is ProviderId.ANTIGRAVITY and native_id.startswith(deps.placeholder_prefixes):
        try:
            _ = deps.antigravity_reconcile()
        except (OSError, RuntimeError):
            return False
    try:
        boundary = deps.transcript_boundary(provider, native_id)
    except (OSError, RuntimeError, deps.unsupported_provider_error):
        return False

    current_identity = str(boundary.get("transcript_session_id") or "")
    expected_identity = str(record.get("transcript_session_id") or "")
    if expected_identity and current_identity != expected_identity:
        exact_pending_promotion = (
            (
                pid in {ProviderId.CODEX, ProviderId.OMP}
                and expected_identity.startswith("pending-")
                and deps.resolve_native_alias(provider, expected_identity) == current_identity
            )
            or (
                pid is ProviderId.ANTIGRAVITY
                and expected_identity.startswith(deps.placeholder_prefixes)
                and deps.resolve_native_alias("antigravity", expected_identity) == current_identity
            )
        )
        if not exact_pending_promotion:
            return False

    current_path = str(boundary.get("transcript_path") or "")
    expected_path = str(record.get("transcript_path") or "")
    if not current_path or (expected_path and current_path != expected_path):
        return False

    raw_offset = record.get("transcript_offset_before") if expected_path else 0
    offset = int(raw_offset) if isinstance(raw_offset, (int, float)) and not isinstance(raw_offset, bool) else 0
    resolved_id = str(boundary.get("resolved_native_id") or native_id)
    try:
        with Path(current_path).open("rb") as transcript:
            _ = transcript.seek(max(0, offset))
            for raw_line in transcript:
                if deps.line_has_exact_user_text(provider, resolved_id, raw_line, expected_text):
                    return True
    except OSError:
        return False
    return False


def _prompt_glyph_ready(rows: list[object], prompt_glyph: str) -> bool:
    choice_re = _PROMPT_CHOICE_RES[prompt_glyph]
    for row in rows:
        stripped = str(row or "").replace("\xa0", " ").strip()
        if stripped == prompt_glyph:
            return True
        if stripped.startswith(prompt_glyph + " ") and not choice_re.match(stripped):
            return True
    return False


def first_prompt_surface_is_ready(provider: str, snapshot: object) -> bool:
    """Return true only when the provider's normal composer is on screen."""
    if not isinstance(snapshot, Mapping):
        return False
    snap = cast(Mapping[str, object], snapshot)
    if isinstance(snap.get("pending_input"), Mapping):
        return False
    raw_rows = snap.get("rows")
    if not isinstance(raw_rows, list):
        return False
    rows = cast(list[object], raw_rows)

    pid = ProviderId.parse(provider)
    match pid:
        case ProviderId.OMP:
            stripped_rows = [_text(row) for row in rows]
            if any(r.startswith("╭") and r.endswith("╮") for r in stripped_rows) and any(
                r.startswith("╰") and r.endswith("╯") for r in stripped_rows
            ):
                return True
            texts = [str(row or "").rstrip() for row in rows]
            return any(
                above.endswith("─") and (prompt == "╰─" or prompt.startswith("╰─ "))
                for above, prompt in zip(texts, texts[1:])
            )
        case ProviderId.ANTIGRAVITY:
            stripped_rows = [str(row or "").replace("\xa0", " ").strip() for row in rows]
            last_blocker_idx = max(
                (
                    idx
                    for idx, row in enumerate(stripped_rows)
                    if any(marker in row for marker in _ANTIGRAVITY_TRUST_MARKERS)
                ),
                default=-1,
            )
            active_rows = (
                stripped_rows[last_blocker_idx + 1:] if last_blocker_idx >= 0 else stripped_rows
            )
            has_shortcuts_footer = any("? for shortcuts" in row for row in active_rows)
            has_prompt_line = any(row == ">" or row.startswith("> ") for row in active_rows)
            rule_count = sum(1 for row in active_rows if row.startswith("───"))
            if last_blocker_idx >= 0:
                return has_prompt_line and has_shortcuts_footer and rule_count >= 2
            return has_prompt_line and (has_shortcuts_footer or rule_count >= 2)
        case ProviderId.CODEX:
            stripped_rows = [str(row or "").replace("\xa0", " ").strip() for row in rows]
            if any(_CODEX_BLOCKER_RE.search(row) for row in stripped_rows):
                return False
            choice_re = _PROMPT_CHOICE_RES["›"]
            prompt_indices = [
                idx
                for idx, row in enumerate(stripped_rows)
                if row == "›" or (row.startswith("› ") and not choice_re.match(row))
            ]
            if not prompt_indices:
                return False
            if any(_CODEX_READY_RE.search(row) for row in stripped_rows):
                return True
            last_prompt_idx = prompt_indices[-1]
            return any("? for shortcuts" in row for row in stripped_rows[last_prompt_idx + 1:])
        case ProviderId.CLAUDE:
            return _prompt_glyph_ready(rows, "❯")
        case None:
            return False
        case _:
            assert_never(pid)
