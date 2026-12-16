"""Unified, strictly typed cross-provider transcript search engine.

Collapses the 4x duplicated Claude/Codex/OMP/Antigravity search loops inside
Handler._handle_search (478 LOC, CC=208, nesting depth 14) into a single
raw-bytes-prefiltered, bounded-min-heap implementation. Pure Python 3.12 stdlib.
"""

from __future__ import annotations

import heapq
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import cast


@dataclass(frozen=True, slots=True)
class SearchQuery:
    raw: str
    lower: str
    tokens: tuple[str, ...]
    raw_needles: tuple[bytes, ...]
    kind_filter: str
    limit: int
    now_ts: float

    @classmethod
    def compile(cls, raw_query: str, *, kind_filter: str, limit: int, now_ts: float) -> SearchQuery:
        lower = raw_query.lower()
        tokens = tuple(t for t in re.split(r"\s+", lower) if len(t) >= 2)
        needles = extract_raw_ascii_needles(tokens if tokens else (lower,))
        return cls(
            raw=raw_query,
            lower=lower,
            tokens=tokens,
            raw_needles=needles,
            kind_filter=kind_filter,
            limit=max(1, min(100, limit)),
            now_ts=now_ts,
        )


@dataclass(frozen=True, slots=True)
class SearchHit:
    session_id: str
    provider: str
    native_id: str
    entry_id: object
    project: str
    turn_index: int
    timestamp: float
    snippet: str
    kind: str
    score: float

    def to_payload(self) -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "provider": self.provider,
            "native_id": self.native_id,
            "entry_id": self.entry_id,
            "project": self.project,
            "turn_index": self.turn_index,
            "timestamp": self.timestamp,
            "snippet": self.snippet,
            "kind": self.kind,
            "score": self.score,
        }


class TopKCollector:
    """O(N log K) bounded top-K collector replacing repeated full-list sorts."""

    _limit: int
    _seq: int
    _heap: list[tuple[float, int, SearchHit]]

    def __init__(self, limit: int) -> None:
        self._limit = max(1, limit)
        self._seq = 0
        self._heap = []

    def add(self, hit: SearchHit) -> None:
        self._seq += 1
        item = (hit.score, -self._seq, hit)
        if len(self._heap) < self._limit:
            heapq.heappush(self._heap, item)
        elif hit.score > self._heap[0][0]:
            _ = heapq.heapreplace(self._heap, item)

    def sorted_payloads(self) -> list[dict[str, object]]:  # allow-wire-dict
        ordered = sorted(self._heap, key=lambda entry: (entry[0], entry[1]), reverse=True)
        return [entry[2].to_payload() for entry in ordered]


def extract_raw_ascii_needles(terms: tuple[str, ...]) -> tuple[bytes, ...]:
    """Extract longest-first ASCII substrings safe for pre-JSON byte filtering."""
    collected: list[bytes] = []
    for term in terms:
        cur: list[str] = []
        for ch in term:
            code = ord(ch)
            if 0x21 <= code <= 0x7E and ch not in {'"', "\\", "/"}:
                cur.append(ch)
            else:
                if len(cur) >= 2:
                    collected.append("".join(cur).encode("ascii"))
                cur = []
        if len(cur) >= 2:
            collected.append("".join(cur).encode("ascii"))
    unique = list(dict.fromkeys(collected))
    unique.sort(key=len, reverse=True)
    return tuple(unique)


def bytes_match_needles(raw: bytes, needles: tuple[bytes, ...], *, skip_if_unicode_escape: bool = True) -> bool:
    if not needles:
        return True
    if skip_if_unicode_escape and b"\\u" in raw:
        return True
    low = raw.lower()
    return all(needle in low for needle in needles)


def iter_matching_raw_lines(path: Path, needles: tuple[bytes, ...]) -> Iterator[tuple[int, bytes]]:
    """Yield `(1-based line_idx, raw_bytes)` passing ASCII pre-filtering."""
    try:
        with path.open("rb") as fh:
            for line_idx, raw in enumerate(fh, 1):
                if not raw.strip():
                    continue
                if bytes_match_needles(raw, needles):
                    yield line_idx, raw
    except OSError:
        return


def extract_message_text(content: object, *, omp_style: bool = False) -> tuple[str, bool]:
    """Extract searchable plain text and `is_code` flag from a message content field."""
    if isinstance(content, str):
        return content, False
    if not isinstance(content, list):
        return "", False
    chunks: list[str] = []
    is_code = False
    for raw_blk in cast(list[object], content):
        if not isinstance(raw_blk, dict):
            continue
        blk = cast(dict[str, object], raw_blk)
        btype = blk.get("type")
        text_val = blk.get("text") or blk.get("thinking") or ""
        text = str(text_val) if text_val else ""
        if omp_style:
            if btype in {"toolCall", "tool_use", "toolResult", "tool_result"}:
                is_code = True
                if not text and blk.get("arguments") is not None:
                    try:
                        text = json.dumps(blk.get("arguments"))[:1000]
                    except (TypeError, ValueError):
                        text = ""
        elif btype == "tool_use":
            inp = blk.get("input")
            if inp is not None:
                try:
                    text = json.dumps(inp)[:1000]
                except (TypeError, ValueError):
                    text = ""
            is_code = True
        elif btype == "tool_result":
            inner = blk.get("content")
            if isinstance(inner, str):
                text = inner
            elif isinstance(inner, list):
                parts: list[str] = []
                for sub in cast(list[object], inner):
                    if isinstance(sub, dict):
                        sub_d = cast(dict[str, object], sub)
                        part = sub_d.get("text")
                        parts.append(str(part) if part else "")
                text = "\n".join(parts)
            is_code = True
        if text:
            chunks.append(text)
    return "\n".join(chunks), is_code


def score_text_match(
    query: SearchQuery,
    *,
    body: str,
    line_kind: str,
    is_code: bool,
    mtime: float,
    session_id: str,
    provider: str,
    native_id: str,
    entry_id: object,
    project: str,
    turn_index: int,
    apply_kind_weight: bool = True,
) -> SearchHit | None:
    """Match, filter, score, and build a snippet for one candidate entry."""
    if not body:
        return None
    body_lower = body.lower()
    if query.lower not in body_lower:
        if not query.tokens or not all(tok in body_lower for tok in query.tokens):
            return None

    kf = query.kind_filter
    if kf == "user" and line_kind != "user":
        return None
    if kf == "assistant" and line_kind != "assistant":
        return None
    if kf == "code" and not is_code:
        return None

    tf = body_lower.count(query.lower) or sum(body_lower.count(tok) for tok in query.tokens)
    weight = (1.4 if line_kind == "user" else (1.2 if is_code else 1.0)) if apply_kind_weight else 1.0
    age_days = max(0.0, (query.now_ts - mtime) / 86_400.0)
    recency = 1.0 / (1.0 + age_days / 30.0)
    score = round(tf * weight * (0.5 + 0.5 * recency), 3)

    idx = body_lower.find(query.lower)
    if idx < 0:
        for tok in query.tokens:
            idx = body_lower.find(tok)
            if idx >= 0:
                break
    idx = max(0, idx)
    start = max(0, idx - 60)
    end = min(len(body), idx + len(query.raw) + 80)
    snippet = body[start:end].replace("\n", " ")
    if start > 0:
        snippet = "…" + snippet
    if end < len(body):
        snippet = snippet + "…"

    return SearchHit(
        session_id=session_id,
        provider=provider,
        native_id=native_id,
        entry_id=entry_id,
        project=project,
        turn_index=turn_index,
        timestamp=mtime,
        snippet=snippet,
        kind="code" if is_code else (line_kind or "unknown"),
        score=score,
    )
