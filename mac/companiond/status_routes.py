"""Strictly typed session status payload builder and ANSI/usage helpers.

Replaces the 3x duplicated 30-field status JSON envelope in Handler._handle_status,
per-request ANSI regex compilation, and duplicate context%/turn-duration/cost math.
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
ACTIVE_TURN_STATES: Final[frozenset[str]] = frozenset({"running", "thinking", "tool_use", "waiting"})


def strip_ansi(text: str | None) -> str | None:
    if not text:
        return None
    return ANSI_ESCAPE_RE.sub("", text)


def compute_context_pct(total_tokens: int, context_window: int) -> float:
    if total_tokens > 0 and context_window > 0:
        return round((total_tokens / context_window) * 100.0, 1)
    return 0.0


def compute_turn_duration(turn_started_at: object, state: str | None, now_ts: float) -> float | None:
    if (
        isinstance(turn_started_at, (int, float))
        and not isinstance(turn_started_at, bool)
        and turn_started_at > 0
        and state in ACTIVE_TURN_STATES
    ):
        return max(0.0, round(now_ts - float(turn_started_at), 1))
    return None


def claude_context_window(model: str | None) -> int:
    if model and ("[1m]" in model.lower() or "opus" in model.lower()):
        return 1_000_000
    return 200_000


def estimate_claude_turn_cost_usd(
    model: str | None,
    *,
    uncached_in: int,
    cache_read_in: int,
    cache_create_in: int,
    out_tokens: int,
) -> float | None:
    if not model or (uncached_in + cache_read_in + cache_create_in + out_tokens) <= 0:
        return None
    ml = model.lower()
    if "opus" in ml:
        p_in, p_out = 15.0, 75.0
    elif "haiku" in ml:
        p_in, p_out = 1.0, 5.0
    else:
        p_in, p_out = 3.0, 15.0
    return round(
        (uncached_in / 1_000_000) * p_in
        + (cache_read_in / 1_000_000) * (p_in * 0.1)
        + (cache_create_in / 1_000_000) * (p_in * 1.25)
        + (out_tokens / 1_000_000) * p_out,
        4,
    )


@dataclass(frozen=True, slots=True)
class SessionStatusPayload:
    session_id: str
    provider: str
    native_id: str
    cwd: str | None
    branch: str | None
    dirty_count: int | None
    model: str | None
    effort: str | None
    tool: str | None
    state: str | None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    context_window: int = 200_000
    context_pct: float = 0.0
    cost_usd: float | None = None
    working_on: str | None = None
    last_response_at: object = None
    turn_duration_seconds: float | None = None
    text: str | None = None
    text_raw: str | None = None
    permissions_mode: str | None = None
    stop_reason: str | None = None
    stop_details: object = None
    system_anomaly: object = None
    launch_context: object = None
    claude_uuid: str | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "ok": True,
            "session_id": self.session_id,
            "provider": self.provider,
            "native_id": self.native_id,
            "claude_uuid": self.claude_uuid,
            "cwd": self.cwd,
            "branch": self.branch,
            "dirty_count": self.dirty_count,
            "model": self.model,
            "effort": self.effort,
            "tool": self.tool,
            "state": self.state,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "context_window": self.context_window,
            "context_pct": self.context_pct,
            "cost_usd": self.cost_usd,
            "working_on": self.working_on,
            "last_response_at": self.last_response_at,
            "turn_duration_seconds": self.turn_duration_seconds,
            "text": self.text,
            "text_raw": self.text_raw,
            "permissions_mode": self.permissions_mode,
            "stop_reason": self.stop_reason,
            "stop_details": self.stop_details,
            "system_anomaly": self.system_anomaly,
            "launch_context": self.launch_context,
        }
