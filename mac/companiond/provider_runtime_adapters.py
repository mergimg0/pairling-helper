"""Strictly typed provider runtime descriptors, adapters, and token pricing.

Replaces duplicated per-provider strings, hardcoded inline pricing inside HTTP
handlers, and divergent copy-pasted logic across Claude, Codex, OMP, and
Antigravity control paths. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal, Protocol, assert_never

from daemon_types import ProviderId, TerminalAppTarget


@dataclass(frozen=True, slots=True)
class TokenPricing:
    """USD per 1,000,000 tokens."""

    input_per_m: float
    cached_input_per_m: float
    output_per_m: float

    def estimate_usd(self, *, input_tokens: int, cached_input_tokens: int, output_tokens: int) -> float | None:
        total = input_tokens + output_tokens
        if total <= 0:
            return None
        uncached_in = max(0, input_tokens - cached_input_tokens)
        cost = (
            (uncached_in / 1_000_000.0) * self.input_per_m
            + (cached_input_tokens / 1_000_000.0) * self.cached_input_per_m
            + (output_tokens / 1_000_000.0) * self.output_per_m
        )
        return round(cost, 4)


@dataclass(frozen=True, slots=True)
class ProviderRuntimeSpec:
    """Declarative runtime policy for one registry-backed terminal provider."""

    provider: ProviderId
    display_name: str
    closed_backend: Literal["pty_broker", "terminal_app"]
    closed_reason: str
    missing_row_reason: str
    missing_row_error_code: str | None
    broker_unavailable_reason: str
    broker_stale_reason: str
    broker_stale_state: Literal["rejected", "failed"]
    broker_stale_validated: bool
    broker_binding_prefix: str
    identity_changed_reason: str
    transcript_offset_reason: str
    checks_pending_composer_ready: bool
    attach_broker_id_to_receipt: bool
    pricing: TokenPricing

    def post_send_state(self, *, starts_turn: bool) -> Literal["running", "thinking", "idle"]:
        if self.provider is ProviderId.ANTIGRAVITY:
            return "thinking" if starts_turn else "idle"
        return "running"


CLAUDE_SPEC: Final[ProviderRuntimeSpec] = ProviderRuntimeSpec(
    provider=ProviderId.CLAUDE,
    display_name="Claude",
    closed_backend="terminal_app",
    closed_reason="Claude session is closed and cannot receive text.",
    missing_row_reason="No Claude control record exists for this session.",
    missing_row_error_code="session_not_found",
    broker_unavailable_reason="Claude terminal broker is temporarily unavailable. No text was sent.",
    broker_stale_reason="Claude control requires the current terminal broker.",
    broker_stale_state="rejected",
    broker_stale_validated=False,
    broker_binding_prefix="pty_broker",
    identity_changed_reason="Claude process identity changed; refresh before sending text.",
    transcript_offset_reason="claude_transcript_confirmation",
    checks_pending_composer_ready=False,
    attach_broker_id_to_receipt=False,
    pricing=TokenPricing(input_per_m=3.0, cached_input_per_m=0.3, output_per_m=15.0),
)

CODEX_SPEC: Final[ProviderRuntimeSpec] = ProviderRuntimeSpec(
    provider=ProviderId.CODEX,
    display_name="Codex",
    closed_backend="terminal_app",
    closed_reason="Codex session is closed and its process identity is no longer verified.",
    missing_row_reason="no Codex control registry row for session",
    missing_row_error_code=None,
    broker_unavailable_reason="Codex terminal broker is temporarily unavailable. No text was sent.",
    broker_stale_reason="Codex control requires the current terminal broker.",
    broker_stale_state="rejected",
    broker_stale_validated=False,
    broker_binding_prefix="pty_broker",
    identity_changed_reason="Codex process identity changed; refresh before sending text.",
    transcript_offset_reason="no_capture_log",
    checks_pending_composer_ready=False,
    attach_broker_id_to_receipt=False,
    pricing=TokenPricing(input_per_m=2.5, cached_input_per_m=0.25, output_per_m=10.0),
)

OMP_SPEC: Final[ProviderRuntimeSpec] = ProviderRuntimeSpec(
    provider=ProviderId.OMP,
    display_name="OMP",
    closed_backend="pty_broker",
    closed_reason="OMP session is closed and cannot receive text.",
    missing_row_reason="No OMP control record exists for this session.",
    missing_row_error_code="session_not_found",
    broker_unavailable_reason="OMP terminal broker is temporarily unavailable. No text was sent.",
    broker_stale_reason="OMP control requires the current terminal broker.",
    broker_stale_state="rejected",
    broker_stale_validated=False,
    broker_binding_prefix="pty_broker",
    identity_changed_reason="OMP process identity changed; refresh before sending text.",
    transcript_offset_reason="omp_transcript_confirmation",
    checks_pending_composer_ready=True,
    attach_broker_id_to_receipt=False,
    pricing=TokenPricing(input_per_m=3.0, cached_input_per_m=0.3, output_per_m=15.0),
)

ANTIGRAVITY_SPEC: Final[ProviderRuntimeSpec] = ProviderRuntimeSpec(
    provider=ProviderId.ANTIGRAVITY,
    display_name="Antigravity",
    closed_backend="terminal_app",
    closed_reason="Antigravity session is closed and cannot receive text.",
    missing_row_reason="No Antigravity control record exists for this session.",
    missing_row_error_code="session_not_found",
    broker_unavailable_reason="Antigravity terminal broker is temporarily unavailable. No text was sent.",
    broker_stale_reason=(
        "Antigravity control requires the current terminal broker. "
        "Restart this session before sending text."
    ),
    broker_stale_state="failed",
    broker_stale_validated=True,
    broker_binding_prefix="broker",
    identity_changed_reason="Antigravity process identity changed; refresh before sending text.",
    transcript_offset_reason="antigravity_transcript_confirmation",
    checks_pending_composer_ready=False,
    attach_broker_id_to_receipt=True,
    pricing=TokenPricing(input_per_m=2.5, cached_input_per_m=0.25, output_per_m=10.0),
)


def get_provider_spec(provider: ProviderId) -> ProviderRuntimeSpec:
    """Exhaustively resolve ProviderRuntimeSpec for a typed ProviderId."""
    match provider:
        case ProviderId.CLAUDE:
            return CLAUDE_SPEC
        case ProviderId.CODEX:
            return CODEX_SPEC
        case ProviderId.OMP:
            return OMP_SPEC
        case ProviderId.ANTIGRAVITY:
            return ANTIGRAVITY_SPEC
        case _:
            assert_never(provider)


def get_provider_spec_by_name(raw_provider: str) -> ProviderRuntimeSpec | None:
    parsed = ProviderId.parse(raw_provider)
    return None if parsed is None else get_provider_spec(parsed)


class SessionRuntimeAdapter(Protocol):
    """Contract implemented by provider-specific terminal verification hooks."""

    spec: ProviderRuntimeSpec

    def verify_terminal_target(
        self,
        native_id: str,
        target: TerminalAppTarget,
    ) -> bool: ...

    def composer_ready_message(self, public_session_id: str, native_id: str, *, via_broker: bool) -> str | None: ...
