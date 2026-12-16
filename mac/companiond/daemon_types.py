"""Strictly typed domain models and discriminated unions for companiond.

Pure Python 3.12 stdlib only (no third-party runtime dependencies). Every
polymorphic domain union uses a `Literal[...]` `kind` tag so `match` statements
are statically verified exhaustive via `typing.assert_never`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, assert_never


class ProviderId(StrEnum):
    CLAUDE = "claude"
    CODEX = "codex"
    OMP = "omp"
    ANTIGRAVITY = "antigravity"

    @classmethod
    def parse(cls, raw: str) -> ProviderId | None:
        cleaned = raw.strip().lower()
        for member in cls:
            if member.value == cleaned:
                return member
        return None


class ApiError(Exception):
    """Structured HTTP error serialized once by the central dispatcher."""

    status: int
    code: str
    message: str
    extra: dict[str, object] | None
    headers: dict[str, str] | None
    close_connection: bool

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra: dict[str, object] | None = None,  # allow-wire-dict
        headers: dict[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra
        self.headers = headers
        self.close_connection = close_connection

    def to_payload(self) -> dict[str, object]:
        body: dict[str, object] = {  # allow-error-dict
            "ok": False,
            "error": {"code": self.code, "message": self.message},
        }
        if self.extra:
            body.update(self.extra)
        return body


# --- ControlTarget union ---


@dataclass(frozen=True, slots=True)
class BrokerTarget:
    broker_id: str
    pid: int
    tty: str = ""
    kind: Literal["pty_broker"] = "pty_broker"


@dataclass(frozen=True, slots=True)
class TerminalAppTarget:
    tty: str
    pid: int
    kind: Literal["terminal_app"] = "terminal_app"


@dataclass(frozen=True, slots=True)
class ManagedTarget:
    channel: str
    provider_id: str
    kind: Literal["managed"] = "managed"


type ControlTarget = BrokerTarget | TerminalAppTarget | ManagedTarget


def control_target_backend(target: ControlTarget) -> str:
    match target:
        case BrokerTarget():
            return "pty_broker"
        case TerminalAppTarget():
            return "terminal_app"
        case ManagedTarget(channel=ch):
            return ch or "managed"
        case _:
            assert_never(target)


def control_target_binding_id(target: ControlTarget) -> str:
    match target:
        case BrokerTarget(broker_id=bid):
            return f"pty_broker:{bid}"
        case TerminalAppTarget(tty=tty):
            return f"terminal_tty:{tty}"
        case ManagedTarget(provider_id=pid, channel=ch):
            return f"managed:{pid}:{ch}"
        case _:
            assert_never(target)


# --- MutationOutcome union ---


@dataclass(frozen=True, slots=True)
class MutationApplied:
    status: int = 200
    backend: str | None = None
    tty: str | None = None
    pid: int | None = None
    pty_written: bool | None = True
    write_outcome: str | None = None
    source_offset_reason: str | None = None
    fields: tuple[tuple[str, object], ...] = ()
    kind: Literal["applied"] = "applied"


@dataclass(frozen=True, slots=True)
class MutationRejected:
    status: int
    code: str
    message: str
    backend: str | None = None
    tty: str | None = None
    pid: int | None = None
    validated: bool = False
    fields: tuple[tuple[str, object], ...] = ()
    kind: Literal["rejected"] = "rejected"


@dataclass(frozen=True, slots=True)
class MutationFailed:
    status: int
    code: str
    message: str
    backend: str | None = None
    tty: str | None = None
    pid: int | None = None
    validated: bool = True
    pty_written: bool | None = False
    write_outcome: str | None = None
    source_offset_reason: str | None = None
    fields: tuple[tuple[str, object], ...] = ()
    kind: Literal["failed"] = "failed"


@dataclass(frozen=True, slots=True)
class MutationIndeterminate:
    status: int
    code: str
    message: str
    backend: str | None = None
    tty: str | None = None
    pid: int | None = None
    validated: bool = True
    write_outcome: str | None = None
    source_offset_reason: str | None = None
    fields: tuple[tuple[str, object], ...] = ()
    kind: Literal["indeterminate"] = "indeterminate"


type MutationOutcome = MutationApplied | MutationRejected | MutationFailed | MutationIndeterminate


def mutation_receipt_state(outcome: MutationOutcome) -> Literal["applied", "rejected", "failed", "indeterminate"]:
    match outcome:
        case MutationApplied():
            return "applied"
        case MutationRejected():
            return "rejected"
        case MutationFailed():
            return "failed"
        case MutationIndeterminate():
            return "indeterminate"
        case _:
            assert_never(outcome)


def mutation_http_status(outcome: MutationOutcome) -> int:
    match outcome:
        case MutationApplied(status=s):
            return s
        case MutationRejected(status=s):
            return s
        case MutationFailed(status=s):
            return s
        case MutationIndeterminate(status=s):
            return s
        case _:
            assert_never(outcome)


# --- ResolvedSurface union ---


@dataclass(frozen=True, slots=True)
class SurfaceV2:
    backend: str
    source: str
    generation: int | None
    screen_hash: str | None
    nonce: str | None
    capabilities: frozenset[str]
    kind: Literal["v2"] = "v2"


@dataclass(frozen=True, slots=True)
class TextSnapshotFallback:
    backend: str
    source: str
    generation: int | None
    screen_hash: str | None
    nonce: str | None
    kind: Literal["text_snapshot"] = "text_snapshot"


@dataclass(frozen=True, slots=True)
class LiveStreamFallback:
    backend: str
    source: str
    generation: int | None
    screen_hash: str | None
    nonce: str | None
    kind: Literal["live_events"] = "live_events"


@dataclass(frozen=True, slots=True)
class SurfaceUnavailable:
    reason: str | None
    sources: tuple[str, ...]
    kind: Literal["unavailable"] = "unavailable"


type ResolvedSurface = SurfaceV2 | TextSnapshotFallback | LiveStreamFallback | SurfaceUnavailable


# --- SessionLifecycle union ---


@dataclass(frozen=True, slots=True)
class PendingLaunch:
    session_id: str
    provider: str
    kind: Literal["pending"] = "pending"


@dataclass(frozen=True, slots=True)
class LiveSession:
    session_id: str
    provider: str
    turn_state: str
    pid: int | None = None
    kind: Literal["live"] = "live"


@dataclass(frozen=True, slots=True)
class WaitingAttention:
    session_id: str
    provider: str
    attention_kind: Literal["question", "permission", "error"]
    summary: str = ""
    kind: Literal["waiting"] = "waiting"


@dataclass(frozen=True, slots=True)
class ClosedSession:
    session_id: str
    provider: str
    closed_at: float | None = None
    kind: Literal["closed"] = "closed"


@dataclass(frozen=True, slots=True)
class TombstonedSession:
    session_id: str
    provider: str
    removed_at: float | None = None
    kind: Literal["tombstoned"] = "tombstoned"


type SessionLifecycle = PendingLaunch | LiveSession | WaitingAttention | ClosedSession | TombstonedSession


# --- AuthDecision union ---


@dataclass(frozen=True, slots=True)
class AuthAllowed:
    device_id: str
    scopes: frozenset[str]
    kind: Literal["allowed"] = "allowed"


@dataclass(frozen=True, slots=True)
class AuthDenied:
    status: Literal[401, 403, 429, 503]
    code: str
    message: str
    retry_after: int | None = None
    kind: Literal["denied"] = "denied"


type AuthDecision = AuthAllowed | AuthDenied


# --- SseFrame union ---


@dataclass(frozen=True, slots=True)
class SseDataFrame:
    event: str
    payload_json: str
    event_id: str | None = None
    kind: Literal["data"] = "data"


@dataclass(frozen=True, slots=True)
class SseKeepaliveFrame:
    comment: str = "keepalive"
    kind: Literal["keepalive"] = "keepalive"


@dataclass(frozen=True, slots=True)
class SseResetFrame:
    next_since: int
    reason: str = "rotated"
    kind: Literal["reset"] = "reset"


@dataclass(frozen=True, slots=True)
class SseCloseFrame:
    reason: str = "done"
    kind: Literal["close"] = "close"


type SseFrame = SseDataFrame | SseKeepaliveFrame | SseResetFrame | SseCloseFrame


# --- ReceiptLookup union ---


@dataclass(frozen=True, slots=True)
class ReceiptReserved:
    reservation_key: str
    outbox_inserted: bool = False
    kind: Literal["reserved"] = "reserved"


@dataclass(frozen=True, slots=True)
class ReceiptReplay:
    status: int
    body_json: str
    kind: Literal["replay"] = "replay"


@dataclass(frozen=True, slots=True)
class ReceiptInProgress:
    client_action_id: str
    retry_after: int = 1
    kind: Literal["in_progress"] = "in_progress"


@dataclass(frozen=True, slots=True)
class ReceiptConflict:
    client_action_id: str
    message: str = "client_action_id reused with different request payload"
    kind: Literal["conflict"] = "conflict"


@dataclass(frozen=True, slots=True)
class ReceiptReclaimed:
    reservation_key: str
    previous_owner: str
    kind: Literal["reclaimed"] = "reclaimed"


type ReceiptLookup = ReceiptReserved | ReceiptReplay | ReceiptInProgress | ReceiptConflict | ReceiptReclaimed


# --- Infra value types ---


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    ppid: int
    state: str
    pgid: int
    tpgid: int
    tty: str
    started_at: float
    command: str

    def to_payload(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "state": self.state,
            "pgid": self.pgid,
            "tpgid": self.tpgid,
            "tty": self.tty,
            "started_at": self.started_at,
            "command": self.command,
        }


@dataclass(frozen=True, slots=True)
class GitWorkspaceStatus:
    branch: str | None
    dirty_count: int | None
    modified_lines: tuple[str, ...] = ()
    recent_commits: tuple[str, ...] = ()
    worktree: str | None = None
