"""Typed /turn-state-stream SSE handlers for Claude and managed providers."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

type _Query = Mapping[str, Sequence[str]]

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)


class _WriterLike(Protocol):
    def write(self, data: bytes) -> object: ...
    def flush(self) -> None: ...


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float) -> object | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe(self, topic: str) -> _SubscriptionLike: ...


@dataclass(frozen=True, slots=True)
class TurnStateStreamDeps:
    send_error: Callable[[int, str], None]
    get_wfile: Callable[[], _WriterLike]
    begin_sse_response: Callable[[object], None]
    stream_authorization_is_current: Callable[[], bool]
    handle_managed_turn_state_stream: Callable[[str, str], None]
    lookup_claude_uuid: Callable[[str], str]
    wait_for_session_ready: Callable[..., str]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    claude_native_session_id: Callable[[str], str]
    qualified_session_id: Callable[[str, str], str]
    safe_agent_native_id: Callable[[str], bool]
    resolve_alias: Callable[[str, str], str]
    turn_state_path: Callable[[str, str], Path]
    managed_turn_state_payload: Callable[[str, str], Mapping[str, object] | None]
    session_event_hub: _EventHubLike | None
    time_fn: Callable[[], float]
    sleep_fn: Callable[[float], None]
    shutdown_event: threading.Event | None = None


def _is_shutdown(deps: TurnStateStreamDeps) -> bool:
    return deps.shutdown_event is not None and deps.shutdown_event.is_set()


def _run_turn_state_sse_loop(
    handler: object,
    *,
    topic: str,
    read_payload: Callable[[], bytes | None],
    deps: TurnStateStreamDeps,
) -> None:
    deps.begin_sse_response(handler)
    wfile = deps.get_wfile()
    last_payload: bytes | None = None
    last_keepalive = deps.time_fn()
    deadline = deps.time_fn() + 600.0

    try:
        if _is_shutdown(deps):
            return
        initial = read_payload()
        if initial:
            _ = wfile.write(b"event: state\ndata: " + initial + b"\n\n")
            wfile.flush()
            last_payload = initial
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    except Exception:  # allow-swallow: initial state read failure does not abort stream
        pass

    turn_wakes = (
        deps.session_event_hub.subscribe(topic) if deps.session_event_hub is not None else None
    )
    try:
        while deps.time_fn() < deadline:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current():
                return
            if turn_wakes is not None:
                wake = turn_wakes.get(timeout=1.0)
                while wake is not None:
                    wake = turn_wakes.get(timeout=0)
            else:
                deps.sleep_fn(0.25)
            if _is_shutdown(deps):
                return
            try:
                payload = read_payload()
                if payload and payload != last_payload:
                    _ = wfile.write(b"event: state\ndata: " + payload + b"\n\n")
                    wfile.flush()
                    last_payload = payload
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            except Exception:  # allow-swallow: transient file read error skips tick
                pass

            if deps.time_fn() - last_keepalive >= 20.0:
                try:
                    _ = wfile.write(b"event: keepalive\ndata: {}\n\n")
                    wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                last_keepalive = deps.time_fn()

        with suppress(Exception):
            _ = wfile.write(b"event: done\ndata: {}\n\n")
            wfile.flush()
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    finally:
        if turn_wakes is not None:
            turn_wakes.close()


def handle_turn_state_stream(
    handler: object, q: _Query, *, deps: TurnStateStreamDeps
) -> None:
    raw_vals = q.get("session", [""])
    raw_session = raw_vals[0] if raw_vals else ""
    provider, session_id = deps.parse_agent_session_ref(raw_session)
    if not session_id:
        deps.send_error(400, "session required")
        return
    if provider in {"codex", "omp"}:
        deps.handle_managed_turn_state_stream(provider, session_id)
        return
    session_id = deps.claude_native_session_id(raw_session)
    if not session_id:
        deps.send_error(400, "session required")
        return

    claude_uuid = deps.lookup_claude_uuid(session_id)
    if not claude_uuid:
        claude_uuid = deps.wait_for_session_ready(session_id, timeout_s=8.0)
    if not claude_uuid:
        deps.send_error(404, "no claude_uuid for session")
        return
    if not _UUID_RE.match(claude_uuid):
        deps.send_error(500, "invalid claude_uuid in registry row")
        return

    state_path = deps.turn_state_path("claude", claude_uuid)

    def read_claude_payload() -> bytes | None:
        if not state_path.is_file():
            return None
        raw = state_path.read_bytes()
        with suppress(Exception):
            decoded = cast(object, json.loads(raw.decode("utf-8", errors="replace")))
            if isinstance(decoded, dict):
                obj = cast(dict[str, object], decoded)
                obj["session_id"] = deps.qualified_session_id("claude", session_id)
                obj["provider"] = "claude"
                obj["native_id"] = session_id
                return json.dumps(obj).encode()
        return raw

    _run_turn_state_sse_loop(
        handler, topic=f"turn:claude:{claude_uuid}", read_payload=read_claude_payload, deps=deps
    )


def handle_managed_turn_state_stream(
    handler: object, provider: str, native_id: str, *, deps: TurnStateStreamDeps
) -> None:
    if provider not in {"codex", "omp"} or not deps.safe_agent_native_id(native_id):
        deps.send_error(400, "bad managed provider session id")
        return
    native_id = deps.resolve_alias(provider, native_id)
    if not deps.safe_agent_native_id(native_id):
        deps.send_error(400, "bad managed provider session id")
        return

    def read_managed_payload() -> bytes | None:
        obj = deps.managed_turn_state_payload(provider, native_id)
        if not obj:
            return None
        return json.dumps(obj, sort_keys=True).encode()

    _run_turn_state_sse_loop(
        handler, topic=f"turn:{provider}:{native_id}", read_payload=read_managed_payload, deps=deps
    )
