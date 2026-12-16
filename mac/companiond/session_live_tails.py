"""Live session event envelopes, transcript/terminal tail readers, and managed live stream."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, cast

import sse_stream as _sse_stream

_EMPTY_MAP: Mapping[str, object] = {}


def _clean_broker_bytes(chunk: bytes) -> str:
    return chunk.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def _clean_script_bytes(chunk: bytes) -> str:
    return (
        chunk.decode("utf-8", errors="replace")
        .replace("^D\x08\x08", "")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


class _SubscriptionLike(Protocol):
    def get(self, *, timeout: float = ...) -> Mapping[str, object] | None: ...
    def close(self) -> None: ...


class _EventHubLike(Protocol):
    def subscribe_many(self, topics: Sequence[str]) -> _SubscriptionLike: ...


class _WatcherLike(Protocol):
    def watch(self, path: Path, topic: str) -> _WatchHandleLike: ...


class _WatchHandleLike(Protocol):
    def close(self) -> None: ...


class _IngestorLike(Protocol):
    def generation_for_open_source(
        self,
        session_key: str,
        provider: str,
        native_id: str,
        path: Path,
        dev_ino: tuple[int, int],
        size: int,
    ) -> int | None: ...


class _ManagedStoreLike(Protocol):
    def get(self, session_id: str) -> Mapping[str, object] | None: ...


@dataclass(frozen=True, slots=True)
class LiveEventsDeps:
    runtime_contract_version: str
    supported_transcript_providers: frozenset[str]
    broker_global_topic: str
    sse_max_event_bytes: int
    sse_transcript_max_event_bytes: int
    sse_session_live_payload_max_bytes: int
    sse_terminal_chunk_bytes: int
    session_live_terminal_first_pass_bytes: int
    pty_broker: object
    session_event_hub: _EventHubLike | None
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    ensure_managed_store: Callable[[], _ManagedStoreLike | None]
    ensure_session_log_ingestor: Callable[[], _IngestorLike | None]
    ensure_session_file_watcher: Callable[[], _WatcherLike | None]
    ensure_broker_output_listener: Callable[[], object]
    session_transcript_handle: Callable[[Path], BinaryIO]
    bounded_transcript_stream_start: Callable[..., int]
    normalize_codex_ndjson: Callable[..., str]
    claude_native_session_id: Callable[[str], str]
    agent_registry_resolve_native_alias: Callable[[str, str], str]
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    terminal_capture_for_tty: Callable[[str | None, str | None], Path | None]
    terminal_capture_from_metadata: Callable[[Mapping[str, object]], Path | None]
    is_terminal_capture_path: Callable[[Path], bool]
    session_live_broker_raw_tail: Callable[[str, int], tuple[bytes, int, int, bool, int, float | None] | None]
    terminal_whole_line_start: Callable[[bytes, int], tuple[bytes, int]]
    bounded_terminal_stream_chunk: Callable[..., tuple[bytes, dict[str, object]]]
    managed_session_runtime_truth: Callable[[str], Mapping[str, object] | None]
    managed_transcript_ndjson: Callable[..., tuple[bytes, int, int]]
    session_runtime_truth_stream_payload: Callable[[Mapping[str, object]], dict[str, object]]
    session_runtime_truth_stream_digest: Callable[[Mapping[str, object]], str]
    session_runtime_truth_semantic_digest: Callable[[Mapping[str, object]], str]
    drain_session_btw_live_events: Callable[..., bool]
    session_live_control_receipts_since: Callable[..., list[dict[str, object]]]
    acquire_shared_truth_worker: Callable[[object, str, str | None], tuple[Mapping[str, object], object]]
    release_shared_truth_worker: Callable[[object], None]
    session_event_identity_keys: Callable[[object, str], set[str]]
    publish_session_event: Callable[[str, Mapping[str, object]], None]
    session_live_event_wait_timeout: Callable[[int], float]
    session_live_truth_events: Callable[
        [Mapping[str, object], Mapping[str, object]], list[tuple[str, dict[str, object], str]]
    ]
    session_live_pending_input: Callable[[Mapping[str, object]], dict[str, object] | None]
    session_live_pending_approval: Callable[[str, str], dict[str, object] | None]
    terminal_display_lines: Callable[[str, Mapping[str, object]], tuple[str, list[str]]]
    omp_session_file_path: Callable[[str], str]
    omp_session_file_turn_key: Callable[[str], tuple[object, ...] | None]
    send_unsupported_provider: Callable[..., None]
    sse_write_json_event: Callable[..., bool]
    resolve_session_transcript_path: Callable[[object, str, str, str], Path | None]
    lookup_terminal_tty: Callable[[object, str], str | None]
    lookup_claude_project: Callable[[object, str], str | None]
    broker_session_for: Callable[[object, str], tuple[str, object] | None]
    expected_source_revision_for_request: Callable[[object, Mapping[str, Sequence[str]]], str | None]
    turn_truth_for_session: Callable[[object, str, str], dict[str, object]]
    stream_authorization_is_current: Callable[[object], bool]
    send_error: Callable[[object, int, str], None]
    log_message: Callable[..., None]
    time_now: Callable[[], float]
    sleep: Callable[[float], None]
    shutdown_event: threading.Event | None = None


def _is_shutdown(deps: LiveEventsDeps) -> bool:
    return deps.shutdown_event is not None and deps.shutdown_event.is_set()


def live_event_envelope(
    deps: LiveEventsDeps,
    *,
    event_seq: int,
    event_type: str,
    session_id: str,
    provider: str,
    native_id: str,
    payload: Mapping[str, object],
    truth: Mapping[str, object] | None = None,
    source: str = "session-live-events",
    terminal_offset: int | None = None,
    transcript_offset: int | None = None,
    log_generation: object = None,
) -> dict[str, object]:  # allow-wire-dict
    t = truth or _EMPTY_MAP
    runtime: Mapping[str, object] = (
        cast(Mapping[str, object], t["runtime"]) if isinstance(t.get("runtime"), Mapping) else _EMPTY_MAP
    )
    process: Mapping[str, object] = (
        cast(Mapping[str, object], t["process"]) if isinstance(t.get("process"), Mapping) else _EMPTY_MAP
    )
    terminal: Mapping[str, object] = (
        cast(Mapping[str, object], t["terminal"]) if isinstance(t.get("terminal"), Mapping) else _EMPTY_MAP
    )
    v2: Mapping[str, object] = (
        cast(Mapping[str, object], terminal["v2"]) if isinstance(terminal.get("v2"), Mapping) else _EMPTY_MAP
    )
    stream: Mapping[str, object] = (
        cast(Mapping[str, object], terminal["stream"])
        if isinstance(terminal.get("stream"), Mapping)
        else _EMPTY_MAP
    )
    now = deps.time_now()
    return {
        "schema_version": 1,
        "event_seq": event_seq,
        "event_type": event_type,
        "observed_at": now,
        "emitted_at": deps.time_now(),
        "source": source,
        "session_id": session_id,
        "provider": provider,
        "native_id": native_id,
        "broker_id": v2.get("broker_id") or stream.get("broker_id") or process.get("broker_id"),
        "pid": process.get("pid"),
        "tty": process.get("terminal_tty") or v2.get("tty") or stream.get("tty"),
        "terminal_generation": v2.get("generation"),
        "terminal_offset": terminal_offset,
        "transcript_offset": transcript_offset,
        "log_generation": log_generation,
        "runtime_version": deps.runtime_contract_version,
        "source_revision": runtime.get("source_revision") or runtime.get("app_source_revision"),
        "payload": payload,
    }


def live_transcript_tail(
    deps: LiveEventsDeps,
    handler: object,
    provider: str,
    native_id: str,
    raw_session: str,
    since: int,
) -> dict[str, object] | None:  # allow-wire-dict
    path = deps.resolve_session_transcript_path(handler, provider, native_id, raw_session)
    if path is None:
        return None
    try:
        handle = deps.session_transcript_handle(path)
    except OSError:
        return None
    with handle:
        try:
            st = os.fstat(handle.fileno())
        except OSError:
            return None
        size = max(0, int(st.st_size))
        session_key = deps.qualified_session_id(provider, native_id)
        ingestor = deps.ensure_session_log_ingestor()
        log_generation = (
            ingestor.generation_for_open_source(
                session_key, provider, native_id, path, (int(st.st_dev), int(st.st_ino)), size,
            )
            if ingestor is not None
            else None
        )
        since_val = max(0, int(since or 0))
        if since_val > size:
            return {
                "next_since": 0, "total_bytes": size, "ndjson": "", "reset": True,
                "log_generation": log_generation,
            }
        start = deps.bounded_transcript_stream_start(since=since_val, size=size)
        if start >= size:
            return None
        read_cap = max(16 * 1024, deps.sse_transcript_max_event_bytes // 2 - 8 * 1024)
        try:
            _ = handle.seek(start)
            data = handle.read(min(size - start, read_cap))
            idx = data.rfind(b"\n")
            if idx < 0 and len(data) >= read_cap:
                scan_pos = start + len(data)
                line_end: int | None = None
                while scan_pos < size:
                    _ = handle.seek(scan_pos)
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    nl = chunk.find(b"\n")
                    if nl >= 0:
                        line_end = scan_pos + nl
                        break
                    scan_pos += len(chunk)
                if line_end is None:
                    return None
                return {
                    "next_since": line_end + 1,
                    "total_bytes": size,
                    "ndjson": "",
                    "reset": start != since_val,
                    "log_generation": log_generation,
                    "skipped_oversized_bytes": line_end + 1 - start,
                    "oversized": {
                        "start": start, "end": line_end + 1, "bytes": line_end + 1 - start,
                    },
                }
        except OSError:
            return None
        if idx < 0:
            return None
        complete = data[: idx + 1]
        if not complete:
            return None
        ndjson = (
            deps.normalize_codex_ndjson(complete, native_id, include_event_fallback=False)
            if provider == "codex"
            else complete.decode("utf-8", errors="replace")
        )
        return {
            "next_since": start + len(complete), "total_bytes": size, "ndjson": ndjson,
            "reset": start != since_val, "log_generation": log_generation,
        }


def live_terminal_capture_path(
    deps: LiveEventsDeps, handler: object, provider: str, native_id: str, raw_session: str,
) -> Path | None:
    if provider == "claude":
        session_id = deps.claude_native_session_id(raw_session)
        if not session_id:
            return None
        tty = deps.lookup_terminal_tty(handler, session_id)
        project = deps.lookup_claude_project(handler, session_id)
        return deps.terminal_capture_for_tty(tty, project)
    if provider == "codex":
        reg_native = deps.agent_registry_resolve_native_alias("codex", native_id)
        reg = deps.agent_registry_get("codex", reg_native) or {}
        try:
            parsed = cast(object, json.loads(str(reg.get("metadata_json") or "{}")))
            metadata: Mapping[str, object] = (
                cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
            )
        except Exception:  # allow-swallow: malformed metadata_json falls back to empty metadata
            metadata = {}
        return deps.terminal_capture_from_metadata(metadata)
    return None


def live_terminal_tail(
    deps: LiveEventsDeps,
    handler: object,
    raw_session: str,
    since: int,
    *,
    broker_hint: object = None,
    first_pass: bool = False,
    capture_path_fn: Callable[[str, str, str], Path | None] | None = None,
) -> dict[str, object] | None:  # allow-wire-dict
    provider, native_id = deps.parse_agent_session_ref(raw_session)
    since_val = max(0, int(since or 0))
    broker_found: tuple[str, object] | None
    if broker_hint is not None:
        broker_found = cast(tuple[str, object], broker_hint) if broker_hint else None
    else:
        try:
            broker_found = deps.broker_session_for(handler, raw_session)
        except Exception as exc:
            broker_found = None
            deps.log_message(
                handler, "session-live terminal broker lookup failed for %s: %s",
                raw_session, str(exc)[:200],
            )
    if broker_found and deps.pty_broker:
        broker_id, _ = broker_found
        try:
            tail = deps.session_live_broker_raw_tail(broker_id, since_val)
        except Exception as exc:
            deps.log_message(
                handler, "session-live broker tail failed for %s: %s", raw_session, str(exc)[:200],
            )
            tail = None
        if tail is None:
            return None
        data, _, total_bytes, reset, gap_bytes, feed_at = tail
        if reset:
            return {
                "next_since": 0, "total_bytes": total_bytes, "text": "", "reset": True,
                "backend": "pty_broker", "broker_id": broker_id,
            }
        base = since_val + gap_bytes
        moved_up = first_pass and total_bytes - base > deps.session_live_terminal_first_pass_bytes
        if moved_up:
            requested = total_bytes - deps.session_live_terminal_first_pass_bytes
            try:
                tail = deps.session_live_broker_raw_tail(broker_id, requested)
            except Exception as exc:
                deps.log_message(
                    handler, "session-live broker tail failed for %s: %s", raw_session, str(exc)[:200],
                )
                tail = None
            if tail is None or tail[3]:
                return None
            data, _, total_bytes, _, gap_bytes, feed_at = tail
            data, base = deps.terminal_whole_line_start(data, requested + gap_bytes)
            gap_bytes = 0
        if not data:
            return None
        send_data, payload = deps.bounded_terminal_stream_chunk(
            data, last_offset=base, total_bytes=total_bytes,
            clean_text=_clean_broker_bytes,
            max_event_bytes=deps.sse_session_live_payload_max_bytes,
        )
        if not send_data:
            return None
        payload["backend"] = "pty_broker"
        payload["broker_id"] = broker_id
        payload["raw_byte_count"] = len(send_data)
        combined_gap = gap_bytes + _int_or(payload.get("gap_bytes"))
        if combined_gap > 0:
            payload["gap_bytes"] = combined_gap
        if moved_up:
            payload["reset"] = True
        if feed_at is not None:
            payload["feed_at"] = feed_at
        return payload

    log_path = (
        capture_path_fn(provider, native_id, raw_session)
        if capture_path_fn is not None
        else live_terminal_capture_path(deps, handler, provider, native_id, raw_session)
    )
    if log_path is None or not deps.is_terminal_capture_path(log_path) or not log_path.exists():
        return None
    try:
        st = log_path.stat()
    except OSError:
        return None
    size = max(0, int(st.st_size))
    if since_val > size:
        return {
            "next_since": 0, "total_bytes": size, "text": "", "reset": True,
            "backend": "script_capture",
        }
    if since_val >= size:
        return None
    moved_up = first_pass and size - since_val > deps.session_live_terminal_first_pass_bytes
    start = size - deps.session_live_terminal_first_pass_bytes if moved_up else since_val
    try:
        with open(log_path, "rb") as f:
            _ = f.seek(start)
            data = f.read(min(size - start, deps.sse_terminal_chunk_bytes))
    except OSError:
        return None
    if moved_up:
        data, start = deps.terminal_whole_line_start(data, start)
    if not data:
        return None
    send_data, payload = deps.bounded_terminal_stream_chunk(
        data, last_offset=start, total_bytes=size,
        clean_text=_clean_script_bytes,
        max_event_bytes=deps.sse_session_live_payload_max_bytes,
    )
    if not send_data:
        return None
    payload["backend"] = "script_capture"
    payload["raw_byte_count"] = len(send_data)
    if moved_up:
        payload["reset"] = True
    return payload


def handle_managed_session_live_events(
    deps: LiveEventsDeps,
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    session_id: str,
    provider: str,
    native_id: str,
) -> None:
    transcript_offset = max(0, _int_or((q.get("since_transcript") or ("0",))[0]))
    receipt_seq = max(0, _int_or((q.get("client_event_seq") or ("0",))[0]))
    send_transcript_entries = (q.get("transcript_entries") or ("1",))[0] != "0"
    coalesce_control_proof = (q.get("coalesce_control_proof") or ("0",))[0] in {"1", "true"}
    _sse_stream.begin_sse_response(cast(_sse_stream.SseHeaderTarget, handler))
    wfile = cast(object, getattr(handler, "wfile"))
    event_seq = 0
    last_keepalive = deps.time_now()
    last_truth_hash = ""
    last_semantic_truth_digest = ""
    last_truth_emit_at = 0.0
    last_receipt_check = 0.0
    managed_btw_watch_state: MutableMapping[str, object] = {}
    deadline = deps.time_now() + 600.0
    subscription = (
        deps.session_event_hub.subscribe_many([f"log:{session_id}", f"btw:{session_id}"])
        if deps.session_event_hub is not None
        else None
    )

    def emit(event_type: str, payload: Mapping[str, object], *, source: str) -> bool:
        nonlocal event_seq, last_keepalive
        event_seq += 1
        envelope = live_event_envelope(
            deps, event_seq=event_seq, event_type=event_type, session_id=session_id,
            provider=provider, native_id=native_id, payload=payload,
            truth=deps.managed_session_runtime_truth(session_id), source=source,
            terminal_offset=0, transcript_offset=transcript_offset, log_generation=None,
        )
        ok = deps.sse_write_json_event(
            wfile, event_type, envelope,
            max_bytes=(
                deps.sse_transcript_max_event_bytes
                if event_type == "transcript_entries"
                else deps.sse_max_event_bytes
            ),
        )
        if ok:
            last_keepalive = deps.time_now()
        return ok

    try:
        if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
            return
        if not emit("hello", {
            "session_id": session_id, "since_terminal": 0, "since_transcript": transcript_offset,
            "client_event_seq": receipt_seq, "stream": "session-live-events", "terminal_backed": False,
        }, source="managed-provider-sessions"):
            return
        while deps.time_now() < deadline:
            if _is_shutdown(deps) or not deps.stream_authorization_is_current(handler):
                return
            now_ts = deps.time_now()
            truth = deps.managed_session_runtime_truth(session_id)
            if truth is None:
                _ = emit("error", {
                    "reason": "managed_session_missing",
                    "message": "Managed session binding is unavailable.",
                }, source="managed-provider-sessions")
                return
            slim_truth = deps.session_runtime_truth_stream_payload(truth)
            digest = deps.session_runtime_truth_stream_digest(truth)
            if digest != last_truth_hash:
                should_emit = True
                sem_digest = ""
                if coalesce_control_proof:
                    sem_digest = deps.session_runtime_truth_semantic_digest(slim_truth)
                    should_emit = (
                        sem_digest != last_semantic_truth_digest
                        or last_truth_emit_at == 0.0
                        or now_ts - last_truth_emit_at >= 2.0
                    )
                if should_emit:
                    last_truth_hash = digest
                    if coalesce_control_proof:
                        last_semantic_truth_digest = sem_digest
                        last_truth_emit_at = now_ts
                    if not emit("truth", slim_truth, source="session-runtime-truth"):
                        return
            if send_transcript_entries:
                data, next_since, total = deps.managed_transcript_ndjson(
                    session_id, since=transcript_offset,
                )
                if data:
                    transcript_offset = next_since
                    if not emit("transcript_entries", {
                        "next_since": next_since, "total_bytes": total,
                        "ndjson": data.decode("utf-8", errors="replace"),
                        "offset_unit": "normalized_event_sequence",
                    }, source="managed-provider-events"):
                        return
                    continue
            now = deps.time_now()
            if not deps.drain_session_btw_live_events(
                handler=handler, provider=provider, native_id=native_id, session_id=session_id,
                state=managed_btw_watch_state, emit_fn=emit, force=True,
            ):
                return
            if now - last_receipt_check >= 2.0:
                last_receipt_check = now
                for receipt_event in deps.session_live_control_receipts_since(
                    session_id, receipt_seq, identity_keys={session_id},
                ):
                    receipt_seq = max(receipt_seq, _int_or(receipt_event.get("receipt_seq")))
                    if not emit("control_receipt", receipt_event, source="control-receipts"):
                        return
            if subscription is not None:
                wait_s = min(5.0, max(0.25, 20.0 - (deps.time_now() - last_keepalive)))
                _ = subscription.get(timeout=wait_s)
            else:
                deps.sleep(0.25)
            if _is_shutdown(deps):
                return
            if deps.time_now() - last_keepalive >= 20.0:
                if not deps.sse_write_json_event(wfile, "keepalive", {}):
                    return
                last_keepalive = deps.time_now()
        _ = emit("done", {}, source="managed-provider-sessions")
    except (BrokenPipeError, ConnectionResetError, OSError):
        return
    finally:
        if subscription is not None:
            subscription.close()
