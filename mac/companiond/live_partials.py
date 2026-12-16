"""Ephemeral in-memory live partial text streaming hub and OMP live tailer.

Serves both Option 1 (Managed Claude Agent SDK / Codex App-Server) and
Option 2 (Interactive OMP via omp_ask_extension.mjs) over /session-events-v2
without writing token deltas into SQLite or advancing durable event seqs.
"""
from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping

_SAFE_NATIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_MAX_PARTIAL_CHARS = 256 * 1024
_MAX_DELTA_CHARS = 32 * 1024
_MAX_LINE_BYTES = 128 * 1024
_DEFAULT_TTL_SECONDS = 60.0


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class _PartialBlock:
    stream_key: str
    block_index: int
    role: str
    text: str
    partial_seq: int
    updated_at: float
    ts: str
    created_order: int


class LivePartialHub:
    """Thread-safe in-memory store for active in-flight partial_text blocks."""

    def __init__(self, *, ttl_seconds: float = _DEFAULT_TTL_SECONDS) -> None:
        self._ttl_seconds = max(5.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._order_counter = 0
        # session_key -> {(stream_key, block_index): _PartialBlock}
        self._sessions: dict[str, dict[tuple[str, int], _PartialBlock]] = {}

    def _prune_locked(self, session_key: str, now: float) -> dict[tuple[str, int], _PartialBlock]:
        blocks = self._sessions.get(session_key)
        if not blocks:
            return {}
        expired = [
            key
            for key, blk in blocks.items()
            if (now - blk.updated_at) > self._ttl_seconds
        ]
        for key in expired:
            blocks.pop(key, None)
        if not blocks:
            self._sessions.pop(session_key, None)
            return {}
        return blocks

    def record_delta(
        self,
        session_key: str,
        *,
        stream_key: str,
        block_index: int,
        delta: str,
        role: str = "assistant",
        ts: str | None = None,
    ) -> dict[str, object] | None:
        if not session_key or not stream_key or not isinstance(delta, str) or not delta:
            return None
        if not isinstance(block_index, int) or isinstance(block_index, bool) or block_index < 0:
            block_index = 0
        role_text = str(role or "assistant").strip() or "assistant"
        delta_text = delta[:_MAX_DELTA_CHARS]
        now = time.monotonic()
        ts_text = str(ts).strip() if isinstance(ts, str) and ts.strip() else _iso_utc_now()

        with self._lock:
            self._prune_locked(session_key, now)
            blocks = self._sessions.setdefault(session_key, {})
            key = (stream_key, block_index)
            blk = blocks.get(key)
            if blk is None:
                self._order_counter += 1
                bounded_delta = delta_text[:_MAX_PARTIAL_CHARS]
                blk = _PartialBlock(
                    stream_key=stream_key,
                    block_index=block_index,
                    role=role_text,
                    text=bounded_delta,
                    partial_seq=1,
                    updated_at=now,
                    ts=ts_text,
                    created_order=self._order_counter,
                )
                blocks[key] = blk
                emit_text = bounded_delta
            else:
                remaining = _MAX_PARTIAL_CHARS - len(blk.text)
                if remaining <= 0:
                    blk.updated_at = now
                    return None
                emit_text = delta_text[:remaining]
                blk.text += emit_text
                blk.partial_seq += 1
                blk.updated_at = now
                blk.ts = ts_text
            return {
                "stream_key": blk.stream_key,
                "block_index": blk.block_index,
                "role": blk.role,
                "text": emit_text,
                "replace": False,
                "partial_seq": blk.partial_seq,
                "ts": blk.ts,
            }

    def record_end(
        self,
        session_key: str,
        *,
        stream_key: str,
        block_index: int | None = None,
        reason: str = "aborted",
        always_emit: bool = False,
    ) -> dict[str, object] | None:
        if not session_key or not stream_key:
            return None
        reason_text = str(reason or "aborted").strip() or "aborted"
        removed = 0
        with self._lock:
            blocks = self._sessions.get(session_key)
            if blocks:
                if block_index is not None:
                    if blocks.pop((stream_key, block_index), None) is not None:
                        removed = 1
                else:
                    matching = [k for k in blocks if k[0] == stream_key]
                    for k in matching:
                        blocks.pop(k, None)
                    removed = len(matching)
                if not blocks:
                    self._sessions.pop(session_key, None)
        if removed == 0 and not always_emit:
            return None
        return {
            "stream_key": stream_key,
            "block_index": block_index,
            "reason": reason_text,
        }

    def clear_settled(
        self,
        session_key: str,
        *,
        stream_key: str | None = None,
        source_uuid: str | None = None,
        block_index: int | None = None,
    ) -> int:
        if not session_key:
            return 0
        keys_to_clear = {
            k for k in (stream_key, source_uuid) if isinstance(k, str) and k.strip()
        }
        if not keys_to_clear:
            return 0
        removed = 0
        with self._lock:
            blocks = self._sessions.get(session_key)
            if not blocks:
                return 0
            for candidate in keys_to_clear:
                if block_index is not None:
                    if blocks.pop((candidate, block_index), None) is not None:
                        removed += 1
                else:
                    matching = [k for k in blocks if k[0] == candidate]
                    for k in matching:
                        blocks.pop(k, None)
                    removed += len(matching)
            if not blocks:
                self._sessions.pop(session_key, None)
        return removed

    def clear_session(
        self,
        session_key: str,
        *,
        emit_ends: bool = False,
        reason: str = "shutdown",
    ) -> list[dict[str, object]]:
        if not session_key:
            return []
        reason_text = str(reason or "shutdown").strip() or "shutdown"
        with self._lock:
            blocks = self._sessions.pop(session_key, None) or {}
        if not emit_ends or not blocks:
            return []
        seen_keys: list[str] = []
        for blk in sorted(blocks.values(), key=lambda item: item.created_order):
            if blk.stream_key not in seen_keys:
                seen_keys.append(blk.stream_key)
        return [
            {
                "stream_key": sk,
                "block_index": None,
                "reason": reason_text,
            }
            for sk in seen_keys
        ]

    def has_active(self, session_key: str) -> bool:
        if not session_key:
            return False
        now = time.monotonic()
        with self._lock:
            return bool(self._prune_locked(session_key, now))

    def snapshot_frames(self, session_key: str) -> list[dict[str, object]]:
        if not session_key:
            return []
        now = time.monotonic()
        with self._lock:
            blocks = self._prune_locked(session_key, now)
            ordered = sorted(
                blocks.values(),
                key=lambda item: (item.created_order, item.block_index),
            )
            return [
                {
                    "stream_key": blk.stream_key,
                    "block_index": blk.block_index,
                    "role": blk.role,
                    "text": blk.text,
                    "replace": True,
                    "partial_seq": blk.partial_seq,
                    "ts": blk.ts,
                }
                for blk in ordered
            ]


@dataclass
class _OmpWatchedFile:
    session_key: str
    native_id: str
    path: Path
    watch_handle: Any
    inode: int | None = None
    offset: int = 0
    leftover: bytes = b""
    last_touched: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)


class OmpLivePartialTailer:
    """Demand-only kqueue FileWatcher tailer for ~/.claude/companion/omp-live/<id>.jsonl."""

    def __init__(
        self,
        *,
        live_dir: Path,
        partials: LivePartialHub,
        hub: Any,
        file_watcher: Any,
        publish_event: Callable[[str, str, dict[str, object]], None],
    ) -> None:
        self._live_dir = Path(live_dir)
        self._partials = partials
        self._hub = hub
        self._file_watcher = file_watcher
        self._publish_event = publish_event
        self._lock = threading.Lock()
        self._watched: dict[str, _OmpWatchedFile] = {}
        self._dir_watch_handle: Any = None
        self._hub_sub: Any = None
        self._thread: threading.Thread | None = None
        self._closed = False
        self._topic = "omp_live:internal"

    def _ensure_runner_locked(self) -> None:
        if self._closed or self._thread is not None:
            return
        with suppress(OSError):
            self._live_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self._hub is not None:
            self._hub_sub = self._hub.subscribe(self._topic)
        if self._file_watcher is not None:
            with suppress(Exception):
                self._dir_watch_handle = self._file_watcher.watch(self._live_dir, self._topic)
        self._thread = threading.Thread(
            target=self._run,
            name="pairling-omp-live-partials",
            daemon=True,
        )
        self._thread.start()

    def ensure_watched(self, session_key: str, native_id: str) -> None:
        if self._closed or not session_key or not _SAFE_NATIVE_ID_RE.fullmatch(native_id or ""):
            return
        path = self._live_dir / f"{native_id}.jsonl"
        now = time.monotonic()
        with self._lock:
            existing = self._watched.get(session_key)
            if existing is not None:
                existing.last_touched = now
                return
            self._ensure_runner_locked()
            handle = None
            if self._file_watcher is not None:
                with suppress(Exception):
                    handle = self._file_watcher.watch(path, self._topic)
            entry = _OmpWatchedFile(
                session_key=session_key,
                native_id=native_id,
                path=path,
                watch_handle=handle,
                last_touched=now,
            )
            self._watched[session_key] = entry
        # Drain any already-written deltas synchronously on connect so snapshot_frames() is fresh.
        self.drain_session(session_key)

    def drain_session(self, session_key: str) -> int:
        with self._lock:
            entry = self._watched.get(session_key)
        if entry is None:
            return 0
        return self._drain_entry(entry)

    def _drain_entry(self, entry: _OmpWatchedFile) -> int:
        with entry.lock:
            return self._drain_entry_locked(entry)

    def _drain_entry_locked(self, entry: _OmpWatchedFile) -> int:
        try:
            st = os.stat(entry.path)
        except OSError:
            entry.inode = None
            entry.offset = 0
            entry.leftover = b""
            return 0

        if entry.inode != st.st_ino or st.st_size < entry.offset:
            entry.inode = st.st_ino
            entry.offset = 0
            entry.leftover = b""
        if st.st_size == entry.offset:
            return 0

        emitted = 0
        try:
            with open(entry.path, "rb") as fh:
                fh.seek(entry.offset)
                chunk = fh.read(_MAX_LINE_BYTES * 4)
                entry.offset = fh.tell()
        except OSError:
            return 0
        if not chunk:
            return 0

        buf = entry.leftover + chunk
        lines = buf.split(b"\n")
        if buf.endswith(b"\n"):
            entry.leftover = b""
            complete_lines = lines[:-1]
        else:
            tail = lines[-1]
            entry.leftover = tail if len(tail) <= _MAX_LINE_BYTES else b""
            complete_lines = lines[:-1]

        for raw_line in complete_lines:
            if not raw_line or len(raw_line) > _MAX_LINE_BYTES:
                continue
            try:
                obj = json.loads(raw_line.decode("utf-8", errors="replace"))
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(obj, Mapping):
                continue
            emitted += self._handle_record(entry.session_key, obj)
        return emitted

    def _handle_record(self, session_key: str, obj: Mapping[str, Any]) -> int:
        ev_type = str(obj.get("type") or "").strip().lower()
        stream_key = str(obj.get("stream_key") or "").strip()
        if not stream_key:
            return 0
        if ev_type == "partial_text":
            delta = obj.get("delta")
            if not isinstance(delta, str) or not delta:
                delta = obj.get("text")
            if not isinstance(delta, str) or not delta:
                return 0
            raw_idx = obj.get("block_index")
            block_index = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else 0
            role = str(obj.get("role") or "assistant").strip() or "assistant"
            ts_val = obj.get("ts")
            ts_str = ts_val if isinstance(ts_val, str) and ts_val.strip() else None
            payload = self._partials.record_delta(
                session_key,
                stream_key=stream_key,
                block_index=block_index,
                delta=delta,
                role=role,
                ts=ts_str,
            )
            if payload is not None:
                self._publish_event(session_key, "partial_text", payload)
                return 1
            return 0
        if ev_type == "partial_end":
            raw_idx = obj.get("block_index")
            block_index = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else None
            reason = str(obj.get("reason") or obj.get("stop_reason") or "aborted").strip() or "aborted"
            payload = self._partials.record_end(
                session_key,
                stream_key=stream_key,
                block_index=block_index,
                reason=reason,
            )
            if payload is not None:
                self._publish_event(session_key, "partial_end", payload)
                return 1
            return 0
        return 0

    def _prune_idle_watches(self) -> None:
        if self._hub is None:
            return
        now = time.monotonic()
        stale: list[_OmpWatchedFile] = []
        with self._lock:
            for sk, entry in list(self._watched.items()):
                # Keep alive for at least 15s after connect (covers reconnect handoff),
                # then drop once zero log subscribers remain.
                if (now - entry.last_touched) < 15.0:
                    continue
                if self._hub.subscriber_count(f"log:{sk}") > 0:
                    entry.last_touched = now
                    continue
                stale.append(self._watched.pop(sk))
        for entry in stale:
            if entry.watch_handle is not None:
                with suppress(Exception):
                    entry.watch_handle.close()

    def _run(self) -> None:
        last_prune = time.monotonic()
        while not self._closed:
            sub = self._hub_sub
            if sub is not None:
                _ = sub.get(timeout=1.0)
                while not self._closed and sub.get(timeout=0) is not None:
                    pass
            else:
                time.sleep(0.25)
            if self._closed:
                break
            with self._lock:
                entries = list(self._watched.values())
            for entry in entries:
                with suppress(Exception):
                    self._drain_entry(entry)
            now = time.monotonic()
            if (now - last_prune) >= 10.0:
                last_prune = now
                with suppress(Exception):
                    self._prune_idle_watches()

    def close(self) -> None:
        self._closed = True
        if self._hub is not None:
            with suppress(Exception):
                self._hub.publish(self._topic, {"type": "close"})
        with self._lock:
            entries = list(self._watched.values())
            self._watched.clear()
            dir_handle = self._dir_watch_handle
            self._dir_watch_handle = None
            sub = self._hub_sub
            self._hub_sub = None
        for entry in entries:
            if entry.watch_handle is not None:
                with suppress(Exception):
                    entry.watch_handle.close()
        if dir_handle is not None:
            with suppress(Exception):
                dir_handle.close()
        if sub is not None:
            with suppress(Exception):
                sub.close()
