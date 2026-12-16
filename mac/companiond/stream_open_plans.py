"""Strictly typed Go SSE edge StreamPlan builders for /internal/stream-open.

Separates declarative StreamPlan construction and ring-bounds replay decisions
from Handler HTTP glue in pairlingd.py. Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, Protocol, cast

import connectd_bus

if TYPE_CHECKING:
    from collections.abc import Callable

SSE_SURFACE_DIRECT_MAX_BYTES: Final[int] = 48 * 1024
SSE_SURFACE_CHUNK_BYTES: Final[int] = 32 * 1024
SSE_SURFACE_MAX_TRANSFER_BYTES: Final[int] = 32 * 1024 * 1024


class _EventLogReader(Protocol):
    def get_generation(self, session_key: str) -> int: ...
    def read_with_generation(
        self,
        session_key: str,
        since_seq: int = 0,
        limit: int = 500,
    ) -> tuple[int, list[dict[str, object]], int]: ...  # allow-wire-dict


@dataclass(frozen=True, slots=True)
class AuthBinding:
    device_id: str
    token_hash: str
    revocation_epoch: int

    def to_wire(self) -> dict[str, object]:  # allow-wire-dict
        return {
            "device_id": self.device_id,
            "token_hash": self.token_hash,
            "revocation_epoch": self.revocation_epoch,
        }


@dataclass(frozen=True, slots=True)
class StreamSubscription:
    topic: str
    kind: Literal["ordered_ring", "latest_only", "live_only"]
    expected_generation: int
    after_seq: int
    fallback_on_gap: str = "close_retryable"

    def to_wire(self) -> dict[str, object]:  # allow-wire-dict
        return {
            "topic": self.topic,
            "kind": self.kind,
            "expected_generation": self.expected_generation,
            "after_seq": self.after_seq,
            "fallback_on_gap": self.fallback_on_gap,
        }


@dataclass(frozen=True, slots=True)
class BrokerSpliceSpec:
    mode: Literal["raw_tail", "surface_v2"]
    broker_id: str
    public_session_id: str = ""
    since_offset: int = 0
    since_generation: int = 0
    last_screen_hash: str = ""
    deltas: bool = True

    def to_wire(self) -> dict[str, object]:  # allow-wire-dict
        out: dict[str, object] = {
            "mode": self.mode,
            "broker_id": self.broker_id,
            "since_offset": self.since_offset,
            "deltas": self.deltas,
        }
        if self.public_session_id:
            out["public_session_id"] = self.public_session_id
        if self.since_generation:
            out["since_generation"] = self.since_generation
        if self.last_screen_hash:
            out["last_screen_hash"] = self.last_screen_hash
        return out


@dataclass(frozen=True, slots=True)
class StreamOpenPlan:
    auth_binding: AuthBinding
    lease_bucket: str
    max_per_bucket: int
    max_duration_seconds: int
    keepalive_seconds: int
    counts_for_keep_awake: bool
    initial_frames: tuple[str, ...]
    subscriptions: tuple[StreamSubscription, ...]
    broker_splice: BrokerSpliceSpec | None = None
    silent_control_frames: bool = False

    def to_wire(self) -> dict[str, object]:  # allow-wire-dict
        lifecycle: dict[str, object] = {
            "max_duration_seconds": self.max_duration_seconds,
            "keepalive_seconds": self.keepalive_seconds,
            "keepalive_frame": "event: keepalive\ndata: {}\n\n",
            "done_frame": "" if self.silent_control_frames else "event: done\ndata: {}\n\n",
            "gap_frame": (
                ""
                if self.silent_control_frames
                else 'event: error\ndata: {"reason":"queue_gap","retryable":true}\n\n'
            ),
            "counts_for_keep_awake": self.counts_for_keep_awake,
        }
        if self.silent_control_frames:
            lifecycle["silent_control_frames"] = True
        wire: dict[str, object] = {
            "mode": "stream",
            "headers": {
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
            "auth_binding": self.auth_binding.to_wire(),
            "lease": {
                "bucket": self.lease_bucket,
                "max_per_bucket": self.max_per_bucket,
            },
            "lifecycle": lifecycle,
            "initial_frames": list(self.initial_frames),
            "subscriptions": [sub.to_wire() for sub in self.subscriptions],
        }
        if self.broker_splice is not None:
            wire["broker_splice"] = self.broker_splice.to_wire()
        return wire


def encode_surface_v2_frames(
    event_name: str,
    payload: dict[str, object],  # allow-wire-dict
) -> list[str]:
    """Encode a surface_v2 snapshot/delta into direct or chunked SSE frame text."""
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) <= SSE_SURFACE_DIRECT_MAX_BYTES:
        return [f"event: {event_name}\ndata: {encoded.decode('utf-8')}\n\n"]
    if len(encoded) > SSE_SURFACE_MAX_TRANSFER_BYTES:
        return [
            encode_sse_text(
                "error",
                {
                    "reason": "surface_transfer_too_large",
                    "message": "The terminal frame exceeded Pairling's bounded transfer limit.",
                    "actual_bytes": len(encoded),
                    "max_bytes": SSE_SURFACE_MAX_TRANSFER_BYTES,
                    "retryable": True,
                },
            )
        ]
    digest = hashlib.sha256(encoded).hexdigest()
    transfer_id = f"surface-{digest[:24]}"
    chunks = [
        encoded[idx : idx + SSE_SURFACE_CHUNK_BYTES]
        for idx in range(0, len(encoded), SSE_SURFACE_CHUNK_BYTES)
    ] or [b""]
    frames = [
        encode_sse_text(
            "surface_begin",
            {
                "transfer_id": transfer_id,
                "surface_event": event_name,
                "total_bytes": len(encoded),
                "sha256": digest,
                "chunk_count": len(chunks),
            },
        )
    ]
    for idx, chunk in enumerate(chunks):
        frames.append(
            encode_sse_text(
                "surface_chunk",
                {
                    "transfer_id": transfer_id,
                    "index": idx,
                    "b64": base64.b64encode(chunk).decode("ascii"),
                },
            )
        )
    frames.append(encode_sse_text("surface_end", {"transfer_id": transfer_id}))
    return frames


def build_broker_raw_tail_plan(
    *,
    auth_binding: AuthBinding,
    broker_id: str,
    public_session_id: str,
    since_offset: int,
) -> StreamOpenPlan:
    """Build a Go direct-splice plan for GET /terminal-stream."""
    return StreamOpenPlan(
        auth_binding=auth_binding,
        lease_bucket="",
        max_per_bucket=0,
        max_duration_seconds=600,
        keepalive_seconds=20,
        counts_for_keep_awake=False,
        initial_frames=(),
        subscriptions=(),
        broker_splice=BrokerSpliceSpec(
            mode="raw_tail",
            broker_id=broker_id,
            public_session_id=public_session_id,
            since_offset=max(0, since_offset),
            deltas=False,
        ),
    )


def build_broker_surface_v2_plan(
    *,
    auth_binding: AuthBinding,
    broker_id: str,
    public_session_id: str,
    initial_snapshot: dict[str, object] | None = None,  # allow-wire-dict
    deltas: bool,
) -> StreamOpenPlan:
    """Build a Go direct-splice plan for GET /terminal-surface-stream-v2.

    When `initial_snapshot` is None, Go fetches the initial snapshot directly
    over pty-broker.sock (avoiding the 4 MiB /internal/stream-open body cap).
    """
    initial_gen = 0
    initial_off = 0
    initial_hash = ""
    frames: tuple[str, ...] = ()
    if initial_snapshot is not None:
        gen_val = initial_snapshot.get("generation")
        off_val = initial_snapshot.get("raw_offset")
        hash_val = initial_snapshot.get("screen_hash")
        initial_gen = int(gen_val) if isinstance(gen_val, int) else 0
        initial_off = int(off_val) if isinstance(off_val, int) else 0
        initial_hash = hash_val if isinstance(hash_val, str) else ""
        frames = tuple(encode_surface_v2_frames("snapshot", initial_snapshot))
    return StreamOpenPlan(
        auth_binding=auth_binding,
        lease_bucket="",
        max_per_bucket=0,
        max_duration_seconds=600,
        keepalive_seconds=20,
        counts_for_keep_awake=False,
        initial_frames=frames,
        subscriptions=(),
        broker_splice=BrokerSpliceSpec(
            mode="surface_v2",
            broker_id=broker_id,
            public_session_id=public_session_id,
            since_offset=max(0, initial_off),
            since_generation=max(0, initial_gen),
            last_screen_hash=initial_hash,
            deltas=deltas,
        ),
    )


@dataclass(frozen=True, slots=True)
class PassthroughPlan:
    def to_wire(self) -> dict[str, object]:  # allow-wire-dict
        return {"mode": "passthrough"}


StreamOpenDecision = StreamOpenPlan | PassthroughPlan


def ring_covers_range(
    ring_bounds: dict[str, object],  # allow-wire-dict
    topic: str,
    *,
    since_seq: int,
    target_seq: int,
    expected_generation: int | None = None,
) -> bool:
    """Return True when Go's in-memory ring already holds every frame in (since_seq, target_seq]."""
    if since_seq <= 0 or since_seq >= target_seq:
        return False
    raw = ring_bounds.get(topic)
    if not isinstance(raw, dict):
        return False
    bound = cast("dict[str, object]", raw)
    gen_val = bound.get("generation")
    oldest_val = bound.get("oldest_seq")
    latest_val = bound.get("latest_seq")
    gen = gen_val if isinstance(gen_val, int) else 0
    oldest = oldest_val if isinstance(oldest_val, int) else 0
    latest = latest_val if isinstance(latest_val, int) else 0
    if expected_generation is not None and gen != expected_generation:
        return False
    return oldest > 0 and oldest <= since_seq + 1 and latest >= target_seq


def encode_sse_text(event_name: str, payload: object) -> str:
    """Encode one pre-formatted SSE frame as UTF-8 text for StreamPlan.initial_frames."""
    return connectd_bus.format_sse_frame(event_name, payload).decode("utf-8")


@dataclass(frozen=True, slots=True)
class BusMirrorHooks:
    catalog_topic: str
    project_catalog_event: Callable[[dict[str, object], str], tuple[str, dict[str, object]] | None]
    get_event_log: Callable[[], object]
    wire_v2_row: Callable[[str, dict[str, object], bool], dict[str, object]]
    log_cursors: dict[str, tuple[int, int]]
    annotate_rows: (
        Callable[[str, int, list[dict[str, object]]], list[dict[str, object]]] | None
    ) = None
    has_external_demand: Callable[[str], bool] | None = None


def mirror_event_to_connectd_bus(
    bus: connectd_bus.ConnectdBusClient | None,
    topic: str,
    event: dict[str, object],  # allow-wire-dict
    hooks: BusMirrorHooks,
) -> None:
    """Publish canonical SSE wire frames once to Go connectd-bus.sock."""
    if bus is None or not bus.connected:
        return
    if topic == hooks.catalog_topic:
        rev_val = event.get("catalog_revision")
        rev = int(rev_val) if isinstance(rev_val, int) else 0
        for scope_name in ("all", "live"):
            projected = hooks.project_catalog_event(event, scope_name)
            if projected is not None:
                cat_topic = f"catalog:{scope_name}"
                if not bus.publish_sse(
                    cat_topic,
                    connectd_bus.format_sse_frame(projected[0], projected[1]),
                    generation=1,
                    seq=rev,
                ):
                    _ = bus.reset_topic(cat_topic, generation=1)
        return
    if topic.startswith("log:"):
        _mirror_v2_log_event(bus, topic[4:], event, hooks)
        return
    if topic == "pairdrop:events":
        seq_val = event.get("seq")
        if not bus.publish_sse(
            "pairdrop:events",
            connectd_bus.format_sse_frame("pairdrop", event),
            generation=1,
            seq=int(seq_val) if isinstance(seq_val, int) else 0,
        ):
            _ = bus.reset_topic("pairdrop:events", generation=1)
    elif topic == "agent-activity":
        seq_val = event.get("seq")
        if not bus.publish_sse(
            "agent-activity",
            connectd_bus.format_sse_frame("activity", event),
            generation=1,
            seq=int(seq_val) if isinstance(seq_val, int) else 0,
        ):
            _ = bus.reset_topic("agent-activity", generation=1)


def _mirror_v2_ingest_status(
    bus: connectd_bus.ConnectdBusClient,
    session_key: str,
    ev_type: str,
    event: dict[str, object],  # allow-wire-dict
) -> None:
    gen_v = event.get("generation")
    gen = int(gen_v) if isinstance(gen_v, int) else 0
    if ev_type == "log_ingest_error":
        payload: dict[str, object] = {
            "code": str(event.get("code") or "transcript_ingest_failed"),
            "message": str(event.get("message") or "Transcript ingestion failed."),
            "error_type": event.get("error_type"),
            "retryable": event.get("retryable") is not False,
            "session_key": session_key,
            "generation": event.get("generation"),
        }
        frame = connectd_bus.format_sse_frame("error", payload)
    else:
        payload = {
            "code": str(event.get("code") or "transcript_ingest_recovered"),
            "session_key": session_key,
            "generation": event.get("generation"),
        }
        frame = connectd_bus.format_sse_frame("ingest_recovered", payload)
    for variant in ("slim", "raw"):
        log_topic = f"log:{session_key}:{variant}"
        if not bus.publish_sse(
            log_topic,
            frame,
            generation=gen,
            seq=0,
            flags=connectd_bus.FLAG_PREFORMATTED_SSE,
        ):
            _ = bus.reset_topic(log_topic, generation=gen)


def _mirror_v2_log_event(
    bus: connectd_bus.ConnectdBusClient,
    session_key: str,
    event: dict[str, object],  # allow-wire-dict
    hooks: BusMirrorHooks,
) -> None:
    ev_type = str(event.get("type") or "")
    if ev_type in ("partial_text", "partial_end"):
        raw_payload = event.get("payload")
        if not isinstance(raw_payload, dict):
            return
        gen_v = event.get("generation")
        gen = int(gen_v) if isinstance(gen_v, int) else 0
        if gen <= 0 and session_key in hooks.log_cursors:
            gen = hooks.log_cursors[session_key][0]
        if gen <= 0:
            log_obj = hooks.get_event_log()
            if log_obj is not None:
                gen = int(cast("_EventLogReader", log_obj).get_generation(session_key))
        frame = connectd_bus.format_sse_frame(ev_type, raw_payload)
        for variant in ("slim", "raw"):
            log_topic = f"log:{session_key}:{variant}"
            if hooks.has_external_demand is not None and not hooks.has_external_demand(log_topic):
                continue
            # Ephemeral live partials MUST use seq=0 + FLAG_PREFORMATTED_SSE only
            # (never FLAG_REPLAYABLE and never FLAG_LATEST_ONLY) so the durable ring
            # and subscriber FIFO queue stay untouched.
            _ = bus.publish_sse(
                log_topic,
                frame,
                generation=gen,
                seq=0,
                flags=connectd_bus.FLAG_PREFORMATTED_SSE,
            )
        return
    if ev_type in ("log_ingest_error", "log_ingest_recovered"):
        _mirror_v2_ingest_status(bus, session_key, ev_type, event)
        return
    if ev_type == "log_reset":
        gen_v = event.get("generation")
        seq_v = event.get("last_seq")
        gen = int(gen_v) if isinstance(gen_v, int) else 0
        prev_gen, prev_seq = hooks.log_cursors.get(session_key, (gen, 0))
        last_seq_val = int(seq_v) if isinstance(seq_v, int) else 0
        reset_bytes = connectd_bus.format_sse_frame(
            "log_reset",
            {
                "reason": "generation_changed",
                "session_key": session_key,
                "generation": gen,
                "client_generation": prev_gen,
                "requested_since_seq": prev_seq,
                "last_seq": last_seq_val,
                "replay_since_seq": 0,
            },
        )
        hooks.log_cursors[session_key] = (gen, 0)
        _ = bus.reset_topic(f"log:{session_key}:slim", generation=gen, sse_bytes=reset_bytes)
        _ = bus.reset_topic(f"log:{session_key}:raw", generation=gen, sse_bytes=reset_bytes)
        return
    if ev_type != "log_appended":
        return
    log = hooks.get_event_log()
    if log is None:
        return
    reader = cast("_EventLogReader", log)
    gen = int(reader.get_generation(session_key))
    ev_last_v = event.get("last_seq")
    ev_last = int(ev_last_v) if isinstance(ev_last_v, int) else 0
    if session_key in hooks.log_cursors:
        prev_gen, cursor = hooks.log_cursors[session_key]
        if prev_gen != gen:
            cursor = 0
    else:
        cursor = max(0, ev_last - 256) if ev_last > 256 else 0  # noqa: PLR2004
    publish_failed = False
    advanced = False
    for _ in range(16):
        _, rows, last_seq = reader.read_with_generation(session_key, since_seq=cursor, limit=256)
        if not rows:
            cursor = max(cursor, int(last_seq))
            advanced = True
            break
        if hooks.annotate_rows is not None:
            rows = hooks.annotate_rows(session_key, gen, rows)
        for row in rows:
            seq_v = row.get("seq")
            seq_val = int(seq_v) if isinstance(seq_v, int) else 0
            slim_topic = f"log:{session_key}:slim"
            raw_topic = f"log:{session_key}:raw"
            slim_ok = bus.publish_sse(
                slim_topic,
                connectd_bus.format_sse_frame("session_event", hooks.wire_v2_row(session_key, row, False)),  # noqa: FBT003
                generation=gen,
                seq=seq_val,
            )
            if not slim_ok:
                _ = bus.reset_topic(slim_topic, generation=gen)
            raw_ok = bus.publish_sse(
                raw_topic,
                connectd_bus.format_sse_frame("session_event", hooks.wire_v2_row(session_key, row, True)),  # noqa: FBT003
                generation=gen,
                seq=seq_val,
            )
            if not raw_ok:
                _ = bus.reset_topic(raw_topic, generation=gen)
            if not (slim_ok and raw_ok):
                publish_failed = True
                break
            cursor = max(cursor, seq_val)
            advanced = True
        if publish_failed or cursor >= int(last_seq):
            break
    if not publish_failed or advanced:
        hooks.log_cursors[session_key] = (gen, cursor)
