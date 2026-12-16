"""Strictly typed terminal surface resolution powered by ResolvedSurface union.

Replaces the sprawling untyped dict probing inside _session_runtime_truth_from_parts
with a single `SurfaceV2 | TextSnapshotFallback | LiveStreamFallback | SurfaceUnavailable`
discriminated union matched exhaustively with `assert_never`.
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import cast

from daemon_types import (
    LiveStreamFallback,
    ResolvedSurface,
    SurfaceUnavailable,
    SurfaceV2,
    TextSnapshotFallback,
)


@dataclass(frozen=True, slots=True)
class SurfaceResolution:
    resolved: ResolvedSurface
    selected_surface: str
    selected_payload: dict[str, object]
    terminal_backend: str
    surface_agreement: str
    v1_available: bool
    v2_renderable: bool
    unavailable_reason: str | None
    unavailable_sources: tuple[str, ...]
    contradictions: tuple[dict[str, object], ...]
    degradations: tuple[dict[str, object], ...]


def make_truth_issue(  # allow-wire-dict
    code: str,
    severity: str,
    summary: str,
    *,
    detail: str | None = None,
    sources: list[str] | None = None,
    blocks_control: bool = False,
) -> dict[str, object]:
    return {
        "code": code,
        "severity": severity,
        "summary": summary,
        "detail": detail,
        "sources": list(sources or []),
        "blocks_control": bool(blocks_control),
    }


def _opt_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _opt_str(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _string_set(value: object) -> frozenset[str]:
    if not isinstance(value, (list, tuple, set, frozenset)):
        return frozenset()
    items: list[str] = []
    for entry in cast(Iterable[object], value):
        if isinstance(entry, str):
            items.append(entry)
    return frozenset(items)


def _nested_str(mapping: dict[str, object], key: str, subkey: str) -> str | None:  # allow-wire-dict
    sub = mapping.get(key)
    if not isinstance(sub, dict):
        return None
    sub_typed = cast(dict[str, object], sub)
    return _opt_str(sub_typed.get(subkey))


def resolve_terminal_surface(  # allow-wire-dict
    *,
    v1_surface: dict[str, object] | None,
    v2_surface: dict[str, object] | None,
    stream: dict[str, object],
    v1_pending_state: str,
    v2_pending_state: str,
) -> SurfaceResolution:
    """Resolve v1/v2/stream inputs into a typed ResolvedSurface + issues."""
    v2_dict = v2_surface if isinstance(v2_surface, dict) else None
    v1_dict = v1_surface if isinstance(v1_surface, dict) else None
    v2_caps: frozenset[str] = _string_set(v2_dict.get("capabilities")) if v2_dict is not None else frozenset()

    unavailable_reason: str | None = None
    unavailable_sources: list[str] = []
    if v2_dict is not None and v2_dict.get("source") == "unavailable":
        unavailable_reason = (
            _opt_str(v2_dict.get("degraded_reason"))
            or _nested_str(v2_dict, "pending_input_detection", "reason")
            or unavailable_reason
        )
        unavailable_sources.append("terminal_surface_v2")
    if v1_dict is not None and v1_dict.get("source") == "unavailable":
        unavailable_reason = (
            _opt_str(v1_dict.get("degraded_reason"))
            or _opt_str(v1_dict.get("reason"))
            or unavailable_reason
        )
        unavailable_sources.append("terminal_surface_v1")
    if stream.get("surface_stream_available") is False:
        unavailable_reason = _opt_str(stream.get("fallback_reason")) or unavailable_reason
        unavailable_sources.append("terminal_stream")

    v2_renderable = bool(
        v2_dict is not None
        and v2_dict.get("source") != "unavailable"
        and bool(v2_caps & {"cells", "text_snapshot"})
    )
    v1_available = bool(v1_dict is not None and v1_dict.get("source") != "unavailable")

    contradictions: list[dict[str, object]] = []
    degradations: list[dict[str, object]] = []

    v1_gen = _opt_int(v1_dict.get("generation")) if v1_dict is not None else None
    v2_gen = _opt_int(v2_dict.get("generation")) if v2_dict is not None else None
    if v1_available and v2_renderable and v1_gen is not None and v2_gen is not None and v1_gen != v2_gen:
        contradictions.append(
            make_truth_issue(
                "terminal_v1_v2_generation_mismatch",
                "error",
                "Terminal state is inconsistent. Refresh the helper before sending input.",
                detail=f"v1 generation {v1_gen} does not match v2 generation {v2_gen}",
                sources=["terminal_surface_v1", "terminal_surface_v2"],
                blocks_control=True,
            )
        )
    if (
        v1_available
        and v2_renderable
        and v1_pending_state != v2_pending_state
        and {"present", "none"} <= {v1_pending_state, v2_pending_state}
    ):
        contradictions.append(
            make_truth_issue(
                "terminal_v1_v2_pending_input_mismatch",
                "error",
                "Terminal state is inconsistent. Refresh the helper before sending input.",
                detail="v1 and v2 disagree about pending input",
                sources=["terminal_surface_v1", "terminal_surface_v2"],
                blocks_control=True,
            )
        )

    stream_source = str(stream.get("source") or stream.get("terminal_source") or "")
    stream_backend = str(stream.get("backend") or stream_source or "unknown")
    stream_live = bool(stream.get("byte_stream_available")) and stream_source in {"broker_vt", "script_capture"}

    resolved: ResolvedSurface
    if v2_renderable and v2_dict is not None:
        backend = str(v2_dict.get("backend") or "unknown")
        resolved = SurfaceV2(
            backend=backend,
            source=str(v2_dict.get("source") or ""),
            generation=v2_gen,
            screen_hash=_opt_str(v2_dict.get("screen_hash")),
            nonce=_opt_str(v2_dict.get("nonce")),
            capabilities=v2_caps,
        )
        selected_surface = "v2"
        selected_payload = v2_dict
        terminal_backend = backend
        surface_agreement = "agree"
    elif v1_available and v1_dict is not None:
        backend = str(v1_dict.get("source") or "unknown")
        resolved = TextSnapshotFallback(
            backend=backend,
            source=backend,
            generation=v1_gen,
            screen_hash=_opt_str(v1_dict.get("screen_hash")),
            nonce=_opt_str(v1_dict.get("nonce")),
        )
        selected_surface = "text_snapshot"
        selected_payload = v1_dict
        terminal_backend = backend
        surface_agreement = "v2_unavailable"
        degradations.append(
            make_truth_issue(
                "terminal_text_snapshot_fallback",
                "warning",
                "Read only fallback",
                sources=["terminal_surface_v1"],
            )
        )
    elif stream_live:
        resolved = LiveStreamFallback(
            backend=stream_backend,
            source=stream_source,
            generation=_opt_int(stream.get("generation")),
            screen_hash=_opt_str(stream.get("screen_hash")),
            nonce=_opt_str(stream.get("nonce")),
        )
        selected_surface = "live_events"
        selected_payload = {
            "source": stream_source,
            "backend": stream_backend,
            "generation": stream.get("generation"),
            "screen_hash": stream.get("screen_hash"),
            "nonce": stream.get("nonce"),
        }
        terminal_backend = stream_backend
        surface_agreement = "v2_unavailable"
        if unavailable_reason or unavailable_sources:
            suffix = f" - {unavailable_reason}" if unavailable_reason else ""
            degradations.append(
                make_truth_issue(
                    "terminal_surface_v2_unavailable",
                    "warning",
                    f"Using live terminal events{suffix}",
                    sources=unavailable_sources or ["terminal_surface_v2"],
                    blocks_control=False,
                )
            )
    else:
        resolved = SurfaceUnavailable(reason=unavailable_reason, sources=tuple(unavailable_sources))
        selected_surface = "none"
        selected_payload = {}
        terminal_backend = "unavailable"
        surface_agreement = "not_applicable"

    return SurfaceResolution(
        resolved=resolved,
        selected_surface=selected_surface,
        selected_payload=selected_payload,
        terminal_backend=terminal_backend,
        surface_agreement=surface_agreement,
        v1_available=v1_available,
        v2_renderable=v2_renderable,
        unavailable_reason=unavailable_reason,
        unavailable_sources=tuple(unavailable_sources),
        contradictions=tuple(contradictions),
        degradations=tuple(degradations),
    )
