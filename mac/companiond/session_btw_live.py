"""Session /btw live SSE draining and cross-provider SlashArgumentPicker metadata."""

from __future__ import annotations

import json
import stat
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import assert_never, cast

from daemon_types import ProviderId
from session_btw_ops import annotate_btw_record_for_client, loads_json_dict

_OMP_FALLBACK_MODELS: tuple[dict[str, object], ...] = (
    {"id": "anthropic/claude-opus-4-7", "name": "Claude Opus 4.7", "provider": "anthropic", "reasoning": True},
    {"id": "anthropic/claude-sonnet-4-6", "name": "Claude Sonnet 4.6", "provider": "anthropic", "reasoning": True},
    {"id": "openai-codex/gpt-5.4", "name": "GPT-5.4", "provider": "openai-codex", "reasoning": True},
    {"id": "openai-codex/gpt-5.3-codex", "name": "GPT-5.3 Codex", "provider": "openai-codex", "reasoning": True},
)
_CLAUDE_MODELS: tuple[dict[str, object], ...] = (
    {"id": "sonnet", "name": "Sonnet (Recommended daily coding)", "provider": "anthropic", "reasoning": True},
    {"id": "opus", "name": "Opus (Deep architecture & reasoning)", "provider": "anthropic", "reasoning": True},
    {"id": "haiku", "name": "Haiku (Fastest responses)", "provider": "anthropic", "reasoning": False},
    {"id": "opusplan", "name": "Opus Plan + Sonnet Execution", "provider": "anthropic", "reasoning": True},
)
_CODEX_FALLBACK_MODELS: tuple[dict[str, object], ...] = (
    {"id": "gpt-5.4", "name": "GPT-5.4", "provider": "openai", "reasoning": True},
    {"id": "gpt-5.3-codex", "name": "GPT-5.3 Codex", "provider": "openai", "reasoning": True},
    {"id": "o3", "name": "o3", "provider": "openai", "reasoning": True},
    {"id": "o4-mini", "name": "o4-mini", "provider": "openai", "reasoning": True},
)


def _text(value: object) -> str:
    return str(value or "").strip()


def _float_val(raw: object, default: float = 0.0) -> float:
    if isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return float(raw)
    return default


def provider_picker_metadata_for_session(
    provider: str,
    native_id: str,
    session_id: str,
    *,
    home: Path,
    resolve_native_alias: Callable[[str, str], str],
    registry_get: Callable[[str, str], Mapping[str, object] | None],
    registry_metadata: Callable[[Mapping[str, object]], Mapping[str, object]],
    read_omp_live_snapshot: Callable[[str], Mapping[str, object] | None],
    antigravity_default_model: Callable[..., str | None] | None = None,
    antigravity_live_acp_catalog: Callable[..., Mapping[str, object] | None] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Live model and effort options for cross-provider SlashArgumentPicker."""
    resolved_native = resolve_native_alias(provider, native_id) or native_id
    reg: Mapping[str, object] = (
        registry_get(provider, resolved_native) or registry_get(provider, native_id) or {}
    )
    meta: Mapping[str, object] = registry_metadata(reg) if reg else {}
    active_model = str(reg.get("model") or meta.get("model") or "").strip() or None
    thinking_level = str(reg.get("effort") or meta.get("effort") or "").strip() or None
    available_models: list[dict[str, object]] = []
    effort_levels: list[str] = []

    pid = ProviderId.parse(provider)
    match pid:
        case ProviderId.OMP:
            effort_levels = ["off", "minimal", "low", "medium", "high", "xhigh"]
            snap = read_omp_live_snapshot(f"omp:{resolved_native}") or read_omp_live_snapshot(session_id)
            if isinstance(snap, Mapping):
                snap_models = snap.get("available_models")
                if isinstance(snap_models, list):
                    for item in cast(list[object], snap_models)[:120]:
                        if isinstance(item, Mapping):
                            m = cast(Mapping[str, object], item)
                            if m.get("id"):
                                available_models.append({
                                    "id": str(m["id"]),
                                    "name": str(m.get("name") or m["id"]),
                                    "provider": str(m.get("provider") or "") or None,
                                    "reasoning": bool(m.get("reasoning", False)),
                                })
                cur_m = snap.get("active_model")
                if isinstance(cur_m, Mapping):
                    cur_map = cast(Mapping[str, object], cur_m)
                    if cur_map.get("id"):
                        prov_prefix = _text(cur_map.get("provider"))
                        mid = _text(cur_map.get("id"))
                        active_model = f"{prov_prefix}/{mid}" if prov_prefix and "/" not in mid else mid
                if snap.get("thinking_level"):
                    thinking_level = str(snap["thinking_level"])
            if not available_models:
                available_models = [dict(row) for row in _OMP_FALLBACK_MODELS]
        case ProviderId.CLAUDE:
            effort_levels = ["low", "medium", "high", "max"]
            available_models = [dict(row) for row in _CLAUDE_MODELS]
        case ProviderId.CODEX:
            effort_levels = ["low", "medium", "high", "xhigh"]
            codex_cache = home / ".codex" / "models_cache.json"
            if codex_cache.is_file():
                with suppress(OSError, json.JSONDecodeError):
                    raw_cache = loads_json_dict(
                        codex_cache.read_text(encoding="utf-8", errors="replace"),
                    )
                    models_list = raw_cache.get("models") if raw_cache is not None else None
                    if isinstance(models_list, list):
                        for item in cast(list[object], models_list)[:40]:
                            if not isinstance(item, Mapping):
                                continue
                            imap = cast(Mapping[str, object], item)
                            if not imap.get("slug"):
                                continue
                            if str(imap.get("visibility") or "list").lower() == "hide":
                                continue
                            slug = str(imap["slug"])
                            available_models.append({
                                "id": slug,
                                "name": str(imap.get("display_name") or slug),
                                "provider": "openai",
                                "reasoning": True,
                            })
            if not available_models:
                available_models = [dict(row) for row in _CODEX_FALLBACK_MODELS]
        case ProviderId.ANTIGRAVITY:
            effort_levels = ["none", "low", "medium", "high", "xhigh", "max"]
            if not active_model and antigravity_default_model is not None:
                with suppress(Exception):
                    active_model = antigravity_default_model(home=home)
            if antigravity_live_acp_catalog is not None:
                with suppress(Exception):
                    acp = antigravity_live_acp_catalog(home=home)
                    models_raw = acp.get("models") if isinstance(acp, Mapping) else None
                    if isinstance(models_raw, list):
                        for item in cast(list[object], models_raw)[:120]:
                            if not isinstance(item, Mapping):
                                continue
                            imap = cast(Mapping[str, object], item)
                            if imap.get("id"):
                                available_models.append({
                                    "id": str(imap["id"]),
                                    "name": str(imap.get("name") or imap["id"]),
                                    "provider": str(imap.get("provider") or "antigravity"),
                                    "reasoning": bool(imap.get("reasoning", True)),
                                })
        case None:
            pass
        case _:
            assert_never(pid)

    return {
        "active_model": active_model,
        "available_models": available_models,
        "thinking_level": thinking_level,
        "effort_levels": effort_levels,
    }


def drain_session_btw_live_events(
    *,
    provider: str,
    session_id: str,
    state: dict[str, object],  # allow-wire-dict
    emit_fn: Callable[..., bool],
    resolve_dirs: Callable[[], tuple[Path | None, Path | None]],
    time_now: Callable[[], float],
    force: bool = False,
) -> bool:
    if not provider:
        return True
    now = time_now()
    min_interval = 0.12 if state.get("has_running") else 1.0
    if not force and (now - _float_val(state.get("last_check"))) < min_interval:
        return True
    state["last_check"] = now
    history_dir, stream_dir = resolve_dirs()
    initialized = bool(state.get("initialized"))
    raw_sigs = state.setdefault("entry_sigs", {})
    raw_offs = state.setdefault("stream_offsets", {})
    entry_sigs = cast(dict[str, tuple[int, int]], raw_sigs)
    stream_offsets = cast(dict[str, int], raw_offs)

    if stream_dir is not None and stream_dir.is_dir():
        try:
            stream_files = sorted(
                p for p in stream_dir.iterdir()
                if p.name.startswith("stream-") and p.name.endswith(".jsonl")
            )
        except OSError:
            stream_files = []
        for sf in stream_files[:32]:
            key = sf.name
            try:
                st = sf.stat()
            except OSError:
                continue
            if not initialized:
                stream_offsets[key] = int(st.st_size)
                continue
            prev_off = int(stream_offsets.get(key, 0))
            if st.st_size <= prev_off:
                continue
            try:
                with sf.open("rb") as fh:
                    _ = fh.seek(prev_off)
                    chunk = fh.read(min(256 * 1024, int(st.st_size) - prev_off))
                    stream_offsets[key] = fh.tell()
            except OSError:
                continue
            for raw_line in chunk.decode("utf-8", errors="replace").splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    ev = loads_json_dict(stripped)
                except json.JSONDecodeError:
                    continue
                if ev is None or ev.get("type") != "delta":
                    continue
                if not emit_fn(
                    "btw_delta",
                    {
                        "record_id": str(ev.get("recordId") or ""),
                        "follow_up_index": ev.get("followUpIndex"),
                        "delta": str(ev.get("delta") or ""),
                        "answer": str(ev.get("answer") or ""),
                    },
                    source="session-btw",
                ):
                    return False

    has_running = False
    if history_dir is not None and history_dir.is_dir():
        try:
            entry_files = sorted(
                p for p in history_dir.iterdir()
                if p.name.startswith("entry-") and p.name.endswith(".json")
            )
        except OSError:
            entry_files = []
        for ef in entry_files[:64]:
            try:
                st = ef.stat()
                if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 2 * 1024 * 1024:
                    continue
                sig = (int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                continue
            if entry_sigs.get(ef.name) == sig and initialized:
                continue
            try:
                raw = loads_json_dict(ef.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if raw is None or not raw.get("id"):
                continue
            entry_sigs[ef.name] = sig
            annotated = annotate_btw_record_for_client(raw, provider=provider, session_id=session_id)
            if annotated.get("status") == "running":
                has_running = True
            if initialized or annotated.get("status") == "running":
                if not emit_fn("btw_record", {"record": annotated}, source="session-btw"):
                    return False
    state["has_running"] = has_running
    state["initialized"] = True
    return True
