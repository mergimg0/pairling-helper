"""Provider-level health, default-model discovery, spawn contracts, and visibility."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Callable, Collection, Iterable, Mapping, MutableMapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, assert_never, cast

from daemon_types import ProviderId

_CONFIG_MODEL_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(rf'(?m)^\s*["\']?{re.escape(key)}["\']?\s*[:=]\s*["\']([^"\']+)["\']')
    for key in ("model", "default_model", "MODEL")
)
_CLAUDE_SHORTHAND_MODELS = frozenset({"opus", "sonnet", "haiku"})
_CLAUDE_MODEL_ALIASES: dict[str, str] = {
    "opus": "claude-opus-4-7",
    "sonnet": "claude-sonnet-4-6",
    "haiku": "claude-haiku-4-5",
}


class _AvailabilityLike(Protocol):
    @property
    def provider_id(self) -> str: ...
    @property
    def installed(self) -> bool: ...


class _ProbeResultLike(Protocol):
    @property
    def availability(self) -> _AvailabilityLike: ...
    @property
    def descriptor(self) -> object: ...
    def with_availability(self, **kwargs: object) -> _ProbeResultLike: ...
    def with_diagnostics(self, **kwargs: object) -> _ProbeResultLike: ...


type _SpawnContract = tuple[
    Sequence[str], Sequence[Mapping[str, object]], Sequence[Mapping[str, object]],
]


@dataclass(frozen=True, slots=True)
class ProviderStatusDeps:
    home: Path
    agent_providers: Sequence[str]
    provider_probe_cache_seconds: float
    provider_status_cache_seconds: float
    transcript_tail_scan_bytes: int
    provider_registry_ids: Callable[[], Sequence[str]] | None
    provider_known_ids: Callable[[], Sequence[str]] | None
    provider_probe_all: Callable[..., list[_ProbeResultLike]] | None
    default_provider_probe_all: object
    provider_detail_payload: Callable[[_ProbeResultLike], dict[str, object]] | None
    provider_snapshot_payload: Callable[..., dict[str, object]] | None
    provider_spawn_contract: Callable[[_ProbeResultLike], _SpawnContract]
    cached_provider_probe: Callable[..., object]
    cached_runtime_snapshot: Callable[..., object]
    shared_provider_process_scan_scope: Callable[[], AbstractContextManager[object]]
    collect_session_rows: Callable[..., list[Mapping[str, object]]]
    resolve_transcript: Callable[[str], Path | None]
    tail_lines: Callable[..., list[bytes]]
    agent_registry_conn: Callable[[], AbstractContextManager[sqlite3.Connection]]
    list_codex_sessions: Callable[..., list[Mapping[str, object]]]
    agent_registry_live: Callable[..., list[Mapping[str, object]]]
    antigravity_default_model: Callable[..., str | None]
    excluded_provider_ids: Callable[[], set[str]]
    discover_provider_available_models: Callable[..., Sequence[object]]
    reply_error: Callable[..., None]
    send_json: Callable[[object, Mapping[str, object]], None]
    time_now: Callable[[], float]


def config_default_model(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    if path.suffix.lower() == ".json":
        with suppress(json.JSONDecodeError):
            parsed = cast(object, json.loads(text))
            if isinstance(parsed, Mapping):
                pmap = cast(Mapping[str, object], parsed)
                for key in ("model", "default_model", "MODEL"):
                    val = pmap.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()[:80]
    for pattern in _CONFIG_MODEL_PATTERNS:
        m = pattern.search(text)
        if m:
            return m.group(1).strip()[:80]
    return None


def default_model_payload(path: Path) -> tuple[str | None, bool | None, str | None]:
    model = config_default_model(path)
    if not model:
        return None, None, None
    shorthand = model.lower() in _CLAUDE_SHORTHAND_MODELS
    return model, not shorthand, "config"


def _exact_model_from_claude_sessions(deps: ProviderStatusDeps, family: str | None) -> str | None:
    if not family:
        return None
    wanted = family.lower()
    recent_state_files: list[tuple[float, str]] = []
    try:
        with os.scandir(deps.home / ".claude" / "turn-state") as it:
            for entry in it:
                if not entry.name.endswith(".json") or entry.name.startswith("."):
                    continue
                try:
                    recent_state_files.append((entry.stat(follow_symlinks=False).st_mtime, entry.path))
                except OSError:
                    continue
    except OSError:
        recent_state_files = []
    recent_state_files.sort(key=lambda item: item[0], reverse=True)
    for _mtime, state_path in recent_state_files[:16]:
        try:
            with open(state_path, encoding="utf-8", errors="replace") as fh:
                obj = cast(object, json.loads(fh.read()))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            continue
        model = cast(Mapping[str, object], obj).get("model") if isinstance(obj, Mapping) else None
        if isinstance(model, str) and model and wanted in model.lower() and model.lower() != wanted:
            return model[:120]
    for row in deps.collect_session_rows(
        since_min=60 * 24 * 7, live_only=False, limit=12, include_first_prompt=False,
    ):
        sid = row.get("id")
        if not isinstance(sid, str) or not sid:
            continue
        path = deps.resolve_transcript(sid)
        if not path or not path.exists():
            continue
        try:
            lines = deps.tail_lines(path, max_lines=400, max_bytes=deps.transcript_tail_scan_bytes)
        except OSError:
            continue
        for raw in reversed(lines):
            try:
                obj = cast(object, json.loads(raw))
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(obj, Mapping):
                continue
            raw_msg = cast(Mapping[str, object], obj).get("message")
            msg: Mapping[str, object] = (
                cast(Mapping[str, object], raw_msg) if isinstance(raw_msg, Mapping) else {}
            )
            model = msg.get("model")
            if isinstance(model, str) and model and wanted in model.lower() and model.lower() != wanted:
                return model[:120]
    return _CLAUDE_MODEL_ALIASES.get(wanted)


def _registry_total(deps: ProviderStatusDeps, provider_name: str) -> int:
    try:
        with deps.agent_registry_conn() as conn:
            cur = conn.execute(
                "SELECT COUNT(*) FROM agent_sessions WHERE provider = ?", (provider_name,),
            )
            row = cast(tuple[object, ...] | None, cur.fetchone())
            if row and isinstance(row[0], (int, float)):
                return int(row[0])
            return 0
    except (sqlite3.Error, OSError, TypeError, ValueError):
        return 0


def _enrich_provider_probe(
    deps: ProviderStatusDeps,
    result: _ProbeResultLike,
    *,
    include_counts: bool,
) -> tuple[_ProbeResultLike, tuple[str | None, bool | None, str | None] | None]:
    provider_name = result.availability.provider_id
    pid = ProviderId.parse(provider_name)
    match pid:
        case ProviderId.CLAUDE:
            config_path = deps.home / ".claude" / "settings.json"
            if include_counts:
                readable_rows = deps.collect_session_rows(
                    since_min=60 * 24, live_only=False, limit=200, include_first_prompt=False,
                )
                if len(readable_rows) >= 200:
                    rows = deps.collect_session_rows(
                        since_min=60 * 24, live_only=True, limit=200, include_first_prompt=False,
                    )
                else:
                    rows = [r for r in readable_rows if r.get("closed_at") is None]
                model, is_exact, source = default_model_payload(config_path)
                if model and is_exact is False:
                    exact = _exact_model_from_claude_sessions(deps, model)
                    if exact:
                        model, is_exact, source = exact, True, "observed-session+config"
                enriched = result.with_availability(
                    readable_sessions=len(readable_rows),
                    live_sessions=len(rows),
                    controllable_sessions=sum(1 for r in rows if r.get("claude_pid")),
                ).with_diagnostics(registry_count=None, registry_live_count=None)
                return enriched, (model, is_exact, source)
            return result, default_model_payload(config_path)
        case ProviderId.CODEX:
            model_info = default_model_payload(deps.home / ".codex" / "config.toml")
            if not include_counts:
                return result, model_info
            codex_rows = deps.list_codex_sessions(live_only=False, active_within_min=60 * 24)
            live_registry = deps.agent_registry_live("codex")
            live_registry_ids = {
                str(reg.get("native_id") or "") for reg in live_registry if reg.get("native_id")
            }
            live_codex_rows = [
                r for r in codex_rows
                if r.get("closed_at") is None
                and (
                    (
                        isinstance(r.get("controllability"), Mapping)
                        and any(
                            bool(cast(Mapping[str, object], r.get("controllability")).get(k))
                            for k in ("can_send_text", "can_interrupt", "can_terminate")
                        )
                    )
                    or str(r.get("native_id") or "") in live_registry_ids
                    or str(r.get("source_freshness") or "") in {
                        "identity_probe_degraded", "identity_ambiguous",
                    }
                )
            ]
            controllable = sum(
                1 for r in codex_rows
                if isinstance(r.get("controllability"), Mapping)
                and bool(cast(Mapping[str, object], r.get("controllability")).get("can_send_text"))
            )
            enriched = result.with_availability(
                readable_sessions=len(codex_rows),
                live_sessions=len(live_codex_rows),
                controllable_sessions=controllable,
            ).with_diagnostics(
                registry_count=_registry_total(deps, "codex"),
                registry_live_count=len(live_registry),
            )
            return enriched, model_info
        case ProviderId.ANTIGRAVITY:
            agy_model = deps.antigravity_default_model(home=deps.home)
            model_info = (agy_model, True, "config") if agy_model else (None, None, None)
            if not include_counts:
                return result, model_info
            live_registry = deps.agent_registry_live("antigravity", limit=1000)
            total_registry = _registry_total(deps, "antigravity")
            enriched = result.with_availability(
                readable_sessions=max(total_registry, len(live_registry)),
                live_sessions=len(live_registry),
                controllable_sessions=len(live_registry),
            ).with_diagnostics(
                registry_count=total_registry, registry_live_count=len(live_registry),
            )
            return enriched, model_info
        case ProviderId.OMP | None:
            return result, None
        case _:
            assert_never(pid)


def handle_provider_status(
    deps: ProviderStatusDeps, handler: object, q: Mapping[str, list[str]],
) -> None:
    provider = q.get("provider", ["all"])[0].lower()
    mode = (q.get("mode", [""])[0] or "").strip().lower()
    raw_include_counts = (q.get("include_counts", ["1"])[0] or "1").strip().lower()
    include_counts = mode != "spawn" and raw_include_counts not in {"0", "false", "no"}
    raw_include_details = (q.get("include_details", ["1"])[0] or "1").strip().lower()
    include_details = raw_include_details not in {"0", "false", "no"}
    raw_refresh = (q.get("refresh", ["0"])[0] or "0").strip().lower()
    force_refresh = raw_refresh in {"1", "true", "yes"}
    path_env = os.environ.get("PATH", "")

    registered_ids = set(
        deps.provider_registry_ids() if deps.provider_registry_ids else deps.agent_providers,
    )
    known_ids = set(deps.provider_known_ids() if deps.provider_known_ids else registered_ids)
    if provider != "all" and provider not in registered_ids:
        deps.reply_error(
            handler, 400, "unknown_provider", f"Unknown provider: {provider}",
            error_fields={
                "known_providers": sorted(registered_ids),
                "known_future_providers": sorted(known_ids - registered_ids),
            },
        )
        return

    probe_all = deps.provider_probe_all
    detail_fn = deps.provider_detail_payload
    snapshot_fn = deps.provider_snapshot_payload
    if probe_all is None or detail_fn is None or snapshot_fn is None:
        deps.reply_error(
            handler, 503, "provider_registry_unavailable", "Provider registry is unavailable",
        )
        return

    def load_probes() -> list[_ProbeResultLike]:
        if probe_all is deps.default_provider_probe_all:
            return probe_all(
                provider_filter=provider, home=deps.home, include_slow_diagnostics=include_counts,
            )
        return probe_all(provider_filter=provider, home=deps.home)

    def load_spawn_contracts(
        probe_results: Sequence[_ProbeResultLike],
    ) -> Mapping[str, _SpawnContract]:
        managed_installed = [
            r for r in probe_results
            if getattr(r.descriptor, "managed_launch", None) is not None
            and bool(getattr(r.availability, "installed", False))
        ]
        contracts: dict[str, _SpawnContract] = {}
        if len(managed_installed) > 1:
            workers = min(6, len(managed_installed))
            with ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="pairling-spawn-contract",
            ) as pool:
                futures = {
                    pool.submit(deps.provider_spawn_contract, res): res.availability.provider_id
                    for res in managed_installed
                }
                for future, pid_str in futures.items():
                    contracts[pid_str] = future.result()
        for res in probe_results:
            pid_str = res.availability.provider_id
            if pid_str not in contracts:
                contracts[pid_str] = deps.provider_spawn_contract(res)
        return contracts

    cache_key: tuple[object, ...] = (
        ("provider-status", str(deps.home), provider)
        if include_counts
        else ("provider-status-light", str(deps.home), path_env, provider)
    )

    def load_provider_status() -> dict[str, object]:  # allow-wire-dict
        results = cast(
            list[_ProbeResultLike],
            deps.cached_provider_probe(
                ("provider-probe-all", str(deps.home), path_env, provider, include_counts),
                deps.provider_probe_cache_seconds,
                load_probes,
                force_refresh=force_refresh,
            ),
        )
        enriched_results: list[_ProbeResultLike] = []
        default_models: dict[str, tuple[str | None, bool | None, str | None]] = {}
        with deps.shared_provider_process_scan_scope():
            for res in results:
                enriched, model_info = _enrich_provider_probe(deps, res, include_counts=include_counts)
                if model_info is not None:
                    default_models[res.availability.provider_id] = model_info
                enriched_results.append(enriched)

        spawn_contract_by_id = cast(
            dict[str, tuple[list[str], list[dict[str, object]], list[dict[str, object]]]],
            deps.cached_provider_probe(
                ("provider-spawn-contracts", str(deps.home), path_env, provider),
                deps.provider_probe_cache_seconds,
                lambda: load_spawn_contracts(results),
                force_refresh=force_refresh,
            ),
        )
        providers: list[dict[str, object]] = []
        for res in enriched_results:
            row_payload = detail_fn(res)
            dm, dm_exact, dm_src = default_models.get(res.availability.provider_id, (None, None, None))
            row_payload["default_model"] = dm
            row_payload["default_model_is_exact"] = dm_exact
            row_payload["default_model_source"] = dm_src
            sb, sp, sd = spawn_contract_by_id.get(res.availability.provider_id, ([], [], []))
            row_payload["spawn_backends"] = list(sb)
            row_payload["spawn_profiles"] = list(sp)
            row_payload["spawn_setup_diagnostics"] = list(sd)
            providers.append(row_payload)

        ts = deps.time_now()
        snapshot = snapshot_fn(enriched_results, observed_at=ts)
        payload: dict[str, object] = {
            "ok": True, "schema_version": 2, "providers": providers, "snapshot": snapshot, "ts": ts,
        }
        excluded_set = deps.excluded_provider_ids()
        depth_by_id = {
            res.availability.provider_id: cast(object, getattr(res.descriptor, "adapter_depth", "deep"))
            for res in enriched_results
        }
        models_memo: dict[tuple[str, str | None], list[object]] = {}
        snap_providers = cast(list[dict[str, object]], snapshot.get("providers") or [])
        for row in list(providers) + list(snap_providers):
            row_id = str(row.get("provider_id") or row.get("provider") or "")
            row["included"] = row_id not in excluded_set
            default_model_val = default_models.get(row_id, (None, None, None))[0]
            if "default_model" not in row:
                row["default_model"] = default_model_val
            memo_key = (row_id, default_model_val)
            discovered = models_memo.get(memo_key)
            if discovered is None:
                discovered = list(
                    deps.discover_provider_available_models(row_id, default_model=default_model_val),
                )
                models_memo[memo_key] = discovered
            row["available_models"] = list(discovered)
            sb, sp, sd = spawn_contract_by_id.get(row_id, ([], [], []))
            row["spawn_backends"] = list(sb)
            row["spawn_profiles"] = list(sp)
            row["spawn_setup_diagnostics"] = list(sd)
            row["adapter_depth"] = depth_by_id.get(row_id, "deep")
        payload["excluded"] = sorted(excluded_set)
        return payload

    if include_counts:
        if force_refresh:
            payload_out = cast(
                dict[str, object],
                deps.cached_runtime_snapshot(
                    cache_key, deps.provider_status_cache_seconds, load_provider_status,
                    force_refresh=True,
                ),
            )
        else:
            payload_out = cast(
                dict[str, object],
                deps.cached_runtime_snapshot(
                    cache_key, deps.provider_status_cache_seconds, load_provider_status,
                ),
            )
    else:
        payload_out = cast(
            dict[str, object],
            deps.cached_provider_probe(
                cache_key, deps.provider_probe_cache_seconds, load_provider_status,
                force_refresh=force_refresh,
            ),
        )

    excluded_set = deps.excluded_provider_ids()
    payload_out["excluded"] = sorted(excluded_set)
    if not include_details:
        payload_out["providers"] = []
    raw_snap = payload_out.get("snapshot")
    snap_rows = (
        cast(list[dict[str, object]], cast(Mapping[str, object], raw_snap).get("providers") or [])
        if isinstance(raw_snap, Mapping)
        else []
    )
    for row in list(cast(list[dict[str, object]], payload_out["providers"])) + list(snap_rows):
        row_id = str(row.get("provider_id") or row.get("provider") or "")
        row["included"] = row_id not in excluded_set
    deps.send_json(handler, payload_out)


@dataclass(frozen=True, slots=True)
class ProviderVisibilityPostDeps:
    read_body: Callable[[], bytes | None]
    send_json: Callable[..., None]
    providers_visibility_rows: Callable[[], tuple[list[MutableMapping[str, object]], list[str]]]
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None]
    finalize_receipted_mutation: Callable[..., MutableMapping[str, object]]
    known_agent_provider_ids: Callable[[], Collection[str]]
    unknown_provider_payload: Callable[[str], Mapping[str, object]]
    provider_visibility_set_included: Callable[..., Iterable[str]] | None
    bump_catalog_epoch: Callable[[], None]
    home: Path


def handle_providers_visibility_post(
    handler: object, *, deps: ProviderVisibilityPostDeps
) -> None:
    raw = deps.read_body() or b"{}"
    mutation = deps.begin_receipted_mutation(
        handler,
        receipt_scope="provider_visibility",
        action_kind="provider_visibility",
        material=raw,
        action_label="provider visibility changes",
    )
    if mutation is None:
        return

    def finish(
        *,
        state: str,
        status: int,
        error_code: str | None = None,
        error_message: str | None = None,
        excluded: list[str] | None = None,
        providers: list[MutableMapping[str, object]] | None = None,
        audit_action: Mapping[str, object] | None = None,
    ) -> None:
        fields: dict[str, object] = {}
        if excluded is not None:
            fields["excluded"] = excluded
        if providers is not None:
            fields["providers"] = providers
        receipt = deps.finalize_receipted_mutation(
            mutation,
            state=state,
            http_status=status,
            backend="provider_visibility_store",
            error_code=error_code,
            error_message=error_message,
            fields=fields or None,
            audit_action=audit_action,
        )
        body: dict[str, object] = {"ok": state == "applied", "receipt": receipt, **fields}
        if error_code:
            body["error"] = {
                "code": error_code,
                "message": error_message or error_code.replace("_", " "),
            }
        deps.send_json(body, status=status)

    if deps.provider_visibility_set_included is None:
        finish(
            state="failed", status=503,
            error_code="provider_registry_unavailable",
            error_message="Provider visibility is unavailable",
        )
        return
    try:
        decoded = cast(object, json.loads(raw))
    except json.JSONDecodeError:
        finish(
            state="rejected", status=400,
            error_code="invalid_request", error_message="body must be JSON",
        )
        return
    if not isinstance(decoded, dict):
        finish(
            state="rejected", status=400,
            error_code="invalid_request", error_message="body must be a JSON object",
        )
        return
    payload = cast(Mapping[str, object], decoded)
    provider = str(payload.get("provider") or "").strip().lower()
    included = payload.get("included")
    if provider not in deps.known_agent_provider_ids():
        raw_err = deps.unknown_provider_payload(provider).get("error")
        unknown_err: Mapping[str, object] = (
            cast(Mapping[str, object], raw_err) if isinstance(raw_err, Mapping) else {}
        )
        finish(
            state="rejected", status=400,
            error_code=str(unknown_err.get("code") or "unknown_provider"),
            error_message=str(unknown_err.get("message") or "unknown provider"),
        )
        return
    if not isinstance(included, bool):
        finish(
            state="rejected", status=400,
            error_code="invalid_request", error_message="included must be true or false",
        )
        return
    audit_action: dict[str, object] = {
        "type": "provider_visibility", "provider": provider, "included": included,
    }
    try:
        excluded = sorted(deps.provider_visibility_set_included(provider, included, home=deps.home))
    except OSError as exc:
        outcome_unknown = bool(getattr(exc, "outcome_unknown", False))
        finish(
            state="indeterminate" if outcome_unknown else "failed", status=500,
            error_code="visibility_outcome_unknown" if outcome_unknown else "visibility_write_failed",
            error_message=str(exc)[:200],
            audit_action={**audit_action, "error": str(exc)[:120]},
        )
        return
    deps.bump_catalog_epoch()
    rows, _ = deps.providers_visibility_rows()
    finish(state="applied", status=200, excluded=excluded, providers=rows, audit_action=audit_action)
