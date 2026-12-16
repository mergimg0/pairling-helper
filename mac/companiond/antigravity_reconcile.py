"""Antigravity (`agy`) terminal session reconciliation and stand-in promotion."""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}

_STANDIN_PRESERVE_KEYS = (
    "broker_id", "broker_native_id", "broker_socket", "broker_owner_pid",
    "launch_native_id", "first_prompt", "transcript_state", "terminal_log",
    "capture_backend", "terminal_source", "capture_id", "spawned_by",
    "launch_strategy", "launch_visibility", "spawn_action_id", "spawn_body_hash",
    "source_install_id", "model", "terminal_title", "terminal_owner_pid",
    "terminal_owner_process_started_at",
)
_PROMOTED_INHERIT_KEYS = (
    "broker_id", "broker_native_id", "broker_socket", "broker_owner_pid",
    "launch_native_id", "first_prompt", "transcript_state", "terminal_log",
    "capture_backend", "terminal_source", "capture_id", "spawned_by", "launch_strategy",
    "launch_visibility", "spawn_action_id", "spawn_body_hash", "source_install_id",
    "model", "terminal_owner_pid", "terminal_owner_process_started_at",
)


def _int_or(value: object, default: int = 0) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value)
    return default


def _float_or(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        with suppress(ValueError):
            return float(value)
    return default


class _PtyBrokerLike(Protocol):
    def register_alias(self, alias: str, broker_id: str) -> object: ...


@dataclass(frozen=True, slots=True)
class AntigravityReconcileDeps:
    home: Path
    pty_broker: _PtyBrokerLike | None
    rechecked_pids: set[int]
    terminal_scan_lock: threading.Lock
    terminal_scan_cache: MutableMapping[str, object]
    open_conversations: Callable[..., Mapping[int, str] | None] | None
    scan_antigravity_process_rows: Callable[[], tuple[bool, list[_Row], Mapping[int, Mapping[str, object]]]]
    agent_registry_live: Callable[..., list[_Row]]
    normalize_terminal_tty: Callable[[str], str]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    default_model: Callable[..., str | None]
    is_antigravity_cli_argv: Callable[[Sequence[str]], bool]
    process_start_epoch: Callable[[int], float | None]
    recover_prior_process_tty: Callable[[int, float, Mapping[str, object] | None], str]
    resumed_conversation_from_argv: Callable[[Sequence[str]], str | None] | None
    refresh_device_catalog_ambient_truth: Callable[..., None]
    terminal_native_id: Callable[[str, str, float], str]
    agent_registry_get: Callable[[str, str], _Row | None]
    terminal_binding: Callable[..., tuple[str, int, float]]
    owner_metadata_matches: Callable[[Mapping[str, object], int, float], bool]
    agent_registry_upsert: Callable[..., object]
    conversation_facts: Callable[..., Mapping[str, object]]
    transcript_path: Callable[..., Path | None]
    qualified_session_id: Callable[[str, str], str]
    is_callable_unpatched: Callable[[object], bool]
    scan_provider_process_rows_ref: object
    process_alive: Callable[[int], bool]
    broker_row_is_preserved: Callable[[str, Mapping[str, object], int], bool]
    agent_registry_mark_closed: Callable[[str, str], object]
    time_now: Callable[[], float]
    monotonic: Callable[[], float]
    rechecked_pids_lock: threading.Lock | None = None
    rechecked_pids_max: int = 1024


def antigravity_reconcile_sessions(deps: AntigravityReconcileDeps) -> None:
    if deps.open_conversations is None:
        return
    scan_ok, processes, process_snapshot = deps.scan_antigravity_process_rows()
    if not scan_ok:
        return
    held = deps.open_conversations([_int_or(p.get("pid")) for p in processes], home=deps.home)
    if held is None:
        return

    prior_live = deps.agent_registry_live("antigravity", limit=1000)
    prior_by_pid: dict[int, _Row] = {}
    standin_by_pid: dict[int, _Row] = {}
    standin_by_tty: dict[str, _Row] = {}
    for old_row in prior_live:
        old_native = str(old_row.get("native_id") or "")
        old_pid = _int_or(old_row.get("pid"))
        if old_pid > 0 and (old_pid not in prior_by_pid or not old_native.startswith("terminal-")):
            prior_by_pid[old_pid] = old_row
        if not old_native.startswith("terminal-"):
            continue
        old_tty = deps.normalize_terminal_tty(str(old_row.get("terminal_tty") or ""))
        old_prov_tty = deps.normalize_terminal_tty(
            str(deps.registry_metadata_from_row(old_row).get("provider_tty") or ""),
        )
        if old_pid > 0:
            standin_by_pid[old_pid] = old_row
        if old_tty:
            standin_by_tty[old_tty] = old_row
        if old_prov_tty:
            standin_by_tty[old_prov_tty] = old_row

    configured_model = deps.default_model(home=deps.home)
    live_ids: set[str] = set()
    active_pids: set[int] = set()
    scanned_rows: list[dict[str, object]] = []
    for process in processes:
        raw_argv = process.get("argv")
        argv = [str(a) for a in cast(Sequence[object], raw_argv)] if isinstance(raw_argv, Sequence) else []
        if argv and not deps.is_antigravity_cli_argv(argv):
            continue
        pid = _int_or(process.get("pid"))
        started_at = deps.process_start_epoch(pid) or _float_or(process.get("started_at"))
        prior_for_pid = standin_by_pid.get(pid) or prior_by_pid.get(pid)
        tty = deps.normalize_terminal_tty(str(process.get("tty") or ""))
        if not tty:
            tty = deps.recover_prior_process_tty(pid, started_at, prior_for_pid)
        project = str(process.get("project") or "") or str((prior_for_pid or {}).get("project") or "")
        native_id = held.get(pid)
        if not native_id and deps.resumed_conversation_from_argv is not None:
            native_id = deps.resumed_conversation_from_argv(argv)

        if not native_id:
            schedule_recheck = False
            if deps.time_now() - started_at < 30:
                lock_ctx = deps.rechecked_pids_lock if deps.rechecked_pids_lock is not None else nullcontext()
                with lock_ctx:
                    if pid not in deps.rechecked_pids:
                        if len(deps.rechecked_pids) >= deps.rechecked_pids_max:
                            deps.rechecked_pids.clear()
                        deps.rechecked_pids.add(pid)
                        schedule_recheck = True
            if schedule_recheck:
                recheck = threading.Timer(
                    3.0, deps.refresh_device_catalog_ambient_truth, kwargs={"force": True},
                )
                recheck.daemon = True
                recheck.start()
            if not tty:
                continue
            prior_standin_pid = standin_by_pid.get(pid)
            if prior_standin_pid is not None and deps.recover_prior_process_tty(pid, started_at, prior_standin_pid):
                native_id = str(prior_standin_pid.get("native_id") or "")
            if not native_id:
                native_id = deps.terminal_native_id(tty, project, started_at)
            live_ids.add(native_id)
            active_pids.add(pid)
            default_scope = f"antigravity-proc:{pid}:{int(started_at or 0)}"
            existing = deps.agent_registry_get("antigravity", native_id)
            existing_meta: Mapping[str, object] = (
                deps.registry_metadata_from_row(existing) if existing else _EMPTY_MAP
            )
            prior_meta: Mapping[str, object] = (
                deps.registry_metadata_from_row(prior_for_pid) if prior_for_pid else _EMPTY_MAP
            )
            standin_broker = str(
                (existing or {}).get("broker_id") or existing_meta.get("broker_id")
                or (prior_for_pid or {}).get("broker_id") or prior_meta.get("broker_id") or "",
            )
            term_tty, owner_pid, owner_started = deps.terminal_binding(
                pid, tty, process_snapshot, existing, prior_for_pid, broker_owned=bool(standin_broker),
            )
            scanned_rows.append({
                "pid": pid, "tty": tty, "provider_tty": tty, "terminal_tty": term_tty,
                "terminal_owner_pid": owner_pid, "terminal_owner_process_started_at": owner_started,
                "project": project, "started_at": started_at, "native_id": native_id,
                "identity_probe_state": "exact",
            })
            if existing is not None and existing.get("closed_at") is None:
                send_scope_id = str(
                    existing.get("send_scope_id") or existing_meta.get("send_scope_id") or default_scope,
                )
            elif existing is not None and existing.get("closed_at") is not None:
                send_scope_id = f"{default_scope}:{int(deps.time_now() * 1000)}"
            else:
                send_scope_id = default_scope
            if (
                existing is not None and existing.get("closed_at") is None
                and _int_or(existing.get("pid")) == pid
                and str(existing.get("terminal_tty") or "") == term_tty
                and str(existing_meta.get("provider_tty") or "") == tty
                and deps.owner_metadata_matches(existing_meta, owner_pid, owner_started)
                and str(existing.get("state") or "") == "idle"
                and existing_meta.get("terminal_only") is True
            ):
                continue
            src_meta = {**prior_meta, **existing_meta}
            preserved = {k: src_meta[k] for k in _STANDIN_PRESERVE_KEYS if src_meta.get(k) is not None}
            standin_meta: dict[str, object] = {
                **preserved, "terminal_only": True, "process_started_at": started_at,
                "provider_tty": tty, "send_scope_id": send_scope_id,
                "source": "antigravity_terminal_process", "discovered_by": "process_scan",
                **({"model": configured_model} if configured_model and "model" not in preserved else {}),
            }
            if term_tty != tty and owner_pid > 0 and owner_started > 0:
                standin_meta["terminal_owner_pid"] = owner_pid
                standin_meta["terminal_owner_process_started_at"] = owner_started
            else:
                _ = standin_meta.pop("terminal_owner_pid", None)
                _ = standin_meta.pop("terminal_owner_process_started_at", None)
            _ = deps.agent_registry_upsert(
                "antigravity", native_id, project, pid=pid, terminal_tty=term_tty, state="idle",
                metadata=standin_meta, working_on=str((existing or _EMPTY_MAP).get("working_on") or ""),
            )
            continue

        live_ids.add(native_id)
        active_pids.add(pid)
        facts = deps.conversation_facts(native_id, home=deps.home)
        if not project:
            project = str(facts.get("project") or "")
        title = str(facts.get("title") or "")
        state = "thinking" if facts.get("state") == "thinking" else "idle"
        resolved_tr = deps.transcript_path(native_id, home=deps.home)
        session_path_str = str(resolved_tr) if resolved_tr is not None else ""

        existing = deps.agent_registry_get("antigravity", native_id)
        existing_meta = deps.registry_metadata_from_row(existing) if existing else _EMPTY_MAP
        prior_standin = standin_by_pid.get(pid) or (standin_by_tty.get(tty) if tty else None)
        standin_meta_src: Mapping[str, object] = (
            deps.registry_metadata_from_row(prior_standin) if prior_standin else _EMPTY_MAP
        )
        default_scope = f"antigravity-proc:{pid}:{int(started_at or 0)}"
        send_scope_id = str(
            (existing or {}).get("send_scope_id") or existing_meta.get("send_scope_id")
            or (prior_standin or {}).get("send_scope_id") or standin_meta_src.get("send_scope_id")
            or default_scope,
        )
        broker_id = str(
            (existing or {}).get("broker_id") or existing_meta.get("broker_id")
            or (prior_standin or {}).get("broker_id") or standin_meta_src.get("broker_id") or "",
        )
        term_tty, owner_pid, owner_started = deps.terminal_binding(
            pid, tty, process_snapshot, existing, prior_standin, broker_owned=bool(broker_id),
        )
        scanned_rows.append({
            "pid": pid, "tty": tty, "provider_tty": tty, "terminal_tty": term_tty,
            "terminal_owner_pid": owner_pid, "terminal_owner_process_started_at": owner_started,
            "project": project, "started_at": started_at, "native_id": native_id,
            "identity_probe_state": "exact",
        })
        if (
            existing is not None and existing.get("closed_at") is None
            and _int_or(existing.get("pid")) == pid
            and str(existing.get("terminal_tty") or "") == term_tty
            and (not tty or str(existing_meta.get("provider_tty") or "") == tty)
            and deps.owner_metadata_matches(existing_meta, owner_pid, owner_started)
            and str(existing.get("state") or "") == state
            and str(existing.get("working_on") or "") == title
            and str(existing_meta.get("session_path") or "") == session_path_str
            and existing_meta.get("terminal_only") is not True
        ):
            continue
        inherited = {
            k: standin_meta_src[k] for k in _PROMOTED_INHERIT_KEYS if standin_meta_src.get(k) is not None
        }
        merged_meta: dict[str, object] = {
            **inherited,
            **{k: v for k, v in existing_meta.items() if k != "terminal_only"},
            "process_started_at": started_at, "source": "antigravity_presence_lock",
            "discovered_by": "process_scan", "send_scope_id": send_scope_id,
        }
        prior_standin_native = str((prior_standin or {}).get("native_id") or "")
        if prior_standin_native.startswith("terminal-"):
            merged_meta["standin_native_id"] = prior_standin_native
        if tty:
            merged_meta["provider_tty"] = tty
        if term_tty != tty and owner_pid > 0 and owner_started > 0:
            merged_meta["terminal_owner_pid"] = owner_pid
            merged_meta["terminal_owner_process_started_at"] = owner_started
        else:
            _ = merged_meta.pop("terminal_owner_pid", None)
            _ = merged_meta.pop("terminal_owner_process_started_at", None)
        if broker_id:
            merged_meta["broker_id"] = broker_id
        if session_path_str:
            merged_meta["session_path"] = session_path_str
        if title:
            merged_meta["terminal_title"] = title
        elif configured_model and "model" not in merged_meta:
            merged_meta["model"] = configured_model
        _ = deps.agent_registry_upsert(
            "antigravity", native_id, project, pid=pid, terminal_tty=term_tty, state=state,
            metadata=merged_meta, working_on=title,
        )
        if broker_id and deps.pty_broker is not None:
            with suppress(Exception):
                _ = deps.pty_broker.register_alias(
                    deps.qualified_session_id("antigravity", native_id), broker_id,
                )

    lock_ctx = deps.rechecked_pids_lock if deps.rechecked_pids_lock is not None else nullcontext()
    with lock_ctx:
        deps.rechecked_pids.intersection_update(_int_or(p.get("pid")) for p in processes)
    if (
        deps.is_callable_unpatched(subprocess.run)
        and deps.is_callable_unpatched(deps.scan_provider_process_rows_ref)
        and deps.is_callable_unpatched(deps.open_conversations)
    ):
        with deps.terminal_scan_lock:
            deps.terminal_scan_cache["ts"] = deps.monotonic()
            deps.terminal_scan_cache["home"] = str(deps.home)
            deps.terminal_scan_cache["rows"] = [dict(r) for r in scanned_rows]
    for row in prior_live:
        nid = str(row.get("native_id") or "")
        if nid and nid not in live_ids:
            row_pid = _int_or(row.get("pid"))
            if (
                row_pid > 0 and row_pid not in active_pids and deps.process_alive(row_pid)
                and deps.broker_row_is_preserved(nid, row, row_pid)
            ):
                continue
            _ = deps.agent_registry_mark_closed("antigravity", nid)
