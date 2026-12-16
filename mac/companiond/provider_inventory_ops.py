"""Provider process scanning and OMP terminal inventory construction."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_TTY_FULL_RE = re.compile(r"/dev/ttys[0-9]{3,}")


def _text(value: object) -> str:
    return str(value or "").strip()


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


class _OmpTerminalRecordLike(Protocol):
    terminal_tty: str
    record_mtime: float
    native_id: str
    project: str
    session_path: str
    session_id: str
    title: str
    fresh: bool


@dataclass(frozen=True, slots=True)
class ProviderInventoryDeps:
    scan_process_snapshot: Callable[[], tuple[bool, Mapping[int, Mapping[str, object]]]]
    lossy_command_may_be_provider_entrypoint: Callable[[str, str], bool]
    process_argv: Callable[[int], tuple[bool, list[str]]]
    is_claude_cli_argv: Callable[[Sequence[str]], bool]
    is_codex_cli_argv: Callable[[Sequence[str]], bool]
    is_omp_cli_argv: Callable[[Sequence[str]], bool]
    is_antigravity_cli_argv: Callable[[Sequence[str]], bool]
    process_stdio_tty_evidence: Callable[[Sequence[int]], tuple[bool, Mapping[int, Mapping[str, object]]]]
    snapshot_process_is_foreground: Callable[[Mapping[str, object]], bool]
    process_cwds: Callable[[Sequence[int]], tuple[bool, Mapping[int, str]]]
    process_executable_paths: Callable[[Sequence[int]], tuple[bool, Mapping[int, str]]]
    omp_process_executable_matches_invocation: Callable[[str, str], bool]
    snapshot_terminal_script_owner: Callable[[Mapping[int, Mapping[str, object]], int], Mapping[str, object] | None]
    omp_terminal_session_records: Callable[..., Sequence[_OmpTerminalRecordLike]]
    omp_argv_resumes_session: Callable[[Sequence[str], str], bool]
    omp_session_runtime_metadata: Callable[[Path], Mapping[str, object]]
    omp_terminal_native_id: Callable[[Mapping[str, object]], str]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    normalized_send_scope_id: Callable[[str, object], str]
    safe_agent_native_id: Callable[[str], bool]
    qualified_session_id: Callable[[str, str], str]
    scan_provider_process_rows_fn: Callable[[str], tuple[bool, list[_Row]]]
    direct_terminal_binding_is_verified: Callable[..., bool]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object]
    broker_runtime_relation: Callable[[], str]
    broker_pid: Callable[[object], int]
    broker_slave_tty: Callable[[object], str]
    broker_supports_current_atomic_control: Callable[[str], bool]
    time_now: Callable[[], float]


def _argv_matches_provider(deps: ProviderInventoryDeps, pid: ProviderId, argv: Sequence[str]) -> bool:
    match pid:
        case ProviderId.CLAUDE:
            return deps.is_claude_cli_argv(argv)
        case ProviderId.CODEX:
            return deps.is_codex_cli_argv(argv)
        case ProviderId.OMP:
            return deps.is_omp_cli_argv(argv)
        case ProviderId.ANTIGRAVITY:
            return deps.is_antigravity_cli_argv(argv)


def scan_provider_process_rows(
    deps: ProviderInventoryDeps, provider: str, *, include_snapshot: bool = False,
) -> tuple[bool, list[_Row]] | tuple[bool, list[_Row], Mapping[int, Mapping[str, object]]]:
    empty_snap: Mapping[int, Mapping[str, object]] = {}
    parsed_pid = ProviderId.parse(provider)
    if parsed_pid is None:
        return (False, [], empty_snap) if include_snapshot else (False, [])
    snapshot_ok, snapshot = deps.scan_process_snapshot()
    if not snapshot_ok:
        return (False, [], empty_snap) if include_snapshot else (False, [])

    raw_candidates: list[dict[str, object]] = []
    for process in snapshot.values():
        command = str(process.get("command") or "")
        if not deps.lossy_command_may_be_provider_entrypoint(command, provider):
            continue
        fixture_argv = process.get("fixture_argv")
        if bool(process.get("legacy_fixture_format")):
            if not isinstance(fixture_argv, list) or not fixture_argv:
                return (False, [], empty_snap) if include_snapshot else (False, [])
            argv = [str(a) for a in cast(list[object], fixture_argv)]
        else:
            argv_ok, argv = deps.process_argv(_int_or(process.get("pid")))
            if not argv_ok:
                return (False, [], empty_snap) if include_snapshot else (False, [])
        if not _argv_matches_provider(deps, parsed_pid, argv):
            continue
        raw_candidates.append({
            "pid": _int_or(process.get("pid")),
            "ppid": _int_or(process.get("ppid")),
            "state": str(process.get("state") or ""),
            "process_group_id": _int_or(process.get("process_group_id")),
            "foreground_process_group_id": _int_or(process.get("foreground_process_group_id")),
            "job_control_observed": bool(process.get("job_control_observed")),
            "tty": str(process.get("tty") or ""),
            "started_at": _float_or(process.get("started_at")),
            "command": shlex.join(argv),
            "argv": argv,
            "legacy_fixture_format": bool(process.get("legacy_fixture_format")),
            "ppid_observed": bool(process.get("ppid_observed")),
        })

    stdio_pids = [
        _int_or(c.get("pid")) for c in raw_candidates
        if not c["tty"] or (parsed_pid is ProviderId.CLAUDE and not bool(c.get("legacy_fixture_format")))
    ]
    stdio_ok, stdio_by_pid = deps.process_stdio_tty_evidence(stdio_pids)
    if not stdio_ok:
        return (False, [], empty_snap) if include_snapshot else (False, [])

    candidates: list[dict[str, object]] = []
    for raw_c in raw_candidates:
        pid = _int_or(raw_c.get("pid"))
        tty = str(raw_c["tty"])
        fg_eligible = deps.snapshot_process_is_foreground(raw_c)
        if parsed_pid is ProviderId.CLAUDE and not bool(raw_c.get("legacy_fixture_format")):
            ev = stdio_by_pid.get(pid)
            if ev is None:
                continue
            ev_tty = str(ev["tty"])
            if tty and tty != ev_tty:
                continue
            tty = ev_tty
            control_eligible = bool(ev["control_eligible"]) and fg_eligible
        elif not tty:
            ev = stdio_by_pid.get(pid)
            if ev is None:
                continue
            tty = str(ev["tty"])
            control_eligible = bool(ev["control_eligible"]) and fg_eligible
        else:
            control_eligible = fg_eligible
        candidates.append({
            "pid": pid, "ppid": _int_or(raw_c.get("ppid")),
            "state": str(raw_c.get("state") or ""),
            "process_group_id": _int_or(raw_c.get("process_group_id")),
            "foreground_process_group_id": _int_or(raw_c.get("foreground_process_group_id")),
            "job_control_observed": bool(raw_c.get("job_control_observed")),
            "tty": tty, "started_at": _float_or(raw_c.get("started_at")),
            "command": str(raw_c["command"]),
            "argv": list(cast(list[str], raw_c.get("argv") or [])),
            "control_eligible": control_eligible,
            "ppid_observed": bool(raw_c.get("ppid_observed")),
        })

    cwd_ok, cwd_by_pid = deps.process_cwds([_int_or(c.get("pid")) for c in candidates])
    if not cwd_ok:
        return (False, [], empty_snap) if include_snapshot else (False, [])
    exec_by_pid: Mapping[int, str] = {}
    if parsed_pid is ProviderId.OMP:
        exec_ok, exec_by_pid = deps.process_executable_paths([_int_or(c.get("pid")) for c in candidates])
        if not exec_ok:
            return (False, [], empty_snap) if include_snapshot else (False, [])
    rows: list[_Row] = [
        {
            **c,
            "project": cwd_by_pid[_int_or(c.get("pid"))],
            **({"executable_path": exec_by_pid[_int_or(c.get("pid"))]} if parsed_pid is ProviderId.OMP else {}),
        }
        for c in candidates
    ]
    if include_snapshot:
        return True, rows, snapshot
    return True, rows


def omp_provider_inventory_from_process_rows(
    deps: ProviderInventoryDeps,
    process_rows: Sequence[Mapping[str, object]],
    *,
    home: Path | None = None,
    process_snapshot: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:  # allow-wire-dict
    checked_at = deps.time_now()
    resolved_home = home or Path.home()
    candidates_by_tty: dict[str, list[dict[str, object]]] = {}
    for raw_proc in process_rows:
        raw_argv = raw_proc.get("argv")
        if isinstance(raw_argv, list):
            argv = [str(a) for a in cast(list[object], raw_argv)]
        else:
            try:
                argv = shlex.split(str(raw_proc.get("command") or ""))
            except ValueError:
                continue
        if not deps.is_omp_cli_argv(argv):
            continue
        exec_path = str(raw_proc.get("executable_path") or "")
        if not exec_path or not deps.omp_process_executable_matches_invocation(exec_path, argv[0]):
            continue
        tty = str(raw_proc.get("tty") or "")
        pid = _int_or(raw_proc.get("pid"))
        started_at = _float_or(raw_proc.get("started_at"))
        project = str(raw_proc.get("project") or "")
        proc: dict[str, object] = dict(raw_proc)
        proc["provider_tty"] = tty
        proc["terminal_tty"] = tty
        proc["argv"] = argv
        owner = (
            deps.snapshot_terminal_script_owner(process_snapshot, pid)
            if process_snapshot is not None
            else None
        )
        if owner is not None:
            o_tty = str(owner.get("tty") or "")
            o_pid = _int_or(owner.get("pid"))
            o_start = _float_or(owner.get("started_at"))
            if _TTY_FULL_RE.fullmatch(o_tty) is not None and o_pid > 0 and o_start > 0:
                proc["terminal_tty"] = o_tty
                proc["terminal_owner_pid"] = o_pid
                proc["terminal_owner_process_started_at"] = o_start
        if not tty or pid <= 0 or started_at <= 0 or not project:
            continue
        candidates_by_tty.setdefault(tty, []).append(proc)

    terminals: list[dict[str, object]] = []
    for record in deps.omp_terminal_session_records(home=resolved_home):
        candidates = candidates_by_tty.get(record.terminal_tty) or []
        if len(candidates) != 1:
            continue
        proc = candidates[0]
        p_started = _float_or(proc.get("started_at"))
        if p_started <= 0:
            continue
        proc_argv = cast(list[str], proc["argv"])
        resumed = (
            record.record_mtime < p_started
            and deps.omp_argv_resumes_session(proc_argv, record.native_id)
        )
        if record.record_mtime < p_started and not resumed:
            continue
        try:
            proc_project = os.path.realpath(str(proc.get("project") or ""))
        except OSError:
            continue
        if proc_project != record.project:
            continue
        rt_meta = deps.omp_session_runtime_metadata(Path(record.session_path))
        pid_val = _int_or(proc.get("pid"))
        terminals.append({
            "provider": "omp", "session_id": record.session_id, "native_id": record.native_id,
            "project": record.project, "title": record.title,
            "output_path": record.session_path, "session_path": record.session_path,
            "terminal_tty": str(proc.get("terminal_tty") or record.terminal_tty),
            "tty": str(proc.get("provider_tty") or record.terminal_tty),
            "provider_tty": str(proc.get("provider_tty") or record.terminal_tty),
            "terminal_owner_pid": _int_or(proc.get("terminal_owner_pid")),
            "terminal_owner_process_started_at": _float_or(proc.get("terminal_owner_process_started_at")),
            "executable_path": str(proc.get("executable_path") or ""),
            "pid": pid_val, "provider_pid": pid_val,
            "process_started_at": p_started, "started_at": p_started,
            "command": str(proc.get("command") or shlex.join(proc_argv)),
            "identity_probe_state": "exact", "can_control": True,
            "record_mtime": record.record_mtime, "resumed_by_command": resumed,
            "record_fresh": record.fresh, "identity_probe_reason": None,
            "source": "omp_terminal_record",
            "model": rt_meta.get("model"), "effort": rt_meta.get("effort"),
        })

    matched_ttys = {str(t.get("tty") or "") for t in terminals}
    for tty, candidates in candidates_by_tty.items():
        if tty in matched_ttys or len(candidates) != 1:
            continue
        proc = candidates[0]
        if not bool(proc.get("control_eligible", True)) or _TTY_FULL_RE.fullmatch(tty) is None:
            continue
        pid_val = _int_or(proc.get("pid"))
        p_started = _float_or(proc.get("started_at"))
        try:
            project = os.path.realpath(str(proc.get("project") or ""))
        except OSError:
            continue
        if pid_val <= 0 or p_started <= 0 or not project:
            continue
        native_id = deps.omp_terminal_native_id(proc)
        proc_argv = cast(list[str], proc["argv"])
        terminals.append({
            "provider": "omp", "session_id": native_id, "native_id": native_id,
            "project": project, "title": "Live OMP terminal",
            "output_path": "", "session_path": "",
            "terminal_tty": str(proc.get("terminal_tty") or tty),
            "tty": str(proc.get("provider_tty") or tty),
            "provider_tty": str(proc.get("provider_tty") or tty),
            "terminal_owner_pid": _int_or(proc.get("terminal_owner_pid")),
            "terminal_owner_process_started_at": _float_or(proc.get("terminal_owner_process_started_at")),
            "executable_path": str(proc.get("executable_path") or ""),
            "pid": pid_val, "provider_pid": pid_val,
            "process_started_at": p_started, "started_at": p_started,
            "command": str(proc.get("command") or shlex.join(proc_argv)),
            "identity_probe_state": "exact", "can_control": True,
            "record_mtime": 0.0, "record_fresh": False,
            "identity_probe_reason": "transcript_identity_unavailable",
            "source": "omp_terminal_process", "terminal_only": True,
            "model": None, "effort": None,
        })

    counts: dict[str, int] = {}
    for term in terminals:
        nid = str(term.get("native_id") or "")
        counts[nid] = counts.get(nid, 0) + 1
    for term in terminals:
        if counts.get(str(term.get("native_id") or ""), 0) > 1:
            term["identity_probe_state"] = "ambiguous"
            term["can_control"] = False
    return {
        "provider": "omp", "terminals": terminals, "rows": terminals, "checked_at": checked_at,
        "probe_state": "exact", "probe_reason": None, "membership_complete": True,
    }


def omp_pairling_pending_terminal(
    deps: ProviderInventoryDeps,
    registry_row: Mapping[str, object] | None,
    process_rows: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object] | None:  # allow-wire-dict
    if (
        not isinstance(registry_row, Mapping)
        or registry_row.get("closed_at") is not None
        or _text(registry_row.get("provider")).lower() != "omp"
    ):
        return None
    native_id = str(registry_row.get("native_id") or "")
    project = str(registry_row.get("project") or "")
    pid = _int_or(registry_row.get("pid"))
    stored_tty = str(registry_row.get("terminal_tty") or "")
    metadata = deps.registry_metadata_from_row(registry_row)
    expected_started = _float_or(metadata.get("process_started_at"), -1.0)
    expected_provider_tty = str(metadata.get("provider_tty") or stored_tty)
    send_scope_id = deps.normalized_send_scope_id("omp", metadata.get("send_scope_id"))
    if (
        not native_id.startswith("pending-")
        or not deps.safe_agent_native_id(native_id)
        or not project
        or pid <= 0
        or expected_started <= 0
        or _TTY_FULL_RE.fullmatch(expected_provider_tty) is None
        or (stored_tty and _TTY_FULL_RE.fullmatch(stored_tty) is None)
        or metadata.get("spawned_by") != "pairling"
        or metadata.get("identity_probe_state") != "pairling_pending_process"
        or str(metadata.get("pending_native_id") or "") != native_id
        or send_scope_id != deps.qualified_session_id("omp", native_id)
    ):
        return None

    candidates: Sequence[Mapping[str, object]]
    if process_rows is None:
        ok, scanned = deps.scan_provider_process_rows_fn("omp")
        if not ok:
            return None
        candidates = scanned
    else:
        candidates = process_rows

    matches: list[Mapping[str, object]] = []
    for cand in candidates:
        if _int_or(cand.get("pid")) != pid:
            continue
        cand_tty = str(cand.get("provider_tty") or cand.get("tty") or cand.get("terminal_tty") or "")
        if cand_tty != expected_provider_tty:
            continue
        if not bool(cand.get("control_eligible", cand.get("can_control", True))):
            continue
        cand_started = _float_or(cand.get("process_started_at") or cand.get("started_at"))
        try:
            projects_match = os.path.realpath(str(cand.get("project") or "")) == os.path.realpath(project)
        except OSError:
            continue
        if cand_started <= 0 or abs(cand_started - expected_started) > 2 or not projects_match:
            continue
        if (
            stored_tty
            and stored_tty != expected_provider_tty
            and not deps.direct_terminal_binding_is_verified(
                registry_row, "omp", pid, provider_tty=expected_provider_tty,
            )
        ):
            continue
        matches.append(cand)
    if len(matches) != 1:
        return None

    cand = matches[0]
    broker_id = deps.normalized_send_scope_id("omp", metadata.get("broker_id"))
    broker_session = (
        deps.registry_owned_broker_session("omp", native_id, registry_row) if broker_id else None
    )
    broker_rel = deps.broker_runtime_relation() if broker_session is not None else ""
    broker_ctrl = bool(
        broker_session is not None
        and deps.broker_pid(broker_session) == pid
        and deps.broker_slave_tty(broker_session) == expected_provider_tty
        and broker_rel == "current"
        and deps.broker_supports_current_atomic_control(broker_rel)
    )
    return {
        "provider": "omp", "session_id": native_id, "native_id": native_id,
        "project": os.path.realpath(project),
        "title": str(metadata.get("terminal_title") or registry_row.get("working_on") or "OMP session"),
        "terminal_tty": stored_tty or expected_provider_tty, "tty": expected_provider_tty,
        "executable_path": str(cand.get("executable_path") or ""),
        "pid": pid, "provider_pid": pid,
        "process_started_at": expected_started, "started_at": expected_started,
        "command": str(cand.get("command") or ""),
        "identity_probe_state": "pairling_pending_process",
        "identity_probe_reason": "awaiting_omp_transcript",
        "can_control": broker_ctrl if broker_id else True,
        "control_profile": (
            "current_atomic_v2" if broker_ctrl else ("read_only" if broker_id else "direct_terminal_receipted")
        ),
        "source": "pairling_owned_process", "send_scope_id": send_scope_id,
        **({"broker_id": broker_id} if broker_id else {}),
    }


def omp_sessions_from_inventory(
    deps: ProviderInventoryDeps, inventory: Mapping[str, object],
) -> list[_Row]:
    checked_at = _float_or(inventory.get("checked_at"), deps.time_now())
    raw_terms = inventory.get("terminals")
    if not isinstance(raw_terms, Sequence):
        return []
    rows: list[_Row] = []
    for raw_term in cast(Sequence[object], raw_terms):
        if not isinstance(raw_term, Mapping):
            continue
        term = cast(Mapping[str, object], raw_term)
        native_id = str(term.get("native_id") or term.get("session_id") or "")
        project = str(term.get("project") or "")
        if not native_id or not project:
            continue
        id_state = str(term.get("identity_probe_state") or "")
        resumable = id_state == "exact" and term.get("terminal_only") is not True
        direct_steerable = bool(id_state in {"exact", "pairling_pending_process"} and term.get("can_control"))
        broker_ctrl = bool(term.get("broker_id") and term.get("control_profile") == "current_atomic_v2")
        caps = ["terminal_output", "terminal_surface"]
        if resumable:
            caps.insert(0, "resume")
        if direct_steerable:
            caps.extend(["send_text", "upload", "commands", "interrupt", "terminate"])
        if broker_ctrl:
            caps.append("terminal_control")
        reason = None if direct_steerable else str(term.get("identity_probe_reason") or "process_identity_unverified")
        started_at = _float_or(term.get("process_started_at"), checked_at)
        rows.append({
            "id": deps.qualified_session_id("omp", native_id), "provider": "omp",
            "native_id": native_id, "send_scope_id": term.get("send_scope_id") or None,
            "broker_id": term.get("broker_id") or None, "project": project,
            "working_on": str(term.get("title") or "OMP session"),
            "started_at": int(started_at), "last_heartbeat": int(checked_at),
            "stale_seconds": max(0, int(deps.time_now() - checked_at)),
            "source_freshness": "inventory_live",
            "terminal_tty": str(term.get("terminal_tty") or ""), "pid": _int_or(term.get("pid")),
            "terminal_title": term.get("title"), "first_prompt": None, "state": "running",
            "tool": None, "turn_started_at": None, "effort": term.get("effort"),
            "model": term.get("model"), "context_pct": None, "capabilities": caps,
            "controllability": {
                "can_send_text": direct_steerable, "can_interrupt": direct_steerable,
                "can_terminate": direct_steerable, "can_control": broker_ctrl, "reason": reason,
            },
        })
    return rows
