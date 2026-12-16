"""Typed atomic Codex registry-to-terminal binding transaction."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from daemon_infra import coerce_float, coerce_int

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}
_TTY_FULL_RE = re.compile(r"/dev/ttys[0-9]{3,}")
_REBIND_STALE_KEYS = (
    "broker_id",
    "broker_native_id",
    "capture_backend",
    "terminal_source",
    "terminal_capture_log",
    "send_scope_id",
    "pending_native_id",
    "provider_tty",
    "terminal_owner_pid",
    "terminal_owner_process_started_at",
    "process_started_at",
)


class _CursorLike(Protocol):
    rowcount: int
    def fetchone(self) -> Mapping[str, object] | None: ...
    def fetchall(self) -> Sequence[Mapping[str, object]]: ...


class _ConnLike(Protocol):
    def execute(self, sql: str, params: Sequence[object] = ...) -> _CursorLike: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _parse_int_strict(value: object) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        return int(value)
    raise TypeError(f"unsupported int value: {type(value).__name__}")


def _parse_float_strict(value: object) -> float:
    if value is None or value == "":
        return 0.0
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        return float(value)
    raise TypeError(f"unsupported float value: {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class CodexRegistryBindDeps:
    registry_get: Callable[[str, str], _Row | None]
    safe_agent_native_id: Callable[[str], bool]
    approved_codex_transcript_path: Callable[[Path, str], Path | None]
    codex_inventory_registry_process_matches: Callable[
        [Mapping[str, object], Sequence[Mapping[str, object]]], bool
    ]
    direct_terminal_binding_verified: Callable[..., bool]
    session_tombstone_reopen_guard: Callable[[], AbstractContextManager[Callable[[str, str], None]]]
    agent_registry_conn: Callable[[], AbstractContextManager[_ConnLike]]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    durable_send_scope_id_from_row: Callable[..., str | None]
    qualified_session_id: Callable[[str, str], str]
    normalized_send_scope_id: Callable[[str, object], str]
    process_alive: Callable[[int], bool]
    process_start_epoch: Callable[[int], float | None]
    clear_session_tombstone_for_reopen: Callable[[str, str], bool]
    close_codex_terminal_placeholders: Callable[[str, str], None]
    invalidate_session_list_caches: Callable[[], None]
    publish_session_event: Callable[[str, Mapping[str, object]], None]
    session_catalog_topic: str
    time_fn: Callable[[], float]


def bind_codex_registry_to_terminal(
    native_id: str,
    project: str,
    discovered: Mapping[str, object],
    *,
    discovered_by: str,
    deps: CodexRegistryBindDeps,
) -> _Row | None:
    native_id = _text(native_id)
    provider_tty = str(discovered.get("provider_tty") or discovered.get("tty") or "")
    observed_terminal_tty = str(discovered.get("terminal_tty") or provider_tty)
    try:
        pid = _parse_int_strict(discovered.get("pid"))
        observed_terminal_owner_pid = _parse_int_strict(discovered.get("terminal_owner_pid"))
        observed_terminal_owner_started_at = _parse_float_strict(
            discovered.get("terminal_owner_process_started_at")
        )
        observed_process_started_at = _parse_float_strict(discovered.get("started_at"))
    except (TypeError, ValueError):
        return deps.registry_get("codex", native_id)
    canonical_project = str(discovered.get("project") or project or "")
    output_path = str(discovered.get("output_path") or "")
    has_inventory_topology = bool(
        str(discovered.get("identity_probe_state") or "") == "exact"
        and discovered.get("terminal_tty")
        and observed_process_started_at > 0
    )
    if (
        not deps.safe_agent_native_id(native_id)
        or not canonical_project
        or pid <= 0
        or _TTY_FULL_RE.fullmatch(provider_tty) is None
        or _TTY_FULL_RE.fullmatch(observed_terminal_tty) is None
        or (
            observed_terminal_tty != provider_tty
            and (observed_terminal_owner_pid <= 0 or observed_terminal_owner_started_at <= 0)
        )
    ):
        return deps.registry_get("codex", native_id)
    approved_output_path = (
        deps.approved_codex_transcript_path(Path(output_path), native_id) if output_path else None
    )
    if approved_output_path is None:
        return deps.registry_get("codex", native_id)
    output_path = str(approved_output_path)

    def terminal_topology_matches(registry_row: Mapping[str, object]) -> bool:
        if has_inventory_topology:
            return deps.codex_inventory_registry_process_matches(registry_row, [discovered])
        return deps.direct_terminal_binding_verified(
            registry_row, "codex", pid, provider_tty=provider_tty
        )

    now = deps.time_fn()
    linked_send_scope_id = ""
    linked_broker_id = ""
    registry_changed = False
    tombstone_cleared = False
    canonical_tty = observed_terminal_tty
    try:
        with deps.session_tombstone_reopen_guard() as track_reopen:
            track_reopen("codex", native_id)
            with deps.agent_registry_conn() as conn:
                _ = conn.execute("BEGIN IMMEDIATE")
                exact_raw = conn.execute(
                    "SELECT * FROM agent_sessions WHERE provider='codex' AND native_id=? LIMIT 1",
                    (native_id,),
                ).fetchone()
                exact: dict[str, object] | None = dict(exact_raw) if exact_raw else None
                exact_metadata = deps.registry_metadata_from_row(exact)
                exact_send_scope_id = deps.durable_send_scope_id_from_row(
                    exact, provider="codex", native_id=native_id
                )
                closed_exact_rebind = bool(exact is not None and exact.get("closed_at") is not None)
                if exact is not None:
                    exact_project = str(exact.get("project") or "")
                    exact_pid = coerce_int(exact.get("pid")) or 0
                    exact_tty = str(exact.get("terminal_tty") or "")
                    exact_provider_tty = str(exact_metadata.get("provider_tty") or "")
                    exact_script_binding = bool(
                        exact.get("closed_at") is None
                        and exact_provider_tty == provider_tty
                        and terminal_topology_matches(exact)
                    )
                    identity_conflict = (
                        bool(exact_project and exact_project != canonical_project)
                        or bool(
                            exact_tty and exact_tty != provider_tty and not exact_script_binding
                        )
                        or bool(
                            not exact_tty
                            and exact_pid not in {0, pid}
                            and deps.process_alive(exact_pid)
                        )
                    )
                    if exact.get("closed_at") is not None and not closed_exact_rebind:
                        return exact
                    if identity_conflict and not closed_exact_rebind:
                        return exact

                pending_rows = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM agent_sessions WHERE provider='codex' "
                        "AND native_id LIKE 'pending-%' AND project=? AND pid=? "
                        "AND closed_at IS NULL "
                        "ORDER BY started_at DESC LIMIT 3",
                        (canonical_project, pid),
                    ).fetchall()
                ]
                pending_owner: dict[str, object] | None = None
                pending_metadata: Mapping[str, object] = _EMPTY_MAP
                valid_pending_rows: list[tuple[dict[str, object], Mapping[str, object]]] = []
                for candidate in pending_rows:
                    candidate_native_id = str(candidate.get("native_id") or "")
                    candidate_metadata = deps.registry_metadata_from_row(candidate)
                    candidate_scope = deps.durable_send_scope_id_from_row(
                        candidate, provider="codex", native_id=candidate_native_id
                    )
                    expected_scope = deps.qualified_session_id("codex", candidate_native_id)
                    capture_backend = str(candidate_metadata.get("capture_backend") or "")
                    candidate_broker_id = deps.normalized_send_scope_id(
                        "codex", candidate_metadata.get("broker_id")
                    )
                    valid_capture = capture_backend in {"pty_broker", "script"}
                    valid_broker = (
                        capture_backend != "pty_broker" or candidate_broker_id == expected_scope
                    )
                    candidate_terminal_tty = str(candidate.get("terminal_tty") or "")
                    exact_terminal_topology = bool(
                        (capture_backend == "pty_broker" and candidate_terminal_tty == provider_tty)
                        or (
                            capture_backend == "script"
                            and str(candidate_metadata.get("provider_tty") or "") == provider_tty
                            and terminal_topology_matches(candidate)
                        )
                    )
                    if (
                        candidate_scope == expected_scope
                        and valid_capture
                        and valid_broker
                        and exact_terminal_topology
                    ):
                        valid_pending_rows.append((candidate, candidate_metadata))
                if pending_rows and len(valid_pending_rows) != 1:
                    return exact
                if len(valid_pending_rows) == 1:
                    pending_owner, pending_metadata = valid_pending_rows[0]

                pending_send_scope_id = deps.durable_send_scope_id_from_row(
                    pending_owner,
                    provider="codex",
                    native_id=str((pending_owner or _EMPTY_MAP).get("native_id") or ""),
                )
                if (
                    pending_send_scope_id
                    and exact_send_scope_id
                    and pending_send_scope_id != exact_send_scope_id
                    and not closed_exact_rebind
                ):
                    return exact

                metadata: dict[str, object] = dict(exact_metadata)
                if closed_exact_rebind:
                    for stale_key in _REBIND_STALE_KEYS:
                        _ = metadata.pop(stale_key, None)
                metadata.update(pending_metadata)
                _ = metadata.pop("terminal_only", None)
                if pending_owner is not None:
                    pending_native_id = str(pending_owner.get("native_id") or "")
                    linked_send_scope_id = pending_send_scope_id or ""
                    linked_broker_id = deps.normalized_send_scope_id(
                        "codex", pending_metadata.get("broker_id")
                    )
                    identity_link = (
                        "exact_delivered_first_prompt_pid_project_terminal_topology"
                        if discovered_by == "delivered_first_prompt"
                        else "exact_pid_project_terminal_topology"
                    )
                    metadata.update({
                        "send_scope_id": linked_send_scope_id,
                        "pending_native_id": pending_native_id,
                        "canonical_native_id": native_id,
                        "identity_link": identity_link,
                    })
                    if linked_broker_id:
                        metadata.update({
                            "broker_id": linked_broker_id,
                            "broker_native_id": pending_native_id,
                            "capture_backend": "pty_broker",
                            "terminal_source": str(
                                pending_metadata.get("terminal_source") or "broker_vt"
                            ),
                        })
                metadata.update({
                    "discovered_by": discovered_by,
                    "provider_tty": provider_tty,
                    "command": str(discovered.get("command") or metadata.get("command") or "")[:500],
                })
                if observed_terminal_tty != provider_tty:
                    metadata.update({
                        "terminal_owner_pid": observed_terminal_owner_pid,
                        "terminal_owner_process_started_at": observed_terminal_owner_started_at,
                    })
                process_started_at = (
                    observed_process_started_at or (deps.process_start_epoch(pid) or 0.0)
                )
                if process_started_at > 0:
                    metadata["process_started_at"] = process_started_at
                if output_path:
                    metadata["output_path"] = output_path
                elif exact_metadata.get("output_path"):
                    metadata["output_path"] = exact_metadata["output_path"]
                process_project = str(discovered.get("process_project") or "")
                if process_project and process_project != canonical_project:
                    metadata["process_project"] = process_project

                if pending_owner is not None:
                    canonical_tty = str(pending_owner.get("terminal_tty") or provider_tty)
                elif exact is not None and not closed_exact_rebind:
                    exact_provider_tty = str(exact_metadata.get("provider_tty") or "")
                    if exact_provider_tty == provider_tty:
                        exact_terminal_tty = str(exact.get("terminal_tty") or provider_tty)
                        if exact_terminal_tty != provider_tty:
                            canonical_tty = exact_terminal_tty

                if canonical_tty == provider_tty:
                    _ = metadata.pop("terminal_owner_pid", None)
                    _ = metadata.pop("terminal_owner_process_started_at", None)

                started_at = (
                    coerce_float((exact or _EMPTY_MAP).get("started_at"))
                    or coerce_float((pending_owner or _EMPTY_MAP).get("started_at"))
                    or now
                )
                next_state = (
                    "running"
                    if closed_exact_rebind
                    else str((exact or _EMPTY_MAP).get("state") or "running")
                )
                next_working_on = str((exact or _EMPTY_MAP).get("working_on") or "")
                registry_changed = bool(
                    exact is None
                    or pending_owner is not None
                    or str(exact.get("project") or "") != canonical_project
                    or (coerce_int(exact.get("pid")) or 0) != pid
                    or str(exact.get("terminal_tty") or "") != canonical_tty
                    or str(exact.get("state") or "") != next_state
                    or exact.get("closed_at") is not None
                    or exact_metadata != metadata
                )
                if registry_changed:
                    _ = conn.execute(
                        """
                        INSERT INTO agent_sessions
                            (provider, native_id, project, pid, terminal_tty, state,
                             started_at, last_heartbeat, closed_at, metadata_json,
                             claude_uuid, working_on)
                        VALUES ('codex', ?, ?, ?, ?, ?, ?, ?, NULL, ?, '', ?)
                        ON CONFLICT(provider, native_id) DO UPDATE SET
                            project=excluded.project,
                            pid=excluded.pid,
                            terminal_tty=excluded.terminal_tty,
                            state=excluded.state,
                            last_heartbeat=excluded.last_heartbeat,
                            closed_at=NULL,
                            metadata_json=excluded.metadata_json,
                            working_on=excluded.working_on
                        """,
                        (
                            native_id,
                            canonical_project,
                            pid,
                            canonical_tty,
                            next_state,
                            started_at,
                            now,
                            json.dumps(metadata, sort_keys=True),
                            next_working_on,
                        ),
                    )
                if pending_owner is not None:
                    deleted = conn.execute(
                        "DELETE FROM agent_sessions WHERE provider='codex' "
                        "AND native_id=? AND project=? AND pid=? "
                        "AND terminal_tty=? AND metadata_json=? "
                        "AND closed_at IS NULL",
                        (
                            str(pending_owner.get("native_id") or ""),
                            canonical_project,
                            pid,
                            str(pending_owner.get("terminal_tty") or ""),
                            str(pending_owner.get("metadata_json") or ""),
                        ),
                    )
                    if deleted.rowcount != 1:
                        raise RuntimeError("pending Codex identity changed during promotion")
                tombstone_cleared = deps.clear_session_tombstone_for_reopen("codex", native_id)
    except Exception:  # allow-swallow: transactional bind rollback falls back to current registry row
        return deps.registry_get("codex", native_id)

    promoted = deps.registry_get("codex", native_id)
    if promoted is None:
        return None
    if not registry_changed and not tombstone_cleared:
        return promoted
    deps.close_codex_terminal_placeholders(canonical_tty, native_id)
    deps.invalidate_session_list_caches()
    if linked_send_scope_id:
        identity_event: dict[str, object] = {
            "type": "session_identity_linked",
            "provider": "codex",
            "native_id": native_id,
            "send_scope_id": linked_send_scope_id,
            "broker_id": linked_broker_id or None,
            "project": canonical_project,
            "heartbeat_at": now,
        }
        deps.publish_session_event(deps.session_catalog_topic, identity_event)
        deps.publish_session_event(f"terminal:{linked_send_scope_id}", dict(identity_event))
    else:
        deps.publish_session_event(
            deps.session_catalog_topic,
            {
                "type": "session_registered",
                "provider": "codex",
                "native_id": native_id,
                "project": canonical_project,
                "state": str(promoted.get("state") or "running"),
                "working_on": str(promoted.get("working_on") or ""),
                "heartbeat_at": now,
            },
        )
    return promoted
