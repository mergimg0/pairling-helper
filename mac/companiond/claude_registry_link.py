"""Typed atomic Claude launch registration linking in the agent session registry."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol

from daemon_infra import coerce_float, coerce_int

type _Row = MutableMapping[str, object]


class _CursorLike(Protocol):
    rowcount: int
    def fetchone(self) -> Mapping[str, object] | None: ...
    def fetchall(self) -> Sequence[Mapping[str, object]]: ...


class _ConnLike(Protocol):
    def execute(self, sql: str, params: Sequence[object] = ...) -> _CursorLike: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


@dataclass(frozen=True, slots=True)
class ClaudeRegistryLinkDeps:
    safe_session_id: Callable[[str], bool]
    session_tombstone_reopen_guard: Callable[[], AbstractContextManager[Callable[[str, str], None]]]
    agent_registry_conn: Callable[[], AbstractContextManager[_ConnLike]]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    durable_send_scope_id_from_row: Callable[..., str | None]
    qualified_session_id: Callable[[str, str], str]
    normalized_send_scope_id: Callable[[str, object], str]
    direct_terminal_binding_verified: Callable[..., bool]
    clear_session_tombstone_for_reopen: Callable[[str, str], bool]
    invalidate_session_list_caches: Callable[[], None]
    publish_session_event: Callable[[str, Mapping[str, object]], None]
    session_catalog_topic: str
    time_fn: Callable[[], float]


def link_claude_launch_registration(
    canonical_native_id: str,
    project: str,
    *,
    pid: int,
    terminal_tty: str,
    claude_uuid: str,
    working_on: str,
    deps: ClaudeRegistryLinkDeps,
) -> _Row:
    canonical_native_id = _text(canonical_native_id)
    project = _text(project)
    pid = int(pid or 0)
    terminal_tty = _text(terminal_tty)
    claude_uuid = _text(claude_uuid)
    working_on = str(working_on or "")[:500]
    if not deps.safe_session_id(canonical_native_id) or not project or pid <= 0 or not claude_uuid:
        return {"state": "not_applicable"}

    now = deps.time_fn()
    try:
        with deps.session_tombstone_reopen_guard() as track_reopen:
            track_reopen("claude", canonical_native_id)
            with deps.agent_registry_conn() as conn:
                _ = conn.execute("BEGIN IMMEDIATE")
                existing_raw = conn.execute(
                    "SELECT * FROM agent_sessions WHERE provider = 'claude' "
                    "AND native_id = ? LIMIT 1",
                    (canonical_native_id,),
                ).fetchone()
                existing: dict[str, object] | None = dict(existing_raw) if existing_raw else None
                existing_metadata = deps.registry_metadata_from_row(existing)
                existing_send_scope_id = deps.durable_send_scope_id_from_row(
                    existing, provider="claude", native_id=canonical_native_id
                )
                if existing_send_scope_id and existing is not None:
                    expected_pid = coerce_int(existing.get("pid")) or 0
                    existing_provider_tty = str(existing_metadata.get("provider_tty") or "")
                    if (
                        str(existing.get("project") or "") != project
                        or (expected_pid and expected_pid != pid)
                        or (
                            terminal_tty
                            and str(existing.get("terminal_tty") or "") not in {"", terminal_tty}
                            and terminal_tty != existing_provider_tty
                        )
                        or str(existing.get("claude_uuid") or "") not in {"", claude_uuid}
                    ):
                        return {"state": "conflict", "reason": "canonical_identity_changed"}
                    merged_metadata: dict[str, object] = dict(existing_metadata)
                    merged_metadata.update({
                        "send_scope_id": existing_send_scope_id,
                        "canonical_native_id": canonical_native_id,
                        "registered_by": "internal_session_register",
                    })
                    stored_terminal_tty = str(existing.get("terminal_tty") or "")
                    next_terminal_tty = (
                        stored_terminal_tty
                        if existing_provider_tty and terminal_tty == existing_provider_tty
                        else terminal_tty
                    )
                    _ = conn.execute(
                        "UPDATE agent_sessions SET project=?, pid=?, "
                        "terminal_tty=COALESCE(NULLIF(?, ''), terminal_tty), "
                        "state='running', last_heartbeat=?, closed_at=NULL, "
                        "metadata_json=?, claude_uuid=?, working_on=? "
                        "WHERE provider='claude' AND native_id=?",
                        (
                            project,
                            pid,
                            next_terminal_tty,
                            now,
                            json.dumps(merged_metadata, sort_keys=True),
                            claude_uuid,
                            working_on,
                            canonical_native_id,
                        ),
                    )
                    result: _Row = {
                        "state": "already_linked",
                        "canonical_native_id": canonical_native_id,
                        "pending_native_id": str(
                            existing_metadata.get("pending_native_id")
                            or existing_metadata.get("broker_native_id")
                            or ""
                        ),
                        "broker_native_id": str(existing_metadata.get("broker_native_id") or ""),
                        "broker_id": str(existing_metadata.get("broker_id") or ""),
                        "send_scope_id": existing_send_scope_id,
                    }
                else:
                    pending_rows = [
                        dict(row)
                        for row in conn.execute(
                            "SELECT * FROM agent_sessions WHERE provider='claude' "
                            "AND native_id LIKE 'pending-%' AND project=? AND pid=? "
                            "AND closed_at IS NULL ORDER BY started_at DESC LIMIT 3",
                            (project, pid),
                        ).fetchall()
                    ]
                    valid_pending: list[
                        tuple[dict[str, object], Mapping[str, object], str, str]
                    ] = []
                    for row in pending_rows:
                        pending_native_id = str(row.get("native_id") or "")
                        metadata = deps.registry_metadata_from_row(row)
                        send_scope_id = deps.durable_send_scope_id_from_row(
                            row, provider="claude", native_id=pending_native_id
                        )
                        expected_scope = deps.qualified_session_id("claude", pending_native_id)
                        broker_id = deps.normalized_send_scope_id("claude", metadata.get("broker_id"))
                        capture_backend = str(metadata.get("capture_backend") or "")
                        script_binding = bool(
                            capture_backend == "script"
                            and str(metadata.get("provider_tty") or "") == terminal_tty
                            and deps.direct_terminal_binding_verified(
                                row, "claude", pid, provider_tty=terminal_tty
                            )
                        )
                        exact_tty = (
                            not terminal_tty
                            or str(row.get("terminal_tty") or "") == terminal_tty
                            or script_binding
                        )
                        if (
                            send_scope_id == expected_scope
                            and exact_tty
                            and (
                                (capture_backend == "pty_broker" and broker_id == expected_scope)
                                or (capture_backend == "script" and not broker_id)
                            )
                        ):
                            valid_pending.append((row, metadata, expected_scope, broker_id))
                    if len(pending_rows) > 1 or len(valid_pending) != 1:
                        if pending_rows:
                            return {
                                "state": "ambiguous",
                                "reason": "pending_launch_identity_unverified",
                            }
                        return {"state": "not_found"}

                    pending, pending_metadata, send_scope_id, broker_id = valid_pending[0]
                    pending_native_id = str(pending.get("native_id") or "")
                    if existing is not None and (
                        str(existing.get("project") or "") != project
                        or (coerce_int(existing.get("pid")) or 0) not in {0, pid}
                        or str(existing.get("claude_uuid") or "") not in {"", claude_uuid}
                    ):
                        return {"state": "conflict", "reason": "canonical_identity_changed"}
                    merged_metadata = dict(deps.registry_metadata_from_row(existing))
                    merged_metadata.update(pending_metadata)
                    merged_metadata.update({
                        "send_scope_id": send_scope_id,
                        "pending_native_id": pending_native_id,
                        "canonical_native_id": canonical_native_id,
                        "identity_link": "exact_pid_project",
                        "registered_by": "internal_session_register",
                    })
                    if broker_id:
                        merged_metadata.update({
                            "broker_id": broker_id,
                            "broker_native_id": pending_native_id,
                        })
                    pending_tty = str(pending.get("terminal_tty") or "")
                    capture_backend = str(pending_metadata.get("capture_backend") or "")
                    chosen_tty = (
                        pending_tty if capture_backend == "script" else terminal_tty or pending_tty
                    ) or str((existing or {}).get("terminal_tty") or "")
                    started_at = (
                        coerce_float((existing or {}).get("started_at"))
                        or coerce_float(pending.get("started_at"))
                        or now
                    )
                    _ = conn.execute(
                        """
                        INSERT INTO agent_sessions
                            (provider, native_id, project, pid, terminal_tty, state,
                             started_at, last_heartbeat, closed_at, metadata_json,
                             claude_uuid, working_on)
                        VALUES ('claude', ?, ?, ?, ?, 'running', ?, ?, NULL, ?, ?, ?)
                        ON CONFLICT(provider, native_id) DO UPDATE SET
                            project=excluded.project,
                            pid=excluded.pid,
                            terminal_tty=excluded.terminal_tty,
                            state='running',
                            last_heartbeat=excluded.last_heartbeat,
                            closed_at=NULL,
                            metadata_json=excluded.metadata_json,
                            claude_uuid=excluded.claude_uuid,
                            working_on=excluded.working_on
                        """,
                        (
                            canonical_native_id,
                            project,
                            pid,
                            chosen_tty,
                            started_at,
                            now,
                            json.dumps(merged_metadata, sort_keys=True),
                            claude_uuid,
                            working_on,
                        ),
                    )
                    deleted = conn.execute(
                        "DELETE FROM agent_sessions WHERE provider='claude' "
                        "AND native_id=? AND project=? AND pid=? "
                        "AND terminal_tty=? AND metadata_json=? "
                        "AND closed_at IS NULL",
                        (
                            pending_native_id,
                            project,
                            coerce_int(pending.get("pid")) or 0,
                            str(pending.get("terminal_tty") or ""),
                            str(pending.get("metadata_json") or ""),
                        ),
                    )
                    if deleted.rowcount != 1:
                        raise RuntimeError("pending broker identity changed during registration")
                    result = {
                        "state": "linked",
                        "canonical_native_id": canonical_native_id,
                        "pending_native_id": pending_native_id,
                        "broker_native_id": pending_native_id if broker_id else "",
                        "broker_id": broker_id,
                        "send_scope_id": send_scope_id,
                    }
                _ = deps.clear_session_tombstone_for_reopen("claude", canonical_native_id)
    except Exception as exc:  # allow-swallow: transactional link failure returns structured error
        return {"state": "error", "reason": type(exc).__name__}

    deps.invalidate_session_list_caches()
    identity_event: dict[str, object] = {
        "type": "session_identity_linked",
        "provider": "claude",
        "native_id": canonical_native_id,
        "send_scope_id": result.get("send_scope_id"),
        "broker_id": result.get("broker_id"),
        "project": project,
        "heartbeat_at": now,
    }
    deps.publish_session_event(deps.session_catalog_topic, identity_event)
    send_scope = str(result.get("send_scope_id") or "")
    if send_scope:
        deps.publish_session_event(f"terminal:{send_scope}", dict(identity_event))
    return result
