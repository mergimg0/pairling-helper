"""Immutable agent registry read snapshot and Claude sessions SQLite registry view."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from types import MappingProxyType
from typing import cast

type _Row = MutableMapping[str, object]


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


@dataclass(frozen=True, slots=True)
class RegistrySnapshotDeps:
    durable_send_scope_id_from_row: Callable[..., str]
    registry_metadata_from_row: Callable[[Mapping[str, object]], Mapping[str, object]]
    normalized_send_scope_id: Callable[[str, object], str]
    time_now: Callable[[], float]


class AgentRegistryReadSnapshot:
    """One immutable provider view used by a session-list request."""

    __slots__ = (
        "provider", "_deps", "_rows", "_by_native_id", "_by_send_scope_id", "_by_broker_id",
        "_send_scope_counts", "_broker_live_counts", "_broker_total_counts",
    )

    provider: str
    _deps: RegistrySnapshotDeps
    _rows: tuple[Mapping[str, object], ...]
    _by_native_id: Mapping[str, Mapping[str, object]]
    _by_send_scope_id: Mapping[str, tuple[Mapping[str, object], ...]]
    _by_broker_id: Mapping[str, tuple[Mapping[str, object], ...]]
    _send_scope_counts: Mapping[str, int]
    _broker_live_counts: Mapping[str, int]
    _broker_total_counts: Mapping[str, int]

    def __init__(
        self,
        deps: RegistrySnapshotDeps,
        provider: str,
        rows: Sequence[Mapping[str, object]],
        *,
        send_scope_counts: Mapping[str, int] | None = None,
        broker_live_counts: Mapping[str, int] | None = None,
        broker_total_counts: Mapping[str, int] | None = None,
    ) -> None:
        self._deps = deps
        self.provider = _text(provider).lower()
        ordered_rows = sorted(
            (dict(row) for row in rows if row.get("provider") == self.provider),
            key=lambda row: _float_or(row.get("last_heartbeat")),
            reverse=True,
        )
        frozen_rows: tuple[Mapping[str, object], ...] = tuple(
            MappingProxyType(row) for row in ordered_rows
        )
        by_native_id: dict[str, Mapping[str, object]] = {}
        by_send_scope_id: dict[str, list[Mapping[str, object]]] = {}
        by_broker_id: dict[str, list[Mapping[str, object]]] = {}
        for row in frozen_rows:
            native_id = str(row.get("native_id") or "")
            if native_id:
                _ = by_native_id.setdefault(native_id, row)
            if row.get("closed_at") is None:
                send_scope_id = deps.durable_send_scope_id_from_row(
                    row, provider=self.provider, native_id=native_id,
                )
                if send_scope_id:
                    by_send_scope_id.setdefault(send_scope_id, []).append(row)
            raw_broker_id = str(deps.registry_metadata_from_row(row).get("broker_id") or "")
            broker_id = deps.normalized_send_scope_id(self.provider, raw_broker_id)
            if broker_id and raw_broker_id == broker_id:
                by_broker_id.setdefault(broker_id, []).append(row)

        self._rows = frozen_rows
        self._by_native_id = MappingProxyType(by_native_id)
        self._by_send_scope_id = MappingProxyType({
            key: tuple(matches) for key, matches in by_send_scope_id.items()
        })
        self._by_broker_id = MappingProxyType({
            key: tuple(matches) for key, matches in by_broker_id.items()
        })
        self._send_scope_counts = MappingProxyType(
            dict(send_scope_counts)
            if send_scope_counts is not None
            else {key: len(matches) for key, matches in by_send_scope_id.items()}
        )
        self._broker_live_counts = MappingProxyType(
            dict(broker_live_counts)
            if broker_live_counts is not None
            else {
                key: sum(1 for row in matches if row.get("closed_at") is None)
                for key, matches in by_broker_id.items()
            }
        )
        self._broker_total_counts = MappingProxyType(
            dict(broker_total_counts)
            if broker_total_counts is not None
            else {key: len(matches) for key, matches in by_broker_id.items()}
        )

    @staticmethod
    def _copy(row: Mapping[str, object] | None) -> _Row | None:
        return dict(row) if row is not None else None

    def get(self, native_id: str) -> _Row | None:
        return self._copy(self._by_native_id.get(str(native_id or "")))

    def live(self, limit: int) -> list[_Row]:
        cap = max(1, min(int(limit or 100), 1000))
        out: list[_Row] = [dict(row) for row in self._rows if row.get("closed_at") is None]
        return out[:cap]

    def recent(self, since_min: int, limit: int) -> list[_Row]:
        cutoff = self._deps.time_now() - max(1, int(since_min or 1)) * 60
        cap = max(1, min(int(limit or 300), 1000))
        out: list[_Row] = [
            dict(row) for row in self._rows if _float_or(row.get("last_heartbeat")) >= cutoff
        ]
        return out[:cap]

    def row_for_send_scope_id(self, send_scope_id: str) -> _Row | None:
        identity = str(send_scope_id or "")
        matches = self._by_send_scope_id.get(identity, ())
        if int(self._send_scope_counts.get(identity, 0)) != 1:
            return None
        return self._copy(matches[0]) if len(matches) == 1 else None

    def row_for_broker_id(self, broker_id: str) -> _Row | None:
        identity = str(broker_id or "")
        matches = self._by_broker_id.get(identity, ())
        live_matches = [row for row in matches if row.get("closed_at") is None]
        if int(self._broker_live_counts.get(identity, 0)) == 1:
            return self._copy(live_matches[0]) if len(live_matches) == 1 else None
        if int(self._broker_total_counts.get(identity, 0)) != 1:
            return None
        return self._copy(matches[0]) if len(matches) == 1 else None

    def _identity_counts_after_removing(
        self, rows: Sequence[Mapping[str, object]],
    ) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
        send_scope_counts = dict(self._send_scope_counts)
        broker_live_counts = dict(self._broker_live_counts)
        broker_total_counts = dict(self._broker_total_counts)

        def decrement(counts: dict[str, int], identity: str) -> None:
            if not identity or identity not in counts:
                return
            remaining = int(counts[identity]) - 1
            if remaining > 0:
                counts[identity] = remaining
            else:
                _ = counts.pop(identity, None)

        for existing in rows:
            native_id = str(existing.get("native_id") or "")
            metadata = self._deps.registry_metadata_from_row(existing)
            if existing.get("closed_at") is None:
                decrement(
                    send_scope_counts,
                    self._deps.durable_send_scope_id_from_row(
                        existing, provider=self.provider, native_id=native_id,
                    ),
                )
            raw_broker_id = str(metadata.get("broker_id") or "")
            broker_id = self._deps.normalized_send_scope_id(self.provider, raw_broker_id)
            if broker_id and raw_broker_id == broker_id:
                decrement(broker_total_counts, broker_id)
                if existing.get("closed_at") is None:
                    decrement(broker_live_counts, broker_id)
        return send_scope_counts, broker_live_counts, broker_total_counts

    def _identity_counts_after_adding(
        self,
        row: Mapping[str, object],
        send_scope_counts: dict[str, int],
        broker_live_counts: dict[str, int],
        broker_total_counts: dict[str, int],
    ) -> None:
        native_id = str(row.get("native_id") or "")
        metadata = self._deps.registry_metadata_from_row(row)
        if row.get("closed_at") is None:
            send_scope_id = self._deps.durable_send_scope_id_from_row(
                row, provider=self.provider, native_id=native_id,
            )
            if send_scope_id:
                send_scope_counts[send_scope_id] = int(send_scope_counts.get(send_scope_id, 0)) + 1
        raw_broker_id = str(metadata.get("broker_id") or "")
        broker_id = self._deps.normalized_send_scope_id(self.provider, raw_broker_id)
        if broker_id and raw_broker_id == broker_id:
            broker_total_counts[broker_id] = int(broker_total_counts.get(broker_id, 0)) + 1
            if row.get("closed_at") is None:
                broker_live_counts[broker_id] = int(broker_live_counts.get(broker_id, 0)) + 1

    def replacing_after_write(self, row: Mapping[str, object] | None) -> AgentRegistryReadSnapshot:
        fresh: dict[str, object] = dict(row or {})
        if _text(fresh.get("provider")).lower() != self.provider:
            return self
        native_id = str(fresh.get("native_id") or "")
        if not native_id:
            return self
        replaced_ids = {native_id}
        pending_id = str(self._deps.registry_metadata_from_row(fresh).get("pending_native_id") or "")
        if pending_id:
            replaced_ids.add(pending_id)
        replaced_rows = [
            dict(existing) for existing in self._rows
            if str(existing.get("native_id") or "") in replaced_ids
        ]
        rows = [
            dict(existing) for existing in self._rows
            if str(existing.get("native_id") or "") not in replaced_ids
        ]
        s_counts, b_live, b_total = self._identity_counts_after_removing(replaced_rows)
        self._identity_counts_after_adding(fresh, s_counts, b_live, b_total)
        rows.append(fresh)
        return AgentRegistryReadSnapshot(
            self._deps, self.provider, rows,
            send_scope_counts=s_counts, broker_live_counts=b_live, broker_total_counts=b_total,
        )


@dataclass(frozen=True, slots=True)
class ClaudeRegistryDeps:
    agent_registry_get: Callable[[str, str], Mapping[str, object] | None]
    agent_registry_get_by_claude_uuid: Callable[[str, str], Mapping[str, object] | None]
    agent_registry_conn: Callable[[], AbstractContextManager[sqlite3.Connection]]
    agent_registry_recent: Callable[..., list[Mapping[str, object]]]
    agent_registry_mark_closed: Callable[[str, str], object]
    safe_session_id: Callable[[str], bool]
    registry_row_has_live_terminal: Callable[[Mapping[str, object], str], bool]
    time_now: Callable[[], float]


class ClaudeSessionsRegistryView:
    """Claude session reads from the daemon-owned SQLite agent registry."""

    name: str = "registry"
    _get_deps: Callable[[], ClaudeRegistryDeps]

    def __init__(self, get_deps: Callable[[], ClaudeRegistryDeps]) -> None:
        self._get_deps = get_deps

    def uuid_for_session(self, session_id: str) -> str:
        row = self._get_deps().agent_registry_get("claude", session_id)
        return str(row.get("claude_uuid") or "") if row else ""

    def session_for_uuid(self, claude_uuid: str) -> str:
        row = self._get_deps().agent_registry_get_by_claude_uuid("claude", claude_uuid)
        return str(row.get("native_id") or "") if row else ""

    def session_record(self, session_id: str) -> _Row | None:
        row = self._get_deps().agent_registry_get("claude", session_id)
        if not row:
            return None
        result: dict[str, object] = dict(row)
        result["provider"] = "claude"
        result["pid"] = _int_or(result.get("pid"))
        return result

    def session_ids_for_uuid(self, claude_uuid: str) -> list[str]:
        if not claude_uuid:
            return []
        try:
            with self._get_deps().agent_registry_conn() as conn:
                rows = cast(
                    list[Mapping[str, object]],
                    conn.execute(
                        "SELECT native_id FROM agent_sessions "
                        "WHERE provider = 'claude' AND claude_uuid = ? "
                        "ORDER BY last_heartbeat DESC",
                        (claude_uuid,),
                    ).fetchall(),
                )
            return [str(r["native_id"] or "") for r in rows if r["native_id"]]
        except (sqlite3.Error, OSError):
            return []

    def delete_registry_record(self, session_id: str) -> bool:
        deps = self._get_deps()
        if not deps.safe_session_id(session_id):
            return False
        try:
            with deps.agent_registry_conn() as conn:
                _ = conn.execute(
                    "DELETE FROM agent_sessions WHERE provider = 'claude' AND native_id = ?",
                    (session_id,),
                )
            return True
        except (sqlite3.Error, OSError):
            return False

    def worker_stats_rows(self, since_min: int) -> list[tuple[str, str, int]]:
        return [
            (str(r.get("native_id") or ""), str(r.get("project") or ""), _int_or(r.get("last_heartbeat")))
            for r in self._get_deps().agent_registry_recent("claude", since_min=since_min, limit=1000)
        ]

    def recent_project_rows(self, within_min: int, limit: int) -> list[tuple[str, int]]:
        projects: dict[str, int] = {}
        for row in self._get_deps().agent_registry_recent("claude", since_min=within_min, limit=1000):
            project = _text(row.get("project"))
            if not project:
                continue
            hb = _int_or(row.get("last_heartbeat"))
            projects[project] = max(projects.get(project, 0), hb)
        return sorted(projects.items(), key=lambda kv: kv[1], reverse=True)[: max(1, limit)]

    def sessions_rows(self, live_only: bool, within_min: int) -> list[_Row]:
        deps = self._get_deps()
        cutoff = deps.time_now() - max(1, int(within_min)) * 60
        try:
            with deps.agent_registry_conn() as conn:
                if live_only:
                    cur = conn.execute(
                        "SELECT * FROM agent_sessions "
                        "WHERE provider = 'claude' AND closed_at IS NULL ORDER BY started_at DESC"
                    )
                else:
                    cur = conn.execute(
                        "SELECT * FROM agent_sessions "
                        "WHERE provider = 'claude' AND last_heartbeat >= ? ORDER BY started_at DESC",
                        (cutoff,),
                    )
                source = [dict(r) for r in cast(list[Mapping[str, object]], cur.fetchall())]
        except Exception:  # allow-swallow: transient registry read returns empty session list
            source = []
        if live_only:
            source = [
                r for r in source
                if (r.get("claude_uuid") and _float_or(r.get("last_heartbeat")) > cutoff)
                or deps.registry_row_has_live_terminal(r, "claude")
            ]
        return [
            {
                "id": str(r.get("native_id") or ""), "project": str(r.get("project") or ""),
                "working_on": r.get("working_on") or None,
                "started_at": _int_or(r.get("started_at")),
                "last_heartbeat": _int_or(r.get("last_heartbeat")),
                "claude_pid": _int_or(r.get("pid")),
                "claude_uuid": str(r.get("claude_uuid") or ""),
                "terminal_tty": str(r.get("terminal_tty") or ""),
            }
            for r in source
        ]

    def tombstone_sessions(self, session_ids: Sequence[str]) -> None:
        deps = self._get_deps()
        for sid in session_ids:
            if deps.safe_session_id(sid):
                _ = deps.agent_registry_mark_closed("claude", sid)

    def collect_rows(
        self, since_min: int, live_only: bool, limit: int, *, strict: bool = False,
    ) -> list[_Row]:
        deps = self._get_deps()
        rows: list[_Row] = []
        for r in deps.agent_registry_recent("claude", since_min=since_min, limit=1000, strict=strict):
            if not r.get("claude_uuid") and not deps.registry_row_has_live_terminal(r, "claude"):
                continue
            if live_only and r.get("closed_at") is not None:
                continue
            closed_at = r.get("closed_at")
            raw_pid = r.get("pid")
            rows.append({
                "id": str(r.get("native_id") or ""), "project": str(r.get("project") or ""),
                "working_on": r.get("working_on") or None,
                "started_at": _int_or(r.get("started_at")),
                "last_heartbeat": _int_or(r.get("last_heartbeat")),
                "claude_pid": _int_or(raw_pid) if raw_pid else None,
                "claude_uuid": str(r.get("claude_uuid")) or None,
                "terminal_tty": str(r.get("terminal_tty") or ""),
                "closed_at": _int_or(closed_at) if closed_at else None,
            })
            if len(rows) >= limit:
                break
        return rows

    def lookup_field(self, session_id: str, field: str) -> str | None:
        row = self._get_deps().agent_registry_get("claude", session_id)
        if not row:
            return None
        value = row.get("pid" if field == "claude_pid" else field)
        if value is None:
            return None
        return str(value).strip() or None

    def terminal_tty(self, session_id: str) -> str:
        row = self._get_deps().agent_registry_get("claude", session_id)
        return str(row.get("terminal_tty") or "") if row else ""

    def claude_pid(self, session_id: str) -> int:
        row = self._get_deps().agent_registry_get("claude", session_id)
        return _int_or(row.get("pid")) if row else 0

    def session_age_seconds(self, session_id: str) -> float | None:
        deps = self._get_deps()
        row = deps.agent_registry_get("claude", session_id)
        if not row or not row.get("started_at"):
            return None
        return max(0.0, deps.time_now() - _float_or(row.get("started_at")))

    def stale_session_ids(self) -> list[str]:
        deps = self._get_deps()
        now = deps.time_now()
        return [
            str(r.get("native_id") or "")
            for r in deps.agent_registry_recent("claude", since_min=60 * 24, limit=1000)
            if now - _float_or(r.get("last_heartbeat")) >= 3600
        ]

    def idle_seconds(self, session_id: str) -> int:
        deps = self._get_deps()
        row = deps.agent_registry_get("claude", session_id)
        if not row or not row.get("last_heartbeat"):
            return 0
        return int(max(0.0, deps.time_now() - _float_or(row.get("last_heartbeat"))))
