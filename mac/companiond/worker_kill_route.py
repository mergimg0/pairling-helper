"""Typed /worker-kill route handler with stale-set intersection and receipted audit."""

from __future__ import annotations

import json
import signal
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

from daemon_infra import coerce_float, coerce_int

type _Row = MutableMapping[str, object]
type _Query = Mapping[str, Sequence[str]]

_EMPTY_MAP: Mapping[str, object] = {}


class _PtyBrokerLike(Protocol):
    def terminate(self, broker_id: str, sig: int) -> Mapping[str, object]: ...


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class WorkerKillDeps:
    read_body: Callable[[], bytes | None]
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    reply_error: Callable[..., None]
    send_unknown_provider: Callable[[str], None]
    get_header: Callable[[str], object]
    get_device_id: Callable[[], object]
    lookup_claude_project: Callable[[str], str | None]
    collect_codex_workers: Callable[..., Sequence[Mapping[str, object]]]
    broker_session_for: Callable[[str], tuple[str, object] | None]
    mark_session_closed: Callable[[str], None]
    valid_provider_filter: Callable[..., bool]
    valid_client_action_id: Callable[[str], bool]
    receipt_body_hash: Callable[[object], str]
    receipt_duplicate_response: Callable[
        ..., tuple[Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    receipt_replay_response: Callable[[Mapping[str, object], Mapping[str, object]], tuple[_Row, int]]
    store_action_receipt: Callable[..., None]
    make_action_receipt: Callable[..., _Row]
    receipt_phases: Callable[..., _Row]
    receipt_attach_response: Callable[..., None]
    configured_worker_path_patterns: Callable[[], Sequence[str]]
    claude_stale_session_ids: Callable[[], Sequence[str]]
    claude_session_record: Callable[[str], Mapping[str, object] | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    resolve_alias: Callable[[str, str], str]
    safe_agent_native_id: Callable[[str], bool]
    safe_session_id: Callable[[str], bool]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_row_for_broker_id: Callable[[str, str], Mapping[str, object] | None]
    registry_mark_closed: Callable[[str, str], None]
    verified_session_signal_target: Callable[..., tuple[Mapping[str, object] | None, int, str | None]]
    durable_broker_id_from_row: Callable[..., str | None]
    broker_session_id: Callable[[object], str]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_is_current_runtime: Callable[[], bool]
    terminate_direct_session_process: Callable[[Mapping[str, object], str, int], Mapping[str, object]]
    get_pty_broker: Callable[[], _PtyBrokerLike | None]
    broker_outcome_unknown_error_type: type[Exception]
    home: Path
    time_fn: Callable[[], float]


def _resolve_stale_targets(
    *,
    provider_filter: str,
    target_ids: list[str],
    deps: WorkerKillDeps,
) -> tuple[list[str], list[str]]:
    fresh_stale_ids: list[str] = []
    if provider_filter in ("all", "claude"):
        worker_patterns = list(deps.configured_worker_path_patterns())
        for raw_sid in deps.claude_stale_session_ids():
            sid = raw_sid.strip()
            if not sid:
                continue
            project = deps.lookup_claude_project(sid) or ""
            if any(pattern in project for pattern in worker_patterns):
                fresh_stale_ids.append(sid)
    if provider_filter in ("all", "codex"):
        for worker in deps.collect_codex_workers(since_min=60 * 24):
            if worker.get("stale"):
                fresh_stale_ids.append(str(worker.get("id") or ""))
    if not target_ids:
        return fresh_stale_ids, []
    requested_ids = [str(item) for item in target_ids]
    fresh_stale_set = {
        deps.parse_agent_session_ref(str(item)) for item in fresh_stale_ids if str(item)
    }
    still_stale: list[str] = []
    skips: list[str] = []
    for rid in requested_ids:
        if deps.parse_agent_session_ref(rid) in fresh_stale_set:
            still_stale.append(rid)
        else:
            skips.append(f"{rid} (no longer stale)")
    return still_stale, skips


def _resolve_kill_candidate(
    provider: str,
    raw_sid: str,
    sid: str,
    *,
    deps: WorkerKillDeps,
) -> tuple[str, bool, Mapping[str, object] | None, str, str] | None:
    if provider == "codex":
        resolved = deps.resolve_alias("codex", sid)
        valid = deps.safe_agent_native_id(resolved)
        row = deps.registry_get("codex", resolved) if valid else None
        return resolved, valid, row, "Codex", raw_sid
    if provider == "claude":
        valid = deps.safe_session_id(sid)
        row = deps.claude_session_record(sid) if valid else None
        return sid, valid, row, "Claude", sid
    return None


def _handle_worker_kill_duplicates(
    *,
    device_id: object,
    receipt_session_id: str,
    client_action_id: str,
    body_hash: str,
    deps: WorkerKillDeps,
) -> bool:
    deduped_receipt, conflict = deps.receipt_duplicate_response(
        device_id, receipt_session_id, client_action_id, body_hash, action_kind="worker_kill"
    )
    if conflict:
        conflict_err = _as_map(conflict.get("error"))
        deps.store_action_receipt(
            device_id,
            receipt_session_id,
            client_action_id,
            body_hash,
            conflict["receipt"],
            action_kind="worker_kill",
            audit_action={"type": "idempotency_conflict"},
            persist=False,
        )
        deps.send_json(
            {
                "ok": False,
                "killed": [],
                "skipped": [],
                "errors": [conflict_err.get("message")],
                "receipt": conflict["receipt"],
                "deduped": True,
                "error_code": conflict_err.get("code"),
            },
            status=coerce_int(conflict.get("status")) or 409,
        )
        return True
    if deduped_receipt:
        replay, replay_status = deps.receipt_replay_response(
            deduped_receipt,
            {
                "ok": deduped_receipt.get("state") == "applied",
                "killed": [],
                "skipped": [],
                "errors": [],
                "deduped": True,
            },
        )
        raw_err = replay.get("error")
        if isinstance(raw_err, Mapping):
            replay["error"] = cast(Mapping[str, object], raw_err).get("message")
        deps.send_json(replay, status=replay_status)
        return True
    return False


def handle_worker_kill(*, deps: WorkerKillDeps) -> None:
    try:
        decoded = cast(object, json.loads(deps.read_body() or b"{}"))
    except json.JSONDecodeError:
        deps.send_error(400, "body must be JSON")
        return
    payload = _as_map(decoded)
    raw_ids = payload.get("session_ids")
    target_ids: list[str] = (
        [str(item) for item in cast(Sequence[object], raw_ids)]
        if isinstance(raw_ids, list)
        else []
    )
    kill_filter = payload.get("filter")
    provider_filter = str(payload.get("provider") or "claude").lower()
    if not deps.valid_provider_filter(provider_filter):
        deps.send_unknown_provider(provider_filter)
        return
    client_action_id = _text(deps.get_header("X-Pairling-Action-Id"))
    if not deps.valid_client_action_id(client_action_id):
        deps.reply_error(
            400,
            "action_id_required",
            "A valid X-Pairling-Action-Id is required to stop workers.",
            extra={"error_code": "action_id_required"},
        )
        return
    device_id = deps.get_device_id()
    receipt_session_id = f"worker-kill:{provider_filter}:{kill_filter or 'ids'}"
    body_hash = deps.receipt_body_hash({
        "session_ids": sorted(target_ids),
        "filter": kill_filter,
        "provider": provider_filter,
    })
    if _handle_worker_kill_duplicates(
        device_id=device_id,
        receipt_session_id=receipt_session_id,
        client_action_id=client_action_id,
        body_hash=body_hash,
        deps=deps,
    ):
        return

    stale_intersection_skips: list[str] = []
    if kill_filter == "stale":
        target_ids, stale_intersection_skips = _resolve_stale_targets(
            provider_filter=provider_filter, target_ids=target_ids, deps=deps
        )

    if len(target_ids) > 100:
        too_many_message = f"too many ids ({len(target_ids)}); max 100"
        receipt = deps.make_action_receipt(
            client_action_id=client_action_id or None,
            state="rejected",
            phases=deps.receipt_phases(validated=False, applied=False, pty_written=False),
            backend="worker_kill",
        )
        deps.receipt_attach_response(
            receipt,
            http_status=400,
            error_code="too_many_targets",
            error_message=too_many_message,
            fields={
                "killed": [],
                "skipped": [],
                "errors": [too_many_message],
                "outcome_indeterminate": False,
            },
        )
        deps.store_action_receipt(
            device_id,
            receipt_session_id,
            client_action_id or None,
            body_hash,
            receipt,
            action_kind="worker_kill",
            audit_action={"type": "worker_kill_rejected", "reason": "too_many_ids"},
        )
        deps.send_json(
            {
                "ok": False,
                "killed": [],
                "skipped": [],
                "errors": [too_many_message],
                "error_code": "too_many_targets",
                "receipt": receipt,
                "deduped": False,
            },
            status=400,
        )
        return

    killed: list[str] = []
    skipped: list[str] = list(stale_intersection_skips)
    errors: list[str] = []
    identity_drift = False
    broker_runtime_mismatch = False
    broker_unavailable = False
    outcome_indeterminate = False
    terminal_error_code: str | None = None
    broker = deps.get_pty_broker()

    for raw_sid in target_ids:
        provider, parsed_sid = deps.parse_agent_session_ref(str(raw_sid or ""))
        if provider_filter != "all" and provider != provider_filter:
            skipped.append(f"{raw_sid} (provider mismatch)")
            continue
        resolved = _resolve_kill_candidate(provider, str(raw_sid), parsed_sid, deps=deps)
        if resolved is None:
            skipped.append(str(raw_sid))
            continue
        sid, valid_id, row, provider_label, idle_label = resolved
        if not valid_id:
            skipped.append(str(raw_sid))
            continue
        if not row:
            skipped.append(f"{raw_sid} (no {provider_label} registry row)")
            continue
        if int(max(0.0, deps.time_fn() - (coerce_float(row.get("last_heartbeat")) or 0.0))) < 300:
            skipped.append(f"{idle_label} (active <5min)")
            continue
        current_row, pid, verification_error = deps.verified_session_signal_target(provider, sid)
        if verification_error == "process_identity_unverified":
            identity_drift = True
            terminal_error_code = terminal_error_code or "process_identity_unverified"
            errors.append(f"{raw_sid}: process identity changed; refresh before stopping")
            continue
        if verification_error:
            if provider == "codex":
                deps.registry_mark_closed("codex", sid)
                killed.append(f"{raw_sid} (no live process; registry closed)")
            else:
                killed.append(f"{raw_sid} (no live process; row remains)")
            continue
        cur_hb = coerce_float((current_row or _EMPTY_MAP).get("last_heartbeat")) or 0.0
        if int(max(0.0, deps.time_fn() - cur_hb)) < 300:
            skipped.append(f"{idle_label} (active <5min)")
            continue

        qualified_sid = deps.qualified_session_id(provider, sid)
        broker_row: Mapping[str, object] | None = row
        if provider == "claude":
            broker_row = deps.registry_get("claude", sid) or deps.registry_row_for_broker_id(
                "claude", qualified_sid
            )
        broker_found = deps.broker_session_for(qualified_sid)
        durable_broker_id = deps.durable_broker_id_from_row(
            broker_row, provider=provider, native_id=sid
        )

        def mark_worker_closed(p: str = provider, s: str = sid) -> None:
            if p == "codex":
                deps.registry_mark_closed("codex", s)
            else:
                deps.mark_session_closed(s)

        if broker_found and broker is not None:
            _public_id, broker_session = broker_found
            broker_id = deps.broker_session_id(broker_session)
            if not deps.broker_session_owns_identity(broker_session, provider, sid):
                identity_drift = True
                terminal_error_code = terminal_error_code or "process_identity_unverified"
                errors.append(f"{raw_sid}: broker ownership changed; refresh before stopping")
                continue
            if not deps.broker_is_current_runtime():
                broker_runtime_mismatch = True
                terminal_error_code = terminal_error_code or "broker_requires_current_runtime"
                errors.append(f"{raw_sid}: termination requires the current terminal broker")
                continue
            try:
                result = broker.terminate(broker_id, int(signal.SIGTERM))
            except deps.broker_outcome_unknown_error_type as exc:
                outcome_indeterminate = True
                terminal_error_code = "worker_kill_outcome_unknown"
                errors.append(f"{raw_sid}: termination outcome is unknown: {str(exc)[:100]}")
                continue
            except Exception as exc:  # allow-swallow: broker terminate error recorded in errors list
                broker_unavailable = True
                terminal_error_code = terminal_error_code or "broker_unavailable"
                errors.append(f"{raw_sid}: terminal broker unavailable: {str(exc)[:100]}")
                continue
            if not bool(result.get("ok")):
                if result.get("outcome_indeterminate"):
                    outcome_indeterminate = True
                    terminal_error_code = "worker_kill_outcome_unknown"
                else:
                    terminal_error_code = terminal_error_code or str(
                        result.get("error_code") or "worker_kill_failed"
                    )
                err_msg = str(result.get("error") or result.get("reason") or "termination failed")[:120]
                errors.append(f"{raw_sid}: {err_msg}")
                continue
            mark_worker_closed()
            killed.append(str(raw_sid))
            continue
        if durable_broker_id:
            broker_unavailable = True
            terminal_error_code = terminal_error_code or "broker_unavailable"
            errors.append(f"{raw_sid}: terminal broker is unavailable; no direct signal was sent")
            continue

        termination = deps.terminate_direct_session_process(current_row or row, provider, pid)
        if not termination.get("ok"):
            if termination.get("outcome_indeterminate"):
                outcome_indeterminate = True
                terminal_error_code = "worker_kill_outcome_unknown"
            terminal_error_code = terminal_error_code or str(
                termination.get("error_code") or "worker_kill_failed"
            )
            errors.append(f"{raw_sid}: {str(termination.get('error') or 'termination failed')[:120]}")
            continue
        mark_worker_closed()
        killed.append(str(raw_sid))

    audit_dir = deps.home / ".claude" / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    with open(audit_dir / "worker-kills.jsonl", "a", encoding="utf-8") as fh:
        _ = fh.write(
            json.dumps({
                "timestamp": deps.time_fn(),
                "killer": "phone-companion",
                "filter": kill_filter,
                "provider": provider_filter,
                "target_count": len(target_ids),
                "killed": killed,
                "skipped": skipped,
                "errors": errors,
            })
            + "\n"
        )

    if outcome_indeterminate:
        response_status = 502
        terminal_error_code = "worker_kill_outcome_unknown"
    elif identity_drift or broker_runtime_mismatch:
        response_status = 409
    elif broker_unavailable:
        response_status = 503
    elif errors:
        response_status = 502
    else:
        response_status = 200

    receipt = deps.make_action_receipt(
        client_action_id=client_action_id or None,
        state="indeterminate" if outcome_indeterminate else ("applied" if not errors else "failed"),
        phases=deps.receipt_phases(validated=True, applied=not errors, pty_written=False),
        backend="worker_kill",
    )
    deps.receipt_attach_response(
        receipt,
        http_status=response_status,
        error_code=terminal_error_code if errors else None,
        error_message=errors[0] if errors else None,
        fields={
            "killed": killed,
            "skipped": skipped,
            "errors": errors,
            "outcome_indeterminate": outcome_indeterminate,
        },
    )
    deps.store_action_receipt(
        device_id,
        receipt_session_id,
        client_action_id or None,
        body_hash,
        receipt,
        action_kind="worker_kill",
        audit_action={
            "type": "worker_kill",
            "filter": kill_filter,
            "provider": provider_filter,
            "target_count": len(target_ids),
            "killed_count": len(killed),
            "skipped_count": len(skipped),
            "error_count": len(errors),
        },
    )
    response: dict[str, object] = {
        "ok": receipt.get("state") == "applied",
        "killed": killed,
        "skipped": skipped,
        "errors": errors,
        "receipt": receipt,
        "deduped": False,
        "outcome_indeterminate": outcome_indeterminate,
    }
    if terminal_error_code:
        response["error_code"] = terminal_error_code
    deps.send_json(response, status=response_status)
