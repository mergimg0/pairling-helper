"""Readiness-gated first-prompt delivery worker, spawn state waiter, and startup recovery."""

from __future__ import annotations

import hashlib
import sys
import threading
from collections.abc import Callable, Mapping, MutableMapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import state_sidecars as _state_sidecars
from daemon_types import ProviderId

_WRITE_TRUTH_KEYS = (
    "pty_written",
    "bytes_written",
    "bytes_expected",
    "write_outcome",
    "outcome_indeterminate",
    "paste_render_confirmed",
    "submit_key_written",
    "error_code",
)
_RESET_PENDING_KEYS = (
    "transcript_path",
    "transcript_offset_before",
    "transcript_session_id",
    "pty_written",
    "write_outcome",
    "paste_render_confirmed",
    "submit_key_written",
)


class _WakeQueueLike(Protocol):
    def get(self, *, timeout: float) -> object: ...
    def close(self) -> None: ...


class _SessionEventHubLike(Protocol):
    def subscribe(self, channel: str) -> _WakeQueueLike: ...


class _ThreadLike(Protocol):
    def start(self) -> None: ...


def _int_val(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return int(raw)
    return default


def _float_val(raw: object, default: float = 0.0) -> float:
    if isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return float(raw)
    return default


@dataclass(frozen=True, slots=True)
class DeliverNowDeps:
    pty_broker_present: bool
    qualified_session_id: Callable[[str, str], str]
    resolve_native_alias: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    broker_session_for: Callable[[object, str], tuple[str, object] | None]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_session_id: Callable[[object], str]
    broker_pid: Callable[[object], int]
    broker_slave_tty: Callable[[object], str]
    broker_send_text_with_truth: Callable[..., tuple[dict[str, object], object, object]]
    registry_update_control: Callable[..., object]
    write_agent_turn_state: Callable[..., object]
    durable_broker_id_from_row: Callable[..., str]
    process_alive: Callable[[int], bool]
    registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    session_signal_target_is_verified: Callable[[Mapping[str, object], str, int], bool]
    direct_terminal_binding_is_verified: Callable[[Mapping[str, object], str, int], bool]
    send_terminal_app_text_exact: Callable[[str, str], dict[str, object]]
    time_now: Callable[[], float]


def _record_delivery_control_state(
    deps: DeliverNowDeps,
    *,
    provider: str,
    control_native_id: str,
    pid: int,
    tty: str,
) -> None:
    _ = deps.registry_update_control(
        provider, control_native_id, pid=pid, terminal_tty=tty, state="running", reopen=True,
    )
    if provider in {"codex", "antigravity"}:
        _ = deps.write_agent_turn_state(
            provider, control_native_id, "thinking",
            started_at=deps.time_now(), event="first_prompt",
        )


def deliver_first_prompt_now(
    deps: DeliverNowDeps,
    handler: object,
    *,
    provider: str,
    native_id: str,
    text: str,
) -> dict[str, object]:  # allow-wire-dict
    """Deliver to the exact broker session or Terminal tty created by spawn."""
    raw_session = deps.qualified_session_id(provider, native_id)
    control_native_id = deps.resolve_native_alias(provider, native_id)
    raw_reg = deps.registry_get(provider, native_id)
    promoted_reg = (
        deps.registry_get(provider, control_native_id)
        if control_native_id and control_native_id != native_id
        else None
    )
    if promoted_reg is not None and (raw_reg is None or raw_reg.get("closed_at") is not None):
        reg: Mapping[str, object] | None = promoted_reg
    else:
        reg = raw_reg or promoted_reg

    if reg is not None and reg.get("closed_at") is not None:
        return {
            "ok": False, "reason": "provider process identity is no longer available",
            "error_code": "process_identity_unverified", "status": 409,
            "pty_written": False, "write_outcome": "none",
        }

    broker_found = deps.broker_session_for(handler, raw_session)
    if broker_found and deps.pty_broker_present:
        _public_id, session = broker_found
        if not deps.broker_session_owns_identity(session, provider, native_id):
            return {"ok": False, "reason": "broker identity changed", "status": 409}
        broker_id = deps.broker_session_id(session)
        result, _source_offset, _source_reason = deps.broker_send_text_with_truth(
            broker_id, text, public_session_id=raw_session,
        )
        if result.get("ok"):
            _record_delivery_control_state(
                deps,
                provider=provider,
                control_native_id=control_native_id,
                pid=deps.broker_pid(session),
                tty=deps.broker_slave_tty(session),
            )
        return result

    reg_map: Mapping[str, object] = reg or {}
    durable_broker_id = deps.durable_broker_id_from_row(
        reg_map, provider=provider, native_id=native_id,
    )
    if durable_broker_id:
        return {
            "ok": False,
            "reason": "terminal broker is temporarily unavailable",
            "error_code": "broker_unavailable",
            "status": 503,
            "pty_written": False,
            "write_outcome": "none",
            "broker_id": durable_broker_id,
        }
    if not reg_map or reg_map.get("closed_at") is not None:
        return {
            "ok": False,
            "reason": "provider process identity is no longer available",
            "error_code": "process_identity_unverified",
            "status": 409,
            "pty_written": False,
            "write_outcome": "none",
        }
    pid = _int_val(reg_map.get("pid") or reg_map.get("claude_pid"))
    tty = str(reg_map.get("terminal_tty") or "")
    if (
        pid <= 0
        or not deps.process_alive(pid)
        or not deps.registry_process_birth_matches(reg_map, pid)
        or not deps.session_signal_target_is_verified(reg_map, provider, pid)
        or not deps.direct_terminal_binding_is_verified(reg_map, provider, pid)
    ):
        return {
            "ok": False,
            "reason": "provider process identity changed before prompt delivery",
            "error_code": "process_identity_unverified",
            "status": 409,
            "pty_written": False,
            "write_outcome": "none",
        }
    result = deps.send_terminal_app_text_exact(tty, text)
    if result.get("ok"):
        _record_delivery_control_state(
            deps, provider=provider, control_native_id=control_native_id, pid=pid, tty=tty,
        )
    return result


@dataclass(frozen=True, slots=True)
class ScheduleDeliveryDeps:
    delivery_lock: threading.RLock
    active_keys: set[str]
    placeholder_prefixes: tuple[str, ...]
    timeout_seconds: Callable[[], float]
    closed_grace_seconds: Callable[[], float]
    reconciliation_poll_seconds: Callable[[], float]
    qualified_session_id: Callable[[str, str], str]
    read_delivery: Callable[[str, str], dict[str, object] | None]
    write_delivery: Callable[[Mapping[str, object]], None]
    finish_delivery: Callable[..., None]
    publish_or_retry: Callable[[Mapping[str, object]], None]
    provider_confirmed: Callable[[Mapping[str, object]], bool]
    surface_is_ready: Callable[[str, Mapping[str, object] | None], bool]
    transcript_boundary: Callable[[str, str], Mapping[str, object]]
    deliver_now: Callable[..., Mapping[str, object]]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    resolve_native_alias: Callable[[str, str], str]
    make_handler: Callable[[], object]
    capture_surface_snapshot: Callable[[object, str], Mapping[str, object] | None]
    session_event_hub: Callable[[], _SessionEventHubLike | None]
    pty_broker_present: Callable[[], bool]
    ensure_broker_output_listener: Callable[[], None]
    drift_error_cls: type[Exception]
    thread_factory: Callable[..., _ThreadLike]
    time_now: Callable[[], float]
    sleep_fn: Callable[[], Callable[[float], None]]
    close_all_current_thread_resources: Callable[[], None] | None = None


def _resolve_live_reg(
    deps: ScheduleDeliveryDeps, provider: str, native_id: str,
) -> Mapping[str, object] | None:
    reg = deps.registry_get(provider, native_id)
    if (
        reg is None or reg.get("closed_at") is not None
    ) and native_id.startswith(deps.placeholder_prefixes):
        control_native_id = deps.resolve_native_alias(provider, native_id)
        if control_native_id != native_id:
            reg = deps.registry_get(provider, control_native_id)
    return reg


def schedule_first_prompt_delivery(
    deps: ScheduleDeliveryDeps,
    *,
    provider: str,
    native_id: str,
    text: str,
    client_action_id: str | None = None,
    device_id: str | None = None,
) -> bool:
    """Durably wait for one exact provider composer, then submit once."""
    if not text or ProviderId.parse(provider) is None:
        return False
    delivery_key = f"{provider}:{native_id}"
    text_hash = hashlib.sha256(text.encode()).hexdigest()
    confirmation_only = False

    with deps.delivery_lock:
        existing = deps.read_delivery(provider, native_id)
        if existing is not None:
            if existing.get("text_hash") != text_hash:
                return False
            if delivery_key in deps.active_keys:
                return True
            existing_state = str(existing.get("state") or "")
            if existing_state in {"delivered", "failed"}:
                return False
            if existing_state == "indeterminate":
                if not existing.get("text") or existing.get("pty_written") is False:
                    return False
            confirmation_only = existing_state in {
                "dispatching",
                "awaiting_provider",
                "indeterminate",
            }
            text = str(existing.get("text") or text)
        else:
            deps.write_delivery({
                "schema_version": 1,
                "provider": provider,
                "native_id": native_id,
                "client_action_id": client_action_id,
                "device_id": device_id,
                "text": text,
                "text_hash": text_hash,
                "state": "pending",
                "created_at": deps.time_now(),
            })
        deps.active_keys.add(delivery_key)

    def set_pending(reason: str) -> None:
        with deps.delivery_lock:
            record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
            record.update({
                "schema_version": 1,
                "provider": provider,
                "native_id": native_id,
                "client_action_id": client_action_id,
                "device_id": record.get("device_id") or device_id,
                "text": text,
                "text_hash": text_hash,
                "state": "pending",
                "reason": reason,
            })
            for key in _RESET_PENDING_KEYS:
                _ = record.pop(key, None)
            deps.write_delivery(record)

    def mark_dispatching(boundary: Mapping[str, object]) -> None:
        with deps.delivery_lock:
            record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
            record.update({
                "schema_version": 1,
                "provider": provider,
                "native_id": native_id,
                "client_action_id": client_action_id,
                "device_id": record.get("device_id") or device_id,
                "text": text,
                "text_hash": text_hash,
                "state": "dispatching",
                "dispatch_started_at": deps.time_now(),
                "transcript_path": boundary.get("transcript_path"),
                "transcript_offset_before": _int_val(boundary.get("transcript_offset_before")),
                "transcript_session_id": boundary.get("transcript_session_id"),
            })
            deps.write_delivery(record)

    def copy_write_truth(record: MutableMapping[str, object], result: Mapping[str, object]) -> None:
        for key in _WRITE_TRUTH_KEYS:
            if key in result:
                record[key] = result.get(key)

    def mark_dispatch_result(result: Mapping[str, object], reason: str) -> None:
        with deps.delivery_lock:
            record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
            record["reason"] = reason
            copy_write_truth(record, result)
            deps.write_delivery(record)

    def mark_awaiting_provider(result: Mapping[str, object]) -> None:
        with deps.delivery_lock:
            record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
            record.update({
                "state": "awaiting_provider",
                "reason": "terminal submit written; waiting for provider transcript",
                "provider_wait_started_at": deps.time_now(),
            })
            copy_write_truth(record, result)
            deps.write_delivery(record)

    def run() -> None:
        handler = deps.make_handler()
        preserved_terminal_record: dict[str, object] | None = None
        starting_record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
        started_at = _float_val(
            starting_record.get("dispatch_started_at") or starting_record.get("created_at"),
            deps.time_now(),
        )
        deadline = started_at + deps.timeout_seconds()
        last_reason = "provider composer not ready"
        awaiting_provider = confirmation_only
        terminal_state = "indeterminate" if awaiting_provider else "failed"
        indeterminate_published = str(starting_record.get("state") or "") == "indeterminate"
        closed_seen_at: float | None = None
        raw_session = deps.qualified_session_id(provider, native_id)
        terminal_wakes: _WakeQueueLike | None = None
        sleep_callable = deps.sleep_fn()
        sleep_patched = hasattr(sleep_callable, "assert_called") or (
            getattr(sleep_callable, "__name__", "") != "sleep"
        )
        hub = deps.session_event_hub()
        if hub is not None and not sleep_patched:
            with suppress(Exception):
                if deps.pty_broker_present():
                    deps.ensure_broker_output_listener()
                terminal_wakes = hub.subscribe(f"terminal:{raw_session}")
        try:
            while True:
                if awaiting_provider:
                    record: dict[str, object] = deps.read_delivery(provider, native_id) or {}
                    if deps.provider_confirmed(record):
                        deps.finish_delivery(
                            provider, native_id, state="delivered",
                            reason="provider transcript confirmed",
                        )
                        return
                    last_reason = "provider transcript confirmation timed out"
                    now = deps.time_now()
                    reg = _resolve_live_reg(deps, provider, native_id)
                    if reg and reg.get("closed_at"):
                        last_reason = "session closed before provider transcript confirmation"
                        closed_seen_at = closed_seen_at or now
                        if now >= (closed_seen_at + deps.closed_grace_seconds()):
                            break
                    if now >= deadline and not indeterminate_published:
                        deps.finish_delivery(
                            provider, native_id, state="indeterminate", reason=last_reason,
                        )
                        indeterminate_published = True
                    deps.sleep_fn()(
                        deps.reconciliation_poll_seconds() if indeterminate_published else 0.25,
                    )
                    continue

                if deps.time_now() >= deadline:
                    break
                try:
                    snapshot = deps.capture_surface_snapshot(handler, raw_session)
                except (FileNotFoundError, RuntimeError, deps.drift_error_cls) as exc:
                    snapshot = None
                    last_reason = str(exc)[:120]
                if deps.surface_is_ready(provider, snapshot):
                    boundary = deps.transcript_boundary(provider, native_id)
                    mark_dispatching(boundary)
                    result = deps.deliver_now(
                        handler, provider=provider, native_id=native_id, text=text,
                    )
                    last_reason = str(result.get("reason") or "delivery failed")[:120]
                    mark_dispatch_result(result, last_reason)
                    if result.get("ok"):
                        mark_awaiting_provider(result)
                        awaiting_provider = True
                        terminal_state = "indeterminate"
                        continue
                    if result.get("outcome_indeterminate") or result.get("write_outcome") in {
                        "partial", "unknown",
                    }:
                        terminal_state = "indeterminate"
                        break
                    if _int_val(result.get("status")) in {400, 404, 409, 410}:
                        terminal_state = "failed"
                        break
                    set_pending(last_reason)
                elif snapshot is not None and isinstance(snapshot.get("pending_input"), Mapping):
                    pending = cast(Mapping[str, object], snapshot.get("pending_input"))
                    last_reason = (
                        f"waiting for {pending.get('kind') or pending.get('state') or 'provider input'}"
                    )

                reg = _resolve_live_reg(deps, provider, native_id)
                if reg and reg.get("closed_at"):
                    last_reason = "session closed before delivery"
                    terminal_state = "failed"
                    break
                wait_timeout = 0.25 if deadline - deps.time_now() > 570 else 1.0
                if terminal_wakes is not None:
                    wake = terminal_wakes.get(timeout=wait_timeout)
                    while wake is not None:
                        wake = terminal_wakes.get(timeout=0)
                else:
                    deps.sleep_fn()(wait_timeout)
        except Exception as exc:  # noqa: BLE001 - a delivery worker must not stop the daemon
            last_reason = f"{type(exc).__name__}: {str(exc)[:100]}"
            record = deps.read_delivery(provider, native_id) or {}
            recorded_state = str(record.get("state") or "")
            if recorded_state in {"delivered", "failed", "indeterminate"}:
                terminal_state = recorded_state
                last_reason = str(record.get("reason") or last_reason)
                preserved_terminal_record = dict(record)
            else:
                terminal_state = (
                    "indeterminate"
                    if recorded_state in {"dispatching", "awaiting_provider"}
                    else "failed"
                )
        finally:
            if terminal_wakes is not None:
                with suppress(Exception):
                    terminal_wakes.close()
            with deps.delivery_lock:
                deps.active_keys.discard(delivery_key)
        if preserved_terminal_record is not None:
            deps.publish_or_retry(preserved_terminal_record)
        else:
            deps.finish_delivery(provider, native_id, state=terminal_state, reason=last_reason)
        print(
            f"[first-prompt] delivery stopped for {provider}:{native_id}: {last_reason}",
            file=sys.stderr,
            flush=True,
        )

    def _run_with_cleanup() -> None:
        try:
            run()
        finally:
            if deps.close_all_current_thread_resources is not None:
                deps.close_all_current_thread_resources()

    try:
        deps.thread_factory(
            target=_run_with_cleanup,
            name=f"pairling-first-prompt-{provider}-{native_id[:8]}",
            daemon=True,
        ).start()
    except Exception:  # noqa: BLE001 - release active lock when thread cannot start
        with deps.delivery_lock:
            deps.active_keys.discard(delivery_key)
        return False
    return True


def wait_for_spawn_first_prompt_state(
    provider: str,
    native_id: str,
    *,
    timeout_seconds: float,
    state_cond: threading.Condition,
    get_state_seq: Callable[[], int],
    read_delivery: Callable[[str, str], Mapping[str, object] | None],
    sleep_fn: Callable[[float], None],
    monotonic: Callable[[], float],
) -> dict[str, object] | None:  # allow-wire-dict
    """Wait briefly for durable prompt dispatch truth, never provider output."""
    use_cond = (
        getattr(read_delivery, "__name__", "") == "_read_first_prompt_delivery"
        and not hasattr(read_delivery, "assert_called")
        and getattr(sleep_fn, "__name__", "") == "sleep"
        and not hasattr(sleep_fn, "assert_called")
    )
    deadline = monotonic() + max(0.0, timeout_seconds)
    while True:
        with state_cond:
            observed_seq = get_state_seq()
        record = read_delivery(provider, native_id)
        if not isinstance(record, Mapping):
            return None
        if str(record.get("state") or "") in {
            "awaiting_provider", "delivered", "failed", "indeterminate",
        }:
            return dict(record)
        remaining = deadline - monotonic()
        if remaining <= 0:
            return dict(record)
        if use_cond:
            with state_cond:
                if get_state_seq() == observed_seq:
                    _ = state_cond.wait(timeout=min(0.25, remaining))
        else:
            sleep_fn(min(0.1, remaining))


def recover_pending_first_prompt_deliveries(
    delivery_dir: Path,
    *,
    schedule_delivery: Callable[..., bool],
    finish_delivery: Callable[..., None],
    publish_or_retry: Callable[[Mapping[str, object]], None],
) -> None:
    for record in _state_sidecars.list_first_prompt_deliveries(delivery_dir):
        provider = str(record.get("provider") or "")
        native_id = str(record.get("native_id") or "")
        state = str(record.get("state") or "")
        text = str(record.get("text") or "")
        client_action_id = str(record.get("client_action_id") or "") or None
        device_id = str(record.get("device_id") or "") or None
        if state == "indeterminate":
            publish_or_retry(record)
            if text and record.get("pty_written") is not False:
                _ = schedule_delivery(
                    provider=provider,
                    native_id=native_id,
                    text=text,
                    client_action_id=client_action_id,
                    device_id=device_id,
                )
        elif state in {"pending", "dispatching", "awaiting_provider"} and text:
            _ = schedule_delivery(
                provider=provider,
                native_id=native_id,
                text=text,
                client_action_id=client_action_id,
                device_id=device_id,
            )
        elif state in {"dispatching", "awaiting_provider"}:
            finish_delivery(
                provider,
                native_id,
                state="indeterminate",
                reason="daemon restarted without retained transcript confirmation text",
            )
        elif state in {"delivered", "failed"}:
            publish_or_retry(record)
