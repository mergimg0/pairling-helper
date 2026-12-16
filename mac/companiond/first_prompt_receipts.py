"""Durable first-prompt delivery records and background receipt retry worker."""

from __future__ import annotations

import hashlib
import sys
import threading
from collections.abc import Callable, Mapping, MutableMapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, assert_never, cast

import state_sidecars as _state_sidecars
from daemon_types import ProviderId

DeliveryTerminalState = Literal["delivered", "failed", "indeterminate"]


@dataclass(frozen=True, slots=True)
class DeliveredOutcome:
    kind: Literal["delivered"] = "delivered"


@dataclass(frozen=True, slots=True)
class FailedOutcome:
    kind: Literal["failed"] = "failed"


@dataclass(frozen=True, slots=True)
class IndeterminateOutcome:
    kind: Literal["indeterminate"] = "indeterminate"


DeliveryOutcome = DeliveredOutcome | FailedOutcome | IndeterminateOutcome


def parse_delivery_outcome(raw_state: str) -> DeliveryOutcome | None:
    if raw_state == "delivered":
        return DeliveredOutcome()
    if raw_state == "failed":
        return FailedOutcome()
    if raw_state == "indeterminate":
        return IndeterminateOutcome()
    return None


def _float_val(raw: object, default: float = 0.0) -> float:
    if isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return float(raw)
    return default


def _int_val(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return int(raw)
    return default


class ThreadLike(Protocol):
    def start(self) -> None: ...


@dataclass(frozen=True, slots=True)
class ReceiptPublishDeps:
    resolve_native_alias: Callable[[str, str], str]
    qualified_session_id: Callable[[str, str], str]
    make_action_receipt: Callable[..., dict[str, object]]
    receipt_phases: Callable[..., dict[str, object]]
    append_live_control_receipt: Callable[..., object]


@dataclass(frozen=True, slots=True)
class ReceiptRetryDeps:
    delivery_lock: threading.RLock
    retry_requests: dict[str, dict[str, object]]
    retry_wake: threading.Event
    get_worker_active: Callable[[], bool]
    set_worker_active: Callable[[bool], None]
    get_worker_generation: Callable[[], int]
    inc_worker_generation: Callable[[], int]
    read_delivery: Callable[[str, str], dict[str, object] | None]
    publish_receipt: Callable[[Mapping[str, object]], None]
    ensure_worker_locked: Callable[[], None]
    thread_factory: Callable[..., ThreadLike]
    monotonic: Callable[[], float]


def first_prompt_delivery_path(delivery_dir: Path, provider: str, native_id: str) -> Path:
    key = hashlib.sha256(f"{provider}\0{native_id}".encode()).hexdigest()
    return delivery_dir / f"{key}.json"


def read_first_prompt_delivery(
    delivery_dir: Path, provider: str, native_id: str,
) -> dict[str, object] | None:  # allow-wire-dict
    return _state_sidecars.read_first_prompt_delivery(delivery_dir, provider, native_id)


def write_first_prompt_delivery(
    delivery_dir: Path,
    record: Mapping[str, object],
    *,
    time_now: Callable[[], float],
    notify_state_changed: Callable[[], None],
) -> None:
    _state_sidecars.write_first_prompt_delivery(
        delivery_dir, dict(record), updated_at=time_now(),
    )
    notify_state_changed()


def publish_first_prompt_delivery_receipt(
    deps: ReceiptPublishDeps, record: Mapping[str, object],
) -> None:
    outcome = parse_delivery_outcome(str(record.get("state") or ""))
    if outcome is None:
        return
    provider = str(record.get("provider") or "")
    native_id = str(record.get("native_id") or "")
    pid = ProviderId.parse(provider)
    if pid is None or not native_id:
        return
    receipt_native_id = (
        deps.resolve_native_alias(provider, native_id) if pid is ProviderId.ANTIGRAVITY else native_id
    ) or native_id

    match outcome:
        case DeliveredOutcome():
            receipt_state = "applied"
            default_pty_written: bool | None = True
            applied_flag = True
        case FailedOutcome():
            receipt_state = "failed"
            default_pty_written = False
            applied_flag = False
        case IndeterminateOutcome():
            receipt_state = "indeterminate"
            default_pty_written = None
            applied_flag = False
        case _:
            assert_never(outcome)

    raw_pty = record.get("pty_written")
    recorded_pty_written: bool | None = raw_pty if isinstance(raw_pty, bool) else default_pty_written
    receipt = deps.make_action_receipt(
        client_action_id=str(record.get("client_action_id") or "") or None,
        state=receipt_state,
        phases=deps.receipt_phases(
            validated=True, applied=applied_flag, pty_written=recorded_pty_written,
        ),
        backend="first_prompt_delivery",
    )
    if isinstance(outcome, IndeterminateOutcome) and recorded_pty_written is None:
        raw_phases = receipt.get("phases")
        if isinstance(raw_phases, MutableMapping):
            cast(MutableMapping[str, object], raw_phases)["pty_write_state"] = "unknown"
    _ = deps.append_live_control_receipt(
        device_id=str(record.get("device_id") or "") or None,
        session_id=deps.qualified_session_id(provider, receipt_native_id),
        client_action_id=str(record.get("client_action_id") or "") or None,
        action_kind="first_prompt_delivery",
        audit_action={"type": "first_prompt_delivery", "state": outcome.kind},
        receipt=receipt,
    )


def run_first_prompt_delivery_receipt_retry_worker(
    deps: ReceiptRetryDeps, worker_generation: int,
) -> None:
    try:
        while True:
            wait_seconds = 0.0
            request: dict[str, object] | None = None
            record: dict[str, object] | None = None
            with deps.delivery_lock:
                if not deps.retry_requests:
                    deps.retry_wake.clear()
                    if deps.get_worker_generation() == worker_generation:
                        deps.set_worker_active(False)
                    return
                now = deps.monotonic()
                current_key, current_request = min(
                    deps.retry_requests.items(),
                    key=lambda item: _float_val(item[1].get("next_attempt_at")),
                )
                next_attempt_at = _float_val(current_request.get("next_attempt_at"))
                if next_attempt_at > now:
                    wait_seconds = next_attempt_at - now
                    deps.retry_wake.clear()
                else:
                    request = dict(current_request)
                    request["retry_key"] = current_key
                    record = deps.read_delivery(
                        str(request.get("provider") or ""), str(request.get("native_id") or ""),
                    )
                    if record is None or parse_delivery_outcome(str(record.get("state") or "")) is None:
                        queued = deps.retry_requests.get(current_key)
                        if queued and queued.get("generation") == request.get("generation"):
                            _ = deps.retry_requests.pop(current_key, None)
                        request = None

            if wait_seconds > 0:
                _ = deps.retry_wake.wait(timeout=wait_seconds)
                continue
            if request is None or record is None:
                continue

            current_key = str(request["retry_key"])
            provider_value = str(request.get("provider") or "")
            native_id_value = str(request.get("native_id") or "")
            try:
                deps.publish_receipt(record)
            except Exception as exc:  # noqa: BLE001 - receipt retry is isolated
                print(
                    "[first-prompt] receipt retry failed for "
                    f"{provider_value}:{native_id_value}: "
                    f"{type(exc).__name__}: {str(exc)[:100]}",
                    file=sys.stderr,
                    flush=True,
                )
                with deps.delivery_lock:
                    queued = deps.retry_requests.get(current_key)
                    if queued and queued.get("generation") == request.get("generation"):
                        delay = min(max(_float_val(request.get("delay"), 0.25), 0.25) * 2, 30.0)
                        queued["delay"] = delay
                        queued["next_attempt_at"] = deps.monotonic() + delay
                continue

            with deps.delivery_lock:
                queued = deps.retry_requests.get(current_key)
                latest = deps.read_delivery(provider_value, native_id_value)
                if (
                    queued
                    and queued.get("generation") == request.get("generation")
                    and latest == record
                ):
                    _ = deps.retry_requests.pop(current_key, None)
                elif queued:
                    queued["delay"] = 0.25
                    queued["next_attempt_at"] = deps.monotonic()
                    deps.retry_wake.set()
    except Exception as exc:  # noqa: BLE001 - keep queued truth for a later ensure
        print(
            "[first-prompt] receipt retry worker stopped unexpectedly: "
            f"{type(exc).__name__}: {str(exc)[:100]}",
            file=sys.stderr,
            flush=True,
        )
    finally:
        with deps.delivery_lock:
            if deps.get_worker_generation() == worker_generation:
                deps.set_worker_active(False)
                if deps.retry_requests:
                    retry_at = deps.monotonic() + 0.25
                    for queued in deps.retry_requests.values():
                        queued["next_attempt_at"] = max(
                            _float_val(queued.get("next_attempt_at")), retry_at,
                        )
                    try:
                        deps.ensure_worker_locked()
                    except Exception as exc:  # noqa: BLE001 - truth stays queued
                        print(
                            "[first-prompt] could not restart receipt retry: "
                            f"{type(exc).__name__}: {str(exc)[:100]}",
                            file=sys.stderr,
                            flush=True,
                        )
            deps.retry_wake.set()


def ensure_receipt_retry_worker_locked(
    deps: ReceiptRetryDeps, run_worker: Callable[[int], None],
) -> None:
    """Start the one receipt worker while the delivery lock is held."""
    if deps.get_worker_active() or not deps.retry_requests:
        return
    worker_generation = deps.inc_worker_generation()
    worker = deps.thread_factory(
        target=lambda: run_worker(worker_generation),
        name="pairling-first-prompt-receipts",
        daemon=True,
    )
    deps.set_worker_active(True)
    try:
        worker.start()
    except Exception:
        deps.set_worker_active(False)
        raise


def schedule_receipt_retry(deps: ReceiptRetryDeps, provider: str, native_id: str) -> None:
    """Retry receipt storage without changing durable delivery truth."""
    retry_key = f"{provider}:{native_id}"
    start_error: Exception | None = None
    with deps.delivery_lock:
        previous: Mapping[str, object] = deps.retry_requests.get(retry_key) or {}
        generation = _int_val(previous.get("generation")) + 1
        deps.retry_requests[retry_key] = {
            "provider": provider,
            "native_id": native_id,
            "generation": generation,
            "delay": 0.25,
            "next_attempt_at": deps.monotonic(),
        }
        deps.retry_wake.set()
        try:
            deps.ensure_worker_locked()
        except Exception as exc:  # noqa: BLE001 - durable truth remains queued
            start_error = exc

    if start_error is not None:
        print(
            "[first-prompt] could not start receipt retry for "
            f"{provider}:{native_id}: {type(start_error).__name__}: "
            f"{str(start_error)[:100]}",
            file=sys.stderr,
            flush=True,
        )


def publish_receipt_or_retry(
    record: Mapping[str, object],
    *,
    publish_receipt: Callable[[Mapping[str, object]], None],
    schedule_retry: Callable[[str, str], None],
) -> None:
    try:
        publish_receipt(record)
    except Exception as exc:  # noqa: BLE001 - never roll back provider delivery truth
        provider = str(record.get("provider") or "")
        native_id = str(record.get("native_id") or "")
        print(
            "[first-prompt] receipt publish failed for "
            f"{provider}:{native_id}: {type(exc).__name__}: {str(exc)[:100]}",
            file=sys.stderr,
            flush=True,
        )
        schedule_retry(provider, native_id)


def finish_first_prompt_delivery(
    provider: str,
    native_id: str,
    *,
    state: str,
    reason: str | None = None,
    delivery_lock: threading.RLock,
    read_delivery: Callable[[str, str], Mapping[str, object] | None],
    write_delivery: Callable[[Mapping[str, object]], None],
    publish_or_retry: Callable[[Mapping[str, object]], None],
    time_now: Callable[[], float],
) -> None:
    with delivery_lock:
        existing_rec = read_delivery(provider, native_id)
        record: dict[str, object] = dict(existing_rec) if existing_rec is not None else {
            "schema_version": 1,
            "provider": provider,
            "native_id": native_id,
        }
        recorded_state = str(record.get("state") or "")
        is_noop_terminal_finish = recorded_state in {"delivered", "failed"} or (
            recorded_state == "indeterminate" and state == "indeterminate"
        )
        if not is_noop_terminal_finish:
            record["state"] = state
            record["reason"] = reason
            record["finished_at"] = time_now()
            if state in {"delivered", "failed"}:
                _ = record.pop("text", None)
            write_delivery(record)
        published_record = dict(record)
    publish_or_retry(published_record)
