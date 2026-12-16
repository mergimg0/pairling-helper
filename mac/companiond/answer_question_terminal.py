"""Effectful terminal TUI question dispatch over PTY broker and Terminal.app."""

from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol, assert_never, cast

from answer_question_plan import (
    TuiAwaitWriteinStep,
    TuiKeyName,
    TuiKeyStep,
    TuiPauseStep,
    TuiStep,
    TuiTextStep,
    build_terminal_question_steps,
    chunk_utf8_text,
    normalize_terminal_question_text,
    snapshot_rows_text,
    validate_terminal_question_answers,
)

_TTY_PATH_RE = re.compile(r"/dev/ttys[0-9]{3,}")
_BROKER_KEY_BYTES: dict[TuiKeyName, bytes] = {
    "up": b"\x1b[A",
    "down": b"\x1b[B",
    "space": b" ",
    "enter": b"\r",
}
_TERMINAL_BACKEND = "terminal_question_dispatch"


class BrokerLike(Protocol):
    def control(self, broker_id: str, payload: Mapping[str, object]) -> object: ...


@dataclass(frozen=True, slots=True)
class TerminalQuestionDeps:
    pty_broker: BrokerLike | None
    qualified_session_id: Callable[[str, str], str]
    sanitize_terminal_text: Callable[[str], tuple[str | None, Mapping[str, object] | None]]
    broker_snapshot_or_none: Callable[[str], Mapping[str, object] | None]
    type_terminal_app_segments_exact: Callable[[str, Sequence[tuple[str, str]]], Mapping[str, object]]
    wake_terminal_stream_soon: Callable[[str], None]
    sleep: Callable[[float], None]
    monotonic: Callable[[], float]


def _coerce_int(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return int(raw)
    return default


def _terminal_error(status: int, code: str, message: str) -> dict[str, object]:  # allow-wire-dict
    return {
        "ok": False,
        "status": status,
        "code": code,
        "message": message,
        "backend": _TERMINAL_BACKEND,
    }


def broker_wait_for_antigravity_writein_prompt(
    broker_id: str,
    *,
    broker_snapshot_or_none: Callable[[str], Mapping[str, object] | None],
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
    timeout_s: float = 0.6,
    poll_s: float = 0.05,
) -> bool:
    """Wait briefly for Antigravity's `Your answer:` write-in input after pressing Enter."""
    deadline = monotonic() + max(0.05, timeout_s)
    saw_rows = False
    while True:
        snap = broker_snapshot_or_none(broker_id)
        rows = snapshot_rows_text(snap)
        if rows:
            saw_rows = True
            joined = "\n".join(rows)
            if "Your answer:" in joined or "Write-in" not in joined:
                return True
        if monotonic() >= deadline:
            return not saw_rows
        sleep(poll_s)


@dataclass(frozen=True, slots=True)
class _BrokerProofResult:
    proof: Mapping[str, object]
    generation: int
    saw_writein: bool


def _extract_broker_proof(
    deps: TerminalQuestionDeps,
    broker: BrokerLike,
    broker_id: str,
    session_key: str,
    provider: str,
) -> _BrokerProofResult | None:
    pair: object = None
    snapshot_pair_fn = cast(Callable[..., object] | None, getattr(broker, "snapshot_pair", None))
    if callable(snapshot_pair_fn):
        with suppress(Exception):
            pair = snapshot_pair_fn(broker_id, public_session_id=session_key)
    if isinstance(pair, Mapping):
        pair_map = cast(Mapping[str, object], pair)
        raw_proof = pair_map.get("control_proof")
        if isinstance(raw_proof, Mapping):
            proof: dict[str, object] = dict(cast(Mapping[str, object], raw_proof))
            rows = snapshot_rows_text(pair_map.get("snapshot") or pair_map)
            saw_writein = provider == "antigravity" and any("Write-in" in r for r in rows)
            return _BrokerProofResult(proof, _coerce_int(proof.get("generation")), saw_writein)
    snap = deps.broker_snapshot_or_none(broker_id)
    if not isinstance(snap, Mapping):
        return None
    gen = _coerce_int(snap.get("generation"))
    fallback_proof: dict[str, object] = {
        "session_id": broker_id,
        "screen_hash": str(snap.get("screen_hash") or ""),
        "nonce": str(snap.get("nonce") or ""),
        "generation": gen,
    }
    rows = snapshot_rows_text(snap)
    saw_writein = provider == "antigravity" and any("Write-in" in r for r in rows)
    return _BrokerProofResult(fallback_proof, gen, saw_writein)


def _dispatch_broker_vt(
    deps: TerminalQuestionDeps,
    *,
    broker_id: str,
    session_key: str,
    provider: str,
    steps: Sequence[TuiStep],
) -> dict[str, object]:  # allow-wire-dict
    broker = deps.pty_broker
    if broker is None or not broker_id:
        return _terminal_error(503, "broker_unavailable", "Terminal broker is unavailable.")
    dispatch_device = "question-dispatch"
    input_epoch = f"qdisp_{secrets.token_hex(12)}"
    entered_gen = 0
    entered = False
    saw_writein_menu = False
    for _ in range(3):
        proof_res = _extract_broker_proof(deps, broker, broker_id, session_key, provider)
        if proof_res is None:
            break
        entered_gen = proof_res.generation
        if proof_res.saw_writein:
            saw_writein_menu = True
        try:
            enter_res = broker.control(broker_id, {
                "type": "input_mode_enter",
                "input_epoch": input_epoch,
                "device_id": dispatch_device,
                "control_proof": proof_res.proof,
            })
        except Exception as exc:  # noqa: BLE001 - broker control transport failure
            return _terminal_error(
                502,
                "answer_dispatch_failed",
                f"Terminal broker could not accept the answer: {type(exc).__name__}",
            )
        if isinstance(enter_res, Mapping):
            enter_map = cast(Mapping[str, object], enter_res)
            if enter_map.get("ok"):
                entered = True
                raw_gen = enter_map.get("generation")
                if isinstance(raw_gen, int) and not isinstance(raw_gen, bool):
                    entered_gen = raw_gen
                break
            if enter_map.get("reason") == "stale_screen":
                deps.sleep(0.03)
                continue
        break
    if not entered:
        return _terminal_error(
            503, "answer_dispatch_failed", "Terminal broker could not open question input dispatch.",
        )

    seq = 1
    current_gen = entered_gen

    def send_chunk(raw_bytes: bytes) -> bool:
        nonlocal seq, current_gen
        for offset in range(0, len(raw_bytes), 900):
            chunk = raw_bytes[offset:offset + 900]
            res = broker.control(broker_id, {
                "type": "input",
                "b64": base64.b64encode(chunk).decode("ascii"),
                "input_epoch": input_epoch,
                "expected_generation": current_gen,
                "input_sequence": seq,
                "device_id": dispatch_device,
            })
            if not isinstance(res, Mapping):
                return False
            res_map = cast(Mapping[str, object], res)
            if not res_map.get("ok"):
                return False
            raw_gen = res_map.get("generation")
            if isinstance(raw_gen, int) and not isinstance(raw_gen, bool):
                current_gen = raw_gen
            seq = _coerce_int(res_map.get("next_sequence"), seq + 1)
        return True

    try:
        for idx, step in enumerate(steps):
            match step:
                case TuiPauseStep(seconds=secs):
                    deps.sleep(secs)
                    continue
                case TuiAwaitWriteinStep(fallback_seconds=secs):
                    if saw_writein_menu:
                        if not broker_wait_for_antigravity_writein_prompt(
                            broker_id,
                            broker_snapshot_or_none=deps.broker_snapshot_or_none,
                            sleep=deps.sleep,
                            monotonic=deps.monotonic,
                        ):
                            return _terminal_error(
                                503,
                                "answer_not_taken",
                                "Antigravity did not open the write-in answer prompt. "
                                "Answer it at the Mac or retry.",
                            )
                    else:
                        deps.sleep(secs)
                    continue
                case TuiKeyStep(key=key_name):
                    if not send_chunk(_BROKER_KEY_BYTES[key_name]):
                        return _terminal_error(
                            502,
                            "answer_dispatch_failed",
                            "Terminal broker did not confirm question key delivery.",
                        )
                case TuiTextStep(text=text_val):
                    paste = b"\x1b[200~" + text_val.encode("utf-8") + b"\x1b[201~"
                    if not send_chunk(paste):
                        return _terminal_error(
                            502,
                            "answer_dispatch_failed",
                            "Terminal broker did not confirm question text delivery.",
                        )
                case _:
                    assert_never(step)
            if idx + 1 < len(steps) and not isinstance(
                steps[idx + 1], (TuiPauseStep, TuiAwaitWriteinStep),
            ):
                deps.sleep(0.06)
    finally:
        with suppress(Exception):
            _ = broker.control(broker_id, {
                "type": "input_mode_exit",
                "input_epoch": input_epoch,
                "device_id": dispatch_device,
            })
    return {"ok": True, "status": 200, "session_id": session_key, "backend": _TERMINAL_BACKEND}


def _dispatch_terminal_app(
    deps: TerminalQuestionDeps,
    *,
    tty: str,
    session_key: str,
    steps: Sequence[TuiStep],
) -> dict[str, object]:  # allow-wire-dict
    if not _TTY_PATH_RE.fullmatch(tty):
        return _terminal_error(
            409,
            "question_not_answerable",
            "This question is not open to an answer from the phone. Answer it at the Mac.",
        )

    batches: list[tuple[float, list[TuiKeyStep | TuiTextStep]]] = []
    pending_pause = 0.0
    current_batch: list[TuiKeyStep | TuiTextStep] = []
    for step in steps:
        match step:
            case TuiPauseStep(seconds=secs):
                if current_batch:
                    batches.append((pending_pause, current_batch))
                    current_batch = []
                    pending_pause = 0.0
                pending_pause += secs
            case TuiAwaitWriteinStep(fallback_seconds=secs):
                if current_batch:
                    batches.append((pending_pause, current_batch))
                    current_batch = []
                    pending_pause = 0.0
                pending_pause += secs
            case TuiKeyStep() | TuiTextStep():
                current_batch.append(step)
            case _:
                assert_never(step)
    if current_batch:
        batches.append((pending_pause, current_batch))

    def flush(segs: list[tuple[str, str]]) -> dict[str, object] | None:  # allow-wire-dict
        if not segs:
            return None
        res = deps.type_terminal_app_segments_exact(tty, segs)
        if not res.get("ok"):
            return _terminal_error(
                _coerce_int(res.get("status"), 502) or 502,
                "answer_dispatch_failed",
                str(res.get("reason") or "Terminal question dispatch failed."),
            )
        return None

    for batch_idx, (delay_before, batch) in enumerate(batches):
        if batch_idx > 0 and delay_before > 0:
            deps.sleep(delay_before)
        segments: list[tuple[str, str]] = []
        segment_bytes = 0

        def push_text(
            piece: str, *, require_nonempty_flush: bool = False,
        ) -> dict[str, object] | None:  # allow-wire-dict
            nonlocal segments, segment_bytes
            piece_bytes = len(piece.encode("utf-8"))
            should_flush = segment_bytes + piece_bytes > 1024 and (
                not require_nonempty_flush or bool(segments)
            )
            if should_flush:
                err_resp = flush(segments)
                if err_resp is not None:
                    return err_resp
                segments = []
                segment_bytes = 0
                deps.sleep(0.03)
            segments.append(("text", piece))
            segment_bytes += piece_bytes
            return None

        for step in batch:
            match step:
                case TuiKeyStep(key=key_name):
                    match key_name:
                        case "up" | "down":
                            segments.append(("key", key_name))
                        case "space":
                            err_resp = push_text(" ")
                            if err_resp is not None:
                                return err_resp
                        case "enter":
                            err_resp = push_text("\r")
                            if err_resp is not None:
                                return err_resp
                        case _:
                            assert_never(key_name)
                case TuiTextStep(text=text_val):
                    for chunk in chunk_utf8_text(text_val, max_bytes=900):
                        err_resp = push_text(chunk, require_nonempty_flush=True)
                        if err_resp is not None:
                            return err_resp
                case _:
                    assert_never(step)
        err_resp = flush(segments)
        if err_resp is not None:
            return err_resp

    deps.wake_terminal_stream_soon(session_key)
    return {"ok": True, "status": 200, "session_id": session_key, "backend": _TERMINAL_BACKEND}


def answer_question_via_terminal(
    deps: TerminalQuestionDeps,
    session_row: Mapping[str, object],
    target: Mapping[str, object],
    questions: Sequence[Mapping[str, object]],
    answers: object,
) -> dict[str, object]:  # allow-wire-dict
    """Dispatch structured question answers cleanly through a live broker or Terminal.app TUI."""
    provider = str(target.get("provider") or session_row.get("provider") or "").strip().lower()
    native_id = str(target.get("native_id") or session_row.get("native_id") or "")
    session_key = str(target.get("session_id") or deps.qualified_session_id(provider, native_id))
    ordered = validate_terminal_question_answers(questions, answers)
    raw_steps = build_terminal_question_steps(ordered, provider=provider)

    normalized_steps: list[TuiStep] = []
    for step in raw_steps:
        if isinstance(step, TuiTextStep):
            sanitized, s_err = normalize_terminal_question_text(
                step.text, deps.sanitize_terminal_text,
            )
            if s_err is not None or sanitized is None:
                return _terminal_error(
                    400,
                    "answer_not_accepted",
                    str((s_err or {}).get("message") or "Invalid answer text."),
                )
            normalized_steps.append(TuiTextStep(sanitized))
        else:
            normalized_steps.append(step)

    source = str(target.get("source") or "")
    if source == "broker_vt":
        return _dispatch_broker_vt(
            deps,
            broker_id=str(target.get("broker_id") or ""),
            session_key=session_key,
            provider=provider,
            steps=normalized_steps,
        )
    if source == "terminal_app_contents":
        return _dispatch_terminal_app(
            deps,
            tty=str(target.get("tty") or ""),
            session_key=session_key,
            steps=normalized_steps,
        )
    return _terminal_error(
        409,
        "question_not_answerable",
        "This question is not open to an answer from the phone. Answer it at the Mac.",
    )
