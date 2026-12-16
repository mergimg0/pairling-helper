"""Polymorphic question answering across managed providers, OMP ask extension, and terminals."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast


def _text(value: object) -> str:
    return str(value or "").strip()


class _ExecutionResultLike(Protocol):
    @property
    def status(self) -> object: ...


class _ExecutionLike(Protocol):
    @property
    def result(self) -> _ExecutionResultLike: ...


class ProviderControlServiceLike(Protocol):
    def snapshot_status(self, target: Mapping[str, object]) -> Mapping[str, object]: ...
    def definition(self, operation_id: str) -> object: ...
    def normalize_input(self, definition: object, payload: Mapping[str, object]) -> object: ...
    def preflight(
        self,
        target: Mapping[str, object],
        definition: object,
        request: Mapping[str, object],
        normalized_input: object,
    ) -> object: ...
    def reserve_operation(self, prepared: object, *, client_action_id: str) -> object: ...
    def execute(
        self, prepared: object, reservation: object, *, confirmation_verified: bool,
    ) -> _ExecutionLike: ...
    def outcome(self, status: object) -> tuple[bool, int | None, object, object]: ...


@dataclass(frozen=True, slots=True)
class ManagedAnswerDeps:
    qualified_session_id: Callable[[str, str], str]
    managed_target: Callable[[str, str], Mapping[str, object] | None]
    control_service: ProviderControlServiceLike | None
    advertised_operation_id: Callable[[object], str]


@dataclass(frozen=True, slots=True)
class AnswerQuestionDeps:
    home: Path
    qualified_session_id: Callable[[str, str], str]
    answer_via_managed: Callable[..., dict[str, object] | None]
    resolve_native_alias: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    agent_provider_ids: Callable[[], Sequence[str]]
    ambient_session_providers: frozenset[str]
    session_file_facts: Callable[[str, Mapping[str, object]], Mapping[str, object] | None]
    normalize_question_form_rows: Callable[[object], list[dict[str, object]]]
    omp_give_ask_answer: Callable[..., object] | None
    omp_ask_can_be_answered: Callable[..., object] | None
    omp_ask_answer: Callable[[Sequence[Mapping[str, object]], Mapping[str, object]], object]
    resolve_terminal_control_target: Callable[
        [object, str, Mapping[str, object], str], Mapping[str, object] | None
    ]
    answer_via_terminal: Callable[
        [Mapping[str, object], Mapping[str, object], Sequence[Mapping[str, object]], Mapping[str, object]],
        dict[str, object],
    ]


def refused_answer(
    status: int, code: str, message: str, *, backend: str | None = None,
) -> dict[str, object]:  # allow-wire-dict
    payload: dict[str, object] = {
        "ok": False,
        "status": status,
        "code": code,
        "message": message,
    }
    if backend:
        payload["backend"] = backend
    return payload


def _exc_int_attr(exc: BaseException, name: str, default: int) -> int:
    raw = cast(object, getattr(exc, name, None))
    if isinstance(raw, int) and not isinstance(raw, bool) and raw:
        return raw
    return default


def _exc_str_attr(exc: BaseException, name: str, default: str) -> str:
    raw = cast(object, getattr(exc, name, None))
    return str(raw) if raw else default


def _extract_pending_question_id(
    values_map: Mapping[tuple[str, str], object],
    choices_map: Mapping[tuple[str, str], list[object]],
) -> str:
    direct = values_map.get(("session.question.answer", "question_request_id"))
    if direct:
        return str(direct).strip()
    choice_list = choices_map.get(("session.question.answer", "question_request_id"))
    if choice_list:
        first = choice_list[0]
        if isinstance(first, Mapping):
            first_map = cast(Mapping[str, object], first)
            return str(first_map.get("value") or "").strip()
    return ""


def _build_managed_submitted_rows(
    pending_rows: Sequence[object], values: Mapping[str, object],
) -> tuple[list[dict[str, object]], dict[str, object] | None]:  # allow-wire-dict
    submitted_rows: list[dict[str, object]] = []
    for idx, raw_q in enumerate(pending_rows):
        if not isinstance(raw_q, Mapping):
            continue
        q = cast(Mapping[str, object], raw_q)
        candidate_keys = [
            _text(q.get("name")),
            _text(q.get("id")),
            _text(q.get("topic")),
            _text(q.get("header")),
            f"q{idx}",
            f"q{q.get('index')}" if q.get("index") is not None else "",
            _text(q.get("question")),
        ]
        raw_answer: object = None
        for key in candidate_keys:
            if key and key in values:
                raw_answer = values[key]
                break
        if isinstance(raw_answer, list):
            answer_text = ", ".join(
                str(item).strip() for item in cast(list[object], raw_answer) if _text(item)
            )
        elif raw_answer is None:
            answer_text = ""
        else:
            answer_text = str(raw_answer)
        if not answer_text:
            label = q.get("question") or q.get("topic") or f"q{idx}"
            return [], refused_answer(
                400, "answer_not_accepted", f"{label}: Required", backend="managed_provider",
            )
        submitted_row = dict(q)
        submitted_row["answer"] = answer_text
        submitted_rows.append(submitted_row)
    return submitted_rows, None


def answer_question_via_managed_provider(
    deps: ManagedAnswerDeps,
    provider: str,
    native_id: str,
    call_id: str,
    values: Mapping[str, object],
    *,
    client_action_id: str | None = None,
) -> dict[str, object] | None:  # allow-wire-dict
    """Route /answer-question through a live managed session's session.question.answer driver."""
    qualified = deps.qualified_session_id(provider, native_id)
    target = deps.managed_target(qualified, provider)
    if not isinstance(target, Mapping):
        return None
    service = deps.control_service
    if target.get("driver") is None or service is None:
        return refused_answer(
            409,
            "question_not_answerable",
            "This question is not open to an answer from the phone. Answer it at the Mac.",
            backend="managed_provider",
        )
    try:
        status = service.snapshot_status(target)
    except Exception as exc:  # noqa: BLE001 - provider driver status error translated to wire error
        return refused_answer(
            _exc_int_attr(exc, "status", 409),
            _exc_str_attr(exc, "code", "question_not_answerable"),
            _exc_str_attr(exc, "message", str(exc))[:300],
            backend="managed_provider",
        )

    raw_ops = status.get("advertised_operations")
    ops_seq = cast(Sequence[object], raw_ops) if isinstance(raw_ops, (list, tuple)) else ()
    advertised: Mapping[str, object] | None = None
    for row in ops_seq:
        if deps.advertised_operation_id(row) == "session.question.answer" and isinstance(row, Mapping):
            advertised = cast(Mapping[str, object], row)
            break
    if advertised is None:
        return refused_answer(
            409, "question_closed", "That question is no longer open.", backend="managed_provider",
        )

    raw_values = status.get("values")
    values_seq = cast(Sequence[object], raw_values) if isinstance(raw_values, (list, tuple)) else ()
    values_map: dict[tuple[str, str], object] = {
        (str(item_map.get("operation_id") or ""), str(item_map.get("input_id") or "")): item_map.get("value")
        for item in values_seq
        if isinstance(item, Mapping)
        for item_map in (cast(Mapping[str, object], item),)
    }
    raw_choices = status.get("choices")
    choices_seq = cast(Sequence[object], raw_choices) if isinstance(raw_choices, (list, tuple)) else ()
    choices_map: dict[tuple[str, str], list[object]] = {}
    for group in choices_seq:
        if not isinstance(group, Mapping):
            continue
        gmap = cast(Mapping[str, object], group)
        raw_c = gmap.get("choices")
        c_list = list(cast(Sequence[object], raw_c)) if isinstance(raw_c, (list, tuple)) else []
        choices_map[(str(gmap.get("operation_id") or ""), str(gmap.get("input_id") or ""))] = c_list

    pending_request_id = _extract_pending_question_id(values_map, choices_map)
    if pending_request_id and pending_request_id != call_id:
        return refused_answer(
            409, "question_closed", "That question is no longer open.", backend="managed_provider",
        )
    pending_rows = values_map.get(("session.question.answer", "answers"))
    if not isinstance(pending_rows, list) or not pending_rows:
        return refused_answer(
            409, "question_closed", "That question is no longer open.", backend="managed_provider",
        )
    submitted_rows, err_resp = _build_managed_submitted_rows(
        cast(list[object], pending_rows), values,
    )
    if err_resp is not None:
        return err_resp

    try:
        definition = service.definition("session.question.answer")
        input_payload: dict[str, object] = {}
        raw_inputs = cast(Sequence[object], getattr(definition, "inputs", ()))
        for descriptor in raw_inputs:
            input_id = str(cast(object, getattr(descriptor, "input_id", "")))
            raw_type = cast(object, getattr(descriptor, "input_type", ""))
            input_type = str(cast(object, getattr(raw_type, "value", raw_type)))
            if input_type == "provider_session":
                input_payload[input_id] = {
                    "provider_id": target["provider_id"],
                    "session_id": target["session_id"],
                    "binding_id": status["binding_id"],
                    "capability_generation": status["capability_generation"],
                }
            elif input_id == "question_request_id":
                input_payload[input_id] = pending_request_id or call_id
            elif input_id == "decision":
                input_payload[input_id] = "accept"
            elif input_id == "answers":
                input_payload[input_id] = submitted_rows
        normalized_input = service.normalize_input(definition, input_payload)
        action_id = client_action_id or f"answer-{secrets.token_hex(8)}"
        request: dict[str, object] = {
            "operation_id": "session.question.answer",
            "client_action_id": action_id,
            "binding_id": status["binding_id"],
            "capability_generation": status["capability_generation"],
            "capability_graph_digest": status["capability_graph_digest"],
            "implementation_operation_id": advertised["implementation_operation_id"],
            "semantic_digest": advertised["semantic_digest"],
            "input": input_payload,
        }
        prepared = service.preflight(target, definition, request, normalized_input)
        reservation = service.reserve_operation(prepared, client_action_id=action_id)
        execution = service.execute(prepared, reservation, confirmation_verified=True)
        ok, status_code, _state, error_code = service.outcome(execution.result.status)
        if ok:
            return {
                "ok": True,
                "status": 200,
                "session_id": qualified,
                "call_id": call_id,
                "backend": "managed_provider",
            }
        return refused_answer(
            int(status_code or 502),
            str(error_code or "answer_not_taken"),
            "The managed provider did not accept the answer.",
            backend="managed_provider",
        )
    except Exception as exc:  # noqa: BLE001 - provider control execution failure mapped to wire error
        return refused_answer(
            _exc_int_attr(exc, "status", 400),
            _exc_str_attr(exc, "code", "answer_not_accepted"),
            _exc_str_attr(exc, "message", str(exc))[:300],
            backend="managed_provider",
        )


def answer_question(
    deps: AnswerQuestionDeps,
    provider: str,
    native_id: str,
    call_id: str,
    values: Mapping[str, object],
    *,
    handler: object = None,
    client_action_id: str | None = None,
) -> dict[str, object]:  # allow-wire-dict
    """Polymorphic answer dispatch across managed provider, OMP ask extension, and terminals."""
    at_the_mac = refused_answer(
        409,
        "question_not_answerable",
        "This question is not open to an answer from the phone. Answer it at the Mac.",
    )
    qualified_session_id = deps.qualified_session_id(provider, native_id)

    managed_response = deps.answer_via_managed(
        provider, native_id, call_id, values, client_action_id=client_action_id,
    )
    if managed_response is not None:
        return managed_response

    resolved_native_id = deps.resolve_native_alias(provider, native_id)
    row = deps.registry_get(provider, native_id) or (
        deps.registry_get(provider, resolved_native_id)
        if resolved_native_id != native_id
        else None
    )
    if row is None:
        if (
            provider != "omp"
            and provider not in deps.agent_provider_ids()
            and provider not in deps.ambient_session_providers
        ):
            return at_the_mac
        return refused_answer(404, "session_not_found", "The session was not found.")
    if row.get("closed_at") is not None:
        return refused_answer(409, "session_closed", "The session has ended.")

    facts: Mapping[str, object] = deps.session_file_facts(provider, row) or {}
    waiting = facts.get("waiting_on")
    if (
        not isinstance(waiting, Mapping)
        or cast(Mapping[str, object], waiting).get("call_id") != call_id
        or (facts.get("state") not in ("thinking", "tool") and provider != "antigravity")
    ):
        return refused_answer(409, "question_closed", "That question is no longer open.")

    waiting_map = cast(Mapping[str, object], waiting)
    normalized_rows = deps.normalize_question_form_rows(waiting_map.get("rows"))

    if (
        provider == "omp"
        and deps.omp_give_ask_answer is not None
        and deps.omp_ask_can_be_answered is not None
        and deps.omp_ask_can_be_answered(str(row.get("native_id") or ""), call_id, home=deps.home)
    ):
        try:
            answer = deps.omp_ask_answer(normalized_rows, values)
        except ValueError as error:
            return refused_answer(
                400, "answer_not_accepted", str(error)[:300], backend="omp_ask_extension",
            )
        outcome = deps.omp_give_ask_answer(
            str(row.get("native_id") or ""), call_id, answer, home=deps.home,
        )
        if outcome == "taken":
            return {
                "ok": True,
                "status": 200,
                "session_id": qualified_session_id,
                "call_id": call_id,
                "backend": "omp_ask_extension",
            }
        if outcome != "closed":
            return refused_answer(
                503,
                "answer_not_taken",
                "The session did not take the answer. The question is still open: "
                "try again, or answer it at the Mac.",
                backend="omp_ask_extension",
            )

    target = deps.resolve_terminal_control_target(handler, provider, row, qualified_session_id)
    if not isinstance(target, Mapping) or target.get("source") not in {
        "broker_vt",
        "terminal_app_contents",
    }:
        return at_the_mac
    try:
        dispatch_result = deps.answer_via_terminal(row, target, normalized_rows, values)
    except ValueError as error:
        return refused_answer(
            400, "answer_not_accepted", str(error)[:300], backend="terminal_question_dispatch",
        )
    if dispatch_result.get("ok"):
        dispatch_result["call_id"] = call_id
    return dispatch_result
