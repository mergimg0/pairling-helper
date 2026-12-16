"""Provider controls receipted execution, confirmation challenge flow, and recovery."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import cast

from provider_control_core import (
    PROVIDER_CONTROL_SCHEMA_VERSION,
    ProviderControlRouteError,
    attachment_error,
    canonical_input_hash,
    confirmation_action,
    confirmation_identity,
    public_json,
)
from provider_control_stream import ProviderControlRouteDeps, send_json

_EXECUTE_REQUIRED_FIELDS: frozenset[str] = frozenset({
    "session_id", "provider_id", "binding_id", "capability_generation", "operation_id",
    "capability_graph_digest", "implementation_operation_id", "semantic_digest", "input",
    "client_action_id", "confirmation_challenge",
})
_EXECUTE_REQUIRED_STR_FIELDS = (
    "session_id", "provider_id", "binding_id", "operation_id", "client_action_id",
    "capability_graph_digest", "implementation_operation_id", "semantic_digest",
)


def _text(value: object) -> str:
    return str(value or "").strip()


def _read_body(handler: object) -> bytes:
    read_fn = cast(Callable[[], bytes], getattr(handler, "_read_body"))
    return read_fn()


def _service_exc_route_error(
    deps: ProviderControlRouteDeps, exc: Exception,
) -> ProviderControlRouteError:
    raw_st = cast(object, getattr(exc, "status", 400))
    return deps.route_error_cls(
        str(cast(object, getattr(exc, "code", "error"))),
        str(cast(object, getattr(exc, "message", str(exc)))),
        status=raw_st if isinstance(raw_st, int) else 400,
    )


def result_fields(
    *,
    target: Mapping[str, object],
    operation_id: str,
    client_action_id: str,
    result_payload: object,
    ok: bool,
    deduped: bool = False,
) -> dict[str, object]:  # allow-wire-dict
    return {
        "ok": bool(ok),
        "schema_version": PROVIDER_CONTROL_SCHEMA_VERSION,
        "session_id": target["session_id"],
        "provider_id": target["provider_id"],
        "operation_id": operation_id,
        "result": public_json(result_payload),
        "receipt": None,
        "confirmation": None,
        "deduped": bool(deduped),
        "client_action_id": client_action_id,
    }


def outcome_for_status(
    deps: ProviderControlRouteDeps, status: object,
) -> tuple[bool, int, str, str | None]:
    if deps.control_service is None:
        return False, 503, "indeterminate", "provider_controls_unavailable"
    fn = cast(
        Callable[[object], tuple[bool, int, str, str | None]],
        getattr(deps.control_service, "outcome"),
    )
    return fn(status)


def finalize_error(
    deps: ProviderControlRouteDeps,
    handler: object,
    context: Mapping[str, object] | None,
    error: Mapping[str, object],
    *,
    audit_type: str,
) -> None:
    raw_st = error["status"]
    err_status = raw_st if isinstance(raw_st, int) else 500
    err_code_orig = str(error["code"])
    err_msg = str(error["message"])
    if context is None:
        deps.reply_error(handler, err_status, err_code_orig, err_msg)
        return
    running = bool(context.get("running_committed"))
    state = "indeterminate" if running else "rejected"
    error_code = (
        "action_outcome_unknown"
        if running and err_code_orig != "provider_operation_rejected"
        else err_code_orig
    )
    receipt = deps.finalize_receipted_mutation(
        context, state=state, http_status=err_status, backend="provider-control",
        error_code=error_code, error_message=err_msg,
        audit_action={"type": audit_type, "error_code": error_code}, pty_written=False,
    )
    deps.reply_error(handler, err_status, error_code, err_msg, extra={"receipt": receipt})


def make_recovery_fn(
    deps: ProviderControlRouteDeps,
    *,
    target: Mapping[str, object],
    operation_id: str,
) -> Callable[[Mapping[str, object]], Mapping[str, object] | None]:
    def recover(context: Mapping[str, object]) -> Mapping[str, object] | None:
        if (
            deps.control_service is None
            or deps.operation_correlation_cls is None
            or target.get("driver") is None
        ):
            return None
        server_binding = cast(object, getattr(target["driver"], "binding", None))
        truth = cast(Mapping[str, object], target["session_truth"])
        if (
            context.get("provider_id") != getattr(server_binding, "provider_id", None)
            or context.get("operation_id") != operation_id
            or context.get("binding_id") != getattr(server_binding, "binding_id", None)
            or context.get("capability_generation") != truth.get("capability_generation")
        ):
            return None
        raw_corr = context.get("recovery_correlation")
        corr_map: Mapping[str, object] = (
            cast(Mapping[str, object], raw_corr) if isinstance(raw_corr, Mapping) else {}
        )
        try:
            correlation = deps.operation_correlation_cls(
                provider_operation_id=str(corr_map.get("provider_operation_id") or ""),
                provider_cursor=corr_map.get("provider_cursor"),
            )
            recovery_target = dict(target)
            if operation_id == "session.fork":
                recovery_target["manager"] = None
            recover_fn = cast(Callable[..., object], getattr(deps.control_service, "recover"))
            execution = recover_fn(
                recovery_target,
                operation_id=operation_id,
                binding_id=str(context["binding_id"]),
                capability_generation=int(cast(int, context["capability_generation"])),
                client_action_id=str(context["client_action_id"]),
                correlation=correlation,
            )
        except Exception:  # allow-swallow: recovery lookup failure leaves receipt indeterminate
            return None
        if execution is None:
            return None
        exec_result = cast(object, getattr(execution, "result", None))
        ok, http_status, state, error_code = outcome_for_status(
            deps, cast(object, getattr(exec_result, "status", None)),
        )
        if state == "indeterminate":
            return None
        fields = result_fields(
            target=target, operation_id=operation_id,
            client_action_id=str(context["client_action_id"]),
            result_payload=cast(object, getattr(execution, "result_payload", None)), ok=ok,
        )
        _ = fields.pop("deduped", None)
        receipt = deps.make_action_receipt(
            client_action_id=str(context["client_action_id"]),
            state=state, deduped=True,
            phases=deps.receipt_phases(validated=True, applied=(state == "applied"), pty_written=False),
            backend="provider-control",
        )
        return deps.receipt_attach_response(
            receipt, http_status=http_status, error_code=error_code,
            error_message="provider rejected the operation" if error_code else None,
            fields=fields,
        )

    return recover


def prepare_confirmation_resources(
    deps: ProviderControlRouteDeps,
    handler: object,
    *,
    normalized_input: Mapping[str, object],
    execution_session_id: str | None,
    binding_id: str,
    client_action_id: str,
) -> tuple[object, ...]:
    records = normalized_input.get("attachments")
    if not records:
        return ()
    if execution_session_id is None:
        raise deps.route_error_cls(
            "attachment_proof_invalid", "attachment resource proof could not be validated", status=409,
        )
    source_device_id, source_install_id = confirmation_identity(handler)
    try:
        return tuple(
            deps.pairdrop_store(handler).prepare_attachment_handles(
                records, session_id=execution_session_id, source_device_id=source_device_id,
                source_install_id=source_install_id, binding_id=binding_id,
                client_action_id=client_action_id,
            )
        )
    except Exception as exc:
        err = attachment_error(exc)
        raw_st = err["status"]
        raise deps.route_error_cls(
            str(err["code"]), str(err["message"]), status=raw_st if isinstance(raw_st, int) else 409,
        ) from exc


def _require_service(deps: ProviderControlRouteDeps, message: str) -> object:
    if deps.control_service is None:
        raise deps.route_error_cls("provider_controls_unavailable", message, status=503)
    return deps.control_service


def handle_provider_controls_execute(deps: ProviderControlRouteDeps, handler: object) -> None:
    try:
        raw_body = cast(object, json.loads(_read_body(handler) or b"{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        deps.reply_error(handler, 400, "bad_json", "request body must be one JSON object")
        return
    if not isinstance(raw_body, Mapping):
        deps.reply_error(handler, 400, "invalid_request", "provider control request fields are invalid")
        return
    raw_keys = frozenset(str(k) for k in cast(Mapping[object, object], raw_body).keys())
    if raw_keys != _EXECUTE_REQUIRED_FIELDS:
        deps.reply_error(handler, 400, "invalid_request", "provider control request fields are invalid")
        return
    payload = cast(Mapping[str, object], raw_body)
    raw_cap_gen = payload.get("capability_generation")
    raw_challenge = payload.get("confirmation_challenge")
    if (
        not all(
            isinstance(payload.get(k), str) and bool(cast(str, payload[k]).strip())
            for k in _EXECUTE_REQUIRED_STR_FIELDS
        )
        or not isinstance(payload.get("input"), Mapping)
        or not isinstance(raw_cap_gen, int)
        or isinstance(raw_cap_gen, bool)
        or raw_cap_gen <= 0
        or (raw_challenge is not None and (not isinstance(raw_challenge, str) or not raw_challenge))
    ):
        deps.reply_error(handler, 400, "invalid_request", "provider control request values are invalid")
        return

    req_session_id = str(payload["session_id"])
    req_provider_id = str(payload["provider_id"])
    req_binding_id = str(payload["binding_id"])
    req_operation_id = str(payload["operation_id"])
    req_action_id = str(payload["client_action_id"])
    req_graph_digest = str(payload["capability_graph_digest"])
    req_impl_op_id = str(payload["implementation_operation_id"])
    req_semantic_digest = str(payload["semantic_digest"])

    headers = cast(Mapping[str, object], getattr(handler, "headers", {}))
    header_action_id = _text(headers.get("X-Pairling-Action-Id"))
    if not deps.valid_client_action_id(req_action_id) or req_action_id != header_action_id:
        deps.reply_error(
            handler, 400, "action_id_mismatch",
            "client_action_id must equal a valid X-Pairling-Action-Id",
        )
        return
    try:
        requested_session, requested_provider, _native_id = deps.exact_session_id(req_session_id)
    except deps.route_error_cls as exc:
        deps.send_control_error(handler, exc)
        return
    if req_provider_id.strip().lower() != requested_provider:
        deps.reply_error(
            handler, 409, "provider_mismatch",
            "provider_id does not match the provider-qualified session_id",
        )
        return

    try:
        svc = _require_service(deps, "provider operation catalog is unavailable")
        def_fn = cast(Callable[[str], object], getattr(svc, "definition"))
        scope_fn = cast(Callable[[object, object], None], getattr(svc, "require_operation_scope"))
        norm_fn = cast(Callable[[object, object], dict[str, object]], getattr(svc, "normalize_input"))
        try:
            definition = def_fn(req_operation_id)
            granted = cast(object, getattr(getattr(handler, "pairling_auth", None), "scopes", ()) or ())
            scope_fn(definition, granted)
            normalized_input = norm_fn(definition, payload["input"])
        except deps.service_error_cls as exc:
            raise _service_exc_route_error(deps, exc) from exc
        source_device_id, profile_install_id = confirmation_identity(handler)
    except deps.route_error_cls as exc:
        deps.send_control_error(handler, exc)
        return

    raw_conf_req = cast(object, getattr(definition, "confirmation_requirement", "none"))
    confirmation_requirement = str(cast(object, getattr(raw_conf_req, "value", raw_conf_req)))
    confirmation_artifact = raw_challenge
    raw_risk = cast(object, getattr(definition, "risk", "read"))
    is_mutation = str(cast(object, getattr(raw_risk, "value", raw_risk))) != "read"
    confirmed_mutation = bool(
        is_mutation and confirmation_requirement != "none" and confirmation_artifact is not None,
    )
    receipt_scope = deps.session_mutation_receipt_scope(handler, requested_session) or requested_session
    receipt_material: dict[str, object] = {
        "session_id": receipt_scope, "provider_id": requested_provider,
        "binding_id": req_binding_id, "capability_generation": raw_cap_gen,
        "operation_id": req_operation_id, "capability_graph_digest": req_graph_digest,
        "implementation_operation_id": req_impl_op_id, "semantic_digest": req_semantic_digest,
        "input": normalized_input, "client_action_id": req_action_id,
    }
    if confirmed_mutation:
        stored_receipt, conflict = deps.receipt_duplicate_response(
            source_device_id, receipt_scope, req_action_id,
            deps.receipt_body_hash(receipt_material),
            action_kind=f"provider_control:{req_operation_id}",
            reserve_missing=False, defer_running=True,
        )
        if deps.send_receipted_mutation_duplicate(handler, stored_receipt, conflict):
            return

    target = deps.resolve_target(handler, req_session_id)
    if target is None:
        return
    if req_provider_id.strip().lower() != target["provider_id"]:
        deps.reply_error(
            handler, 409, "provider_mismatch", "provider_id does not match daemon session truth",
        )
        return

    receipt_scope = str(target["session_id"])
    receipt_material = {
        **receipt_material, "session_id": receipt_scope, "provider_id": target["provider_id"],
    }
    recover_uncertain = make_recovery_fn(deps, target=target, operation_id=req_operation_id)
    if confirmed_mutation:
        stored_receipt, conflict = deps.receipt_duplicate_response(
            source_device_id, receipt_scope, req_action_id,
            deps.receipt_body_hash(receipt_material),
            action_kind=f"provider_control:{req_operation_id}",
            recover_uncertain=recover_uncertain, reserve_missing=False,
        )
        if deps.send_receipted_mutation_duplicate(handler, stored_receipt, conflict):
            return

    if req_operation_id == "session.fork" and target.get("manager") is None:
        deps.send_control_error(
            handler,
            deps.route_error_cls(
                "unsupported_lifecycle",
                "session.fork requires a managed provider session owner", status=409,
            ),
        )
        return

    try:
        svc = _require_service(deps, "provider control contracts are unavailable")
        preflight_fn = cast(Callable[..., object], getattr(svc, "preflight"))
        try:
            prepared = preflight_fn(target, definition, payload, normalized_input)
        except deps.service_error_cls as exc:
            raise _service_exc_route_error(deps, exc) from exc
        normalized_input = cast(dict[str, object], getattr(prepared, "normalized_input"))
        execution_session_id = cast(str | None, getattr(prepared, "execution_session_id"))
        input_hash = canonical_input_hash(normalized_input)
    except deps.route_error_cls as exc:
        deps.send_control_error(handler, exc)
        return

    prepared_attachments: tuple[object, ...] | None = None
    challenge_binding: dict[str, object] = {
        "device_id": source_device_id, "profile_install_id": profile_install_id,
        "provider_id": target["provider_id"], "session_id": target["session_id"],
        "binding_id": req_binding_id, "capability_generation": raw_cap_gen,
        "operation_id": req_operation_id, "capability_graph_digest": req_graph_digest,
        "implementation_operation_id": req_impl_op_id, "semantic_digest": req_semantic_digest,
        "input_hash": input_hash, "client_action_id": req_action_id,
    }
    if confirmation_requirement == "none":
        if confirmation_artifact is not None:
            deps.send_control_error(
                handler,
                deps.route_error_cls(
                    "confirmation_challenge_unexpected",
                    "this provider operation does not accept confirmation", status=400,
                ),
            )
            return
    elif confirmation_artifact is None:
        try:
            resources = prepare_confirmation_resources(
                deps, handler, normalized_input=normalized_input,
                execution_session_id=execution_session_id,
                binding_id=req_binding_id, client_action_id=req_action_id,
            )
            action = confirmation_action(target, definition, normalized_input)
            artifact, expires_at = deps.confirmation_issue(
                challenge_binding, prepared_attachments=resources,
            )
        except deps.route_error_cls as exc:
            deps.send_control_error(handler, exc)
            return
        send_json(handler, {
            "ok": True, "schema_version": PROVIDER_CONTROL_SCHEMA_VERSION,
            "session_id": target["session_id"], "provider_id": target["provider_id"],
            "operation_id": req_operation_id, "result": None, "receipt": None,
            "confirmation": {"artifact": artifact, "expires_at": expires_at, "action": action},
            "deduped": False, "client_action_id": req_action_id,
        }, status=200)
        return
    else:
        try:
            prepared_attachments = deps.confirmation_consume(
                confirmation_artifact, challenge_binding,
            )
        except deps.route_error_cls as exc:
            deps.send_control_error(handler, exc)
            return

    context: dict[str, object] | None = None
    if is_mutation:
        context = deps.begin_receipted_mutation(
            handler, receipt_scope=target["session_id"],
            action_kind=f"provider_control:{req_operation_id}",
            material=receipt_material, action_label="provider control",
            recover_uncertain=recover_uncertain,
        )
        if context is None:
            return
    if deps.control_service is None:
        finalize_error(
            deps, handler, context,
            {
                "code": "provider_controls_unavailable",
                "message": "provider control contracts are unavailable", "status": 503,
            },
            audit_type="provider_control_reservation_failed",
        )
        return

    reserve_fn = cast(Callable[..., object], getattr(deps.control_service, "reserve_operation"))
    try:
        reservation = reserve_fn(prepared, client_action_id=req_action_id)
    except deps.service_error_cls as exc:
        raw_st = cast(object, getattr(exc, "status", 400))
        finalize_error(
            deps, handler, context,
            {
                "code": str(cast(object, getattr(exc, "code", "error"))),
                "message": str(cast(object, getattr(exc, "message", str(exc)))),
                "status": raw_st if isinstance(raw_st, int) else 400,
            },
            audit_type="provider_control_reservation_failed",
        )
        return

    operation_correlation = cast(object, getattr(reservation, "correlation", None))
    deterministic_op_id = (
        str(cast(object, getattr(operation_correlation, "provider_operation_id", "")))
        if operation_correlation is not None
        else None
    )
    if context is not None and operation_correlation is None:
        finalize_error(
            deps, handler, context,
            {
                "code": "provider_operation_correlation_unavailable",
                "message": "provider cannot reserve an exact operation identity", "status": 503,
            },
            audit_type="provider_control_reservation_failed",
        )
        return

    server_binding = cast(object, getattr(target["driver"], "binding", None))
    prepared_status = cast(Mapping[str, object], getattr(prepared, "status"))
    before_execute: Callable[[], object] | None = None
    if context is not None:
        ctx_active = context
        corr_cursor = cast(object, getattr(operation_correlation, "provider_cursor", None))
        before_execute = lambda: deps.mark_receipted_mutation_running(
            ctx_active,
            provider_id=cast(object, getattr(server_binding, "provider_id", None)),
            provider_version=cast(object, getattr(server_binding, "provider_version", None)),
            provider_channel=cast(object, getattr(server_binding, "provider_channel", None)),
            operation_id=req_operation_id,
            binding_id=cast(object, getattr(server_binding, "binding_id", None)),
            capability_generation=prepared_status["capability_generation"],
            recovery_correlation={
                "provider_operation_id": deterministic_op_id, "provider_cursor": corr_cursor,
            },
        )

    execute_fn = cast(Callable[..., object], getattr(deps.control_service, "execute"))
    try:
        execution = execute_fn(
            prepared, reservation,
            confirmation_verified=(confirmation_requirement != "none"),
            before_execute=before_execute,
            prepared_attachments=prepared_attachments,
            attachment_resolver=(
                deps.pairdrop_store(handler) if prepared_attachments is None else None
            ),
            source_device_id=source_device_id, source_install_id=profile_install_id,
        )
        result = cast(object, getattr(execution, "result"))
        result_payload = public_json(cast(object, getattr(execution, "result_payload")))
    except deps.service_error_cls as exc:
        raw_st = cast(object, getattr(exc, "status", 400))
        exc_code = str(cast(object, getattr(exc, "code", "error")))
        err_dict: dict[str, object] = {
            "code": exc_code,
            "message": str(cast(object, getattr(exc, "message", str(exc)))),
            "status": raw_st if isinstance(raw_st, int) else 400,
        }
        if (
            context is not None
            and context.get("running_committed")
            and exc_code != "provider_operation_rejected"
        ):
            err_dict = {
                "code": "action_outcome_unknown",
                "message": "provider execution outcome could not be validated", "status": 409,
            }
        finalize_error(deps, handler, context, err_dict, audit_type="provider_control_execution_failed")
        return
    except Exception:  # noqa: BLE001 - indeterminate failure recorded on receipt
        finalize_error(
            deps, handler, context,
            {
                "code": "action_outcome_unknown",
                "message": "provider execution outcome is unknown", "status": 409,
            },
            audit_type="provider_control_execution_failed",
        )
        return

    res_status = cast(object, getattr(result, "status", None))
    ok, http_status, state, error_code = outcome_for_status(deps, res_status)
    fields = result_fields(
        target=target, operation_id=req_operation_id,
        client_action_id=req_action_id, result_payload=result_payload, ok=ok,
    )
    response = dict(fields)
    if context is not None:
        receipt_fields = dict(fields)
        _ = receipt_fields.pop("deduped", None)
        receipt_fields["provider_operation_id"] = cast(
            object, getattr(operation_correlation, "provider_operation_id", None),
        )
        receipt_fields["provider_cursor"] = cast(
            object, getattr(operation_correlation, "provider_cursor", None),
        )
        err_msg = (
            "provider rejected the operation"
            if error_code == "provider_operation_rejected"
            else ("provider execution outcome is unknown" if error_code else None)
        )
        receipt = deps.finalize_receipted_mutation(
            context, state=state, http_status=http_status, backend="provider-control",
            error_code=error_code, error_message=err_msg, fields=receipt_fields,
            audit_action={
                "type": "provider_control_completed",
                "provider_id": target["provider_id"],
                "operation_id": req_operation_id,
                "result_status": str(cast(object, getattr(res_status, "value", res_status))),
            },
            pty_written=False,
        )
        response["receipt"] = receipt
    if error_code:
        response["error"] = {
            "code": error_code,
            "message": (
                "provider rejected the operation"
                if error_code == "provider_operation_rejected"
                else "provider execution outcome is unknown"
            ),
        }
    send_json(handler, response, status=http_status)
