"""Typed registry-provider send-text delivery and confirmation-boundary helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast

import provider_runtime_adapters as _provider_adapters
from daemon_infra import coerce_float, coerce_int
from daemon_types import ProviderId

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}
_TTY_RE = re.compile(r"^/dev/ttys[0-9]{3,}$")


class _EventLogLike(Protocol):
    def prepare_ingest(self, session_key: str, parser_version: object) -> object: ...
    def last_seq(self, session_key: str) -> object: ...
    def get_generation(self, session_key: str) -> object: ...


class _LogIngestorLike(Protocol):
    def ensure(self, session_key: str, provider: str, native_id: str, path: object) -> bool: ...
    def drain_now(self, session_key: str) -> Mapping[str, object]: ...


class _PreparedAttachmentLike(Protocol):
    @property
    def display_name(self) -> str | None: ...
    def materialize_local_path_for_send(self) -> object: ...


class _PairDropStoreLike(Protocol):
    def prepare_attachment_handles(
        self,
        records: Sequence[Mapping[str, object]],
        **kwargs: object,
    ) -> Sequence[_PreparedAttachmentLike]: ...


def text_str(value: object) -> str:
    return str(value).strip() if value else ""


def as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


@dataclass(frozen=True, slots=True)
class SendTextDeps:
    read_body: Callable[[], bytes]
    send_error: Callable[[int, str], None]
    send_json: Callable[..., None]
    write_json_bytes: Callable[[int, bytes], None]
    reply_error: Callable[..., None]
    send_unsupported_provider: Callable[[str, str], None]
    get_header: Callable[[str], object]
    get_auth: Callable[[], object]
    finish_send_text_failure: Callable[..., None]
    record_post_send_control: Callable[..., None]
    emit_send_text_write_result: Callable[..., None]
    broker_session_for: Callable[[str], tuple[str, object] | None]
    broker_surface_snapshot: Callable[[str], Mapping[str, object] | None]
    terminal_app_surface_snapshot: Callable[..., Mapping[str, object] | None]
    resolve_session_transcript_path: Callable[[str, str, str], Path | None]
    send_text_confirmation_boundary: Callable[[str, str, str], tuple[_Row | None, str | None]]
    text_would_land_in_a_question: Callable[[str, str, _Row, str], bool]
    send_text_to_codex_registry: Callable[[str, str, _Row], None]
    send_text_to_omp_registry: Callable[[str, str, _Row], None]
    send_text_to_antigravity_registry: Callable[[str, str, _Row], None]
    pairdrop_store: Callable[[], _PairDropStoreLike]
    lookup_session_age_seconds: Callable[[str], float | None]
    mark_session_closed: Callable[[str], None]
    lookup_claude_project: Callable[[str], str | None]
    parse_agent_session_ref: Callable[[str], tuple[str, str]]
    qualified_session_id: Callable[[str, str], str]
    claude_native_session_id: Callable[[str], str]
    valid_provider_filter: Callable[..., bool]
    provider_supports: Callable[[str, str], bool]
    sanitize_terminal_text_input: Callable[..., tuple[str, Mapping[str, object] | None]]
    terminal_text_max_chars: int
    session_mutation_receipt_identity: Callable[[str], tuple[str, Mapping[str, object] | None]]
    valid_client_action_id: Callable[[str], bool]
    receipt_body_hash: Callable[[object], str]
    receipt_duplicate_response: Callable[
        ..., tuple[Mapping[str, object] | None, Mapping[str, object] | None]
    ]
    receipt_replay_response: Callable[[Mapping[str, object], Mapping[str, object]], tuple[_Row, int]]
    store_action_receipt: Callable[..., None]
    make_action_receipt: Callable[..., _Row]
    make_send_text_receipt: Callable[..., _Row]
    receipt_phases: Callable[..., _Row]
    receipt_attach_response: Callable[..., None]
    inject_rate_check: Callable[..., tuple[bool, int]]
    resolve_alias: Callable[[str, str], str]
    registry_get: Callable[[str, str], Mapping[str, object] | None]
    registry_row_for_broker_id: Callable[[str, str], Mapping[str, object] | None]
    registry_mark_closed: Callable[[str, str], None]
    promote_codex: Callable[[str, str, float], Mapping[str, object] | None]
    durable_broker_id_from_row: Callable[..., str | None]
    registry_owned_broker_session: Callable[[str, str, Mapping[str, object]], object | None]
    broker_session_id: Callable[[object], str]
    broker_slave_tty: Callable[[object], str]
    broker_pid: Callable[[object], int]
    broker_session_owns_identity: Callable[[object, str, str], bool]
    broker_runtime_relation: Callable[[], str]
    first_prompt_surface_is_ready: Callable[[str, Mapping[str, object] | None], bool]
    mark_send_text_running: Callable[..., None]
    broker_send_text_with_truth: Callable[..., tuple[Mapping[str, object], int | None, str | None]]
    process_alive: Callable[[int], bool]
    registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    signal_target_verified: Callable[[Mapping[str, object], str, int], bool]
    codex_tty_candidates: Callable[[Mapping[str, object]], list[str]]
    send_terminal_app_text_exact: Callable[[str, str], Mapping[str, object]]
    terminal_capture_for_tty: Callable[[str, object], Path | None]
    capture_sessions_provider_inventory: Callable[[str], Mapping[str, object]]
    omp_pairling_pending_terminal: Callable[
        [Mapping[str, object] | None, Sequence[Mapping[str, object]]], object | None
    ]
    omp_inventory_registry_process_matches: Callable[..., bool]
    verified_session_signal_target: Callable[..., tuple[Mapping[str, object] | None, int, str | None]]
    direct_terminal_binding_verified: Callable[[Mapping[str, object], str, int], bool]
    session_has_verified_provider_process: Callable[[Mapping[str, object], str], bool]
    ensure_session_event_log: Callable[[], _EventLogLike | None]
    ensure_session_log_ingestor: Callable[[], _LogIngestorLike | None]
    omp_parser_version: object
    antigravity_parser_version: object
    claude_session_record: Callable[[str], Mapping[str, object] | None]
    pairdrop_store_error_type: type[Exception]
    get_pty_broker: Callable[[], object | None]
    set_last_human_activity_at: Callable[[float], None]
    time_fn: Callable[[], float]
    sleep_fn: Callable[[float], None]


def _deliver_codex_terminal_app_send(
    *,
    spec: _provider_adapters.ProviderRuntimeSpec,
    reg: Mapping[str, object],
    native_id: str,
    public_session_id: str,
    text: str,
    receipt_context: _Row,
    deps: SendTextDeps,
) -> None:
    promoted = deps.promote_codex(
        native_id, str(reg.get("project") or ""), coerce_float(reg.get("started_at")) or 0.0
    )
    reg = promoted or reg
    tty = str(reg.get("terminal_tty") or "")
    if not tty:
        reason = "no terminal_tty for Codex session"
        receipt = deps.make_send_text_receipt(
            receipt_context,
            client_action_id=receipt_context.get("client_action_id"),
            state="rejected",
            phases=deps.receipt_phases(validated=False, applied=False, pty_written=False),
        )
        deps.store_action_receipt(
            receipt_context.get("device_id"),
            receipt_context.get("session_id") or deps.qualified_session_id("codex", native_id),
            receipt_context.get("client_action_id"),
            receipt_context.get("body_hash") or deps.receipt_body_hash(text),
            receipt,
            action_kind="send_text",
            audit_action={"type": "send_text", "chars": len(text)},
        )
        raw_body = json.dumps({"ok": False, "error": reason, "reason": reason, "receipt": receipt}).encode()
        deps.write_json_bytes(404, raw_body)
        return
    if not _TTY_RE.match(tty):
        deps.finish_send_text_failure(
            receipt_context, text, status=500, reason=f"invalid tty in registry: {tty[:40]}",
            tty=tty, pid=coerce_int(reg.get("pid")) or None,
        )
        return
    pid = coerce_int(reg.get("pid")) or 0
    if not pid or not deps.process_alive(pid) or not deps.signal_target_verified(reg, "codex", pid):
        deps.finish_send_text_failure(
            receipt_context, text, status=409, reason=spec.identity_changed_reason,
            backend="terminal_app", tty=tty, pid=pid or None, error_code="process_identity_unverified",
        )
        return
    tty_candidates = deps.codex_tty_candidates({**reg, "pid": pid, "terminal_tty": tty})
    if not tty_candidates:
        deps.finish_send_text_failure(
            receipt_context, text, status=409,
            reason="Codex Terminal tab identity changed; refresh before sending text.",
            backend="terminal_app", tty=tty, pid=pid, error_code="process_identity_unverified",
        )
        return
    deps.mark_send_text_running(receipt_context, provider_id="codex", binding_id=f"terminal_tty:{tty}")
    result: Mapping[str, object] = {
        "ok": False, "reason": "Terminal tab not found.", "error_code": "terminal_tab_not_found",
        "mutation_outcome": "failed_before_mutation", "outcome_indeterminate": False,
    }
    for candidate_tty in tty_candidates:
        result = deps.send_terminal_app_text_exact(candidate_tty, text)
        if result.get("ok"):
            tty = candidate_tty
            break
        if result.get("error_code") != "terminal_tab_not_found":
            break
    if (not result.get("ok")) and result.get("error_code") == "terminal_tab_not_found":
        if pid and deps.process_alive(pid):
            deps.finish_send_text_failure(
                receipt_context, text, status=502,
                reason="Terminal tab not found, but Codex process is still alive.",
                state="failed", validated=True, backend="terminal_app", tty=tty, pid=pid,
                extra={"gone": False, "tty_candidates": tty_candidates},
            )
            return
        deps.registry_mark_closed("codex", native_id)
        deps.finish_send_text_failure(
            receipt_context, text, status=410,
            reason="Terminal tab is gone — Codex session marked closed.",
            validated=True, backend="terminal_app", tty=tty, pid=pid or None, extra={"gone": True},
        )
        return
    if result.get("ok"):
        stdout = str(result.get("stdout") or "")
        tty = (stdout.split("\t", 1)[1].strip() if stdout.startswith("ok\t") else tty) or tty
        deps.record_post_send_control(spec, native_id, text, update_binding=False)
    capture_path = deps.terminal_capture_for_tty(tty, reg.get("project")) if tty else None
    offset_after: int | None = None
    offset_reason: str | None = "no_capture_log"
    with suppress(OSError):
        if capture_path and capture_path.is_file():
            offset_after = capture_path.stat().st_size
            offset_reason = None
    deps.emit_send_text_write_result(
        provider="codex", native_id=native_id, public_session_id=public_session_id, text=text,
        receipt_context=receipt_context, result=result, backend="terminal_app", tty=tty, pid=pid,
        source_offset_after=offset_after, source_offset_reason=offset_reason, force_error_status=502,
        fallback_error_code_on_body=True, raw_write_response=True,
    )


def send_text_to_registry_provider(
    provider_id: ProviderId,
    native_id: str,
    text: str,
    receipt_context: _Row | None,
    *,
    deps: SendTextDeps,
) -> None:
    spec = _provider_adapters.get_provider_spec(provider_id)
    provider = provider_id.value
    ctx: _Row = receipt_context if receipt_context is not None else {}
    requested_native_id = native_id
    if provider_id is ProviderId.CODEX:
        native_id = deps.resolve_alias("codex", native_id)
    public_session_id = str(ctx.get("public_session_id") or deps.qualified_session_id(provider, native_id))
    cached_row = as_map(ctx.get("registry_row")) if "registry_row" in ctx else None
    if (
        provider_id is ProviderId.CODEX
        and cached_row is not None
        and str(cached_row.get("native_id") or "") == native_id
    ):
        reg: Mapping[str, object] | None = cached_row
    else:
        reg = deps.registry_get(provider, native_id)
    if not reg:
        kwargs: dict[str, object] = (
            {"error_code": spec.missing_row_error_code} if spec.missing_row_error_code else {}
        )
        deps.finish_send_text_failure(ctx, text, status=404, reason=spec.missing_row_reason, **kwargs)
        return
    if reg.get("closed_at") is not None:
        extra_kw: dict[str, object] = (
            {
                "tty": str(reg.get("terminal_tty") or "") or None,
                "pid": coerce_int(reg.get("pid")) or None,
            }
            if provider_id is ProviderId.CODEX
            else {}
        )
        deps.finish_send_text_failure(
            ctx,
            text,
            status=409,
            reason=spec.closed_reason,
            backend=spec.closed_backend,
            error_code="process_identity_unverified",
            **extra_kw,
        )
        return

    durable_broker_id = deps.durable_broker_id_from_row(reg, provider=provider, native_id=native_id)
    if provider_id is ProviderId.CODEX:
        broker_found = deps.broker_session_for(deps.qualified_session_id("codex", requested_native_id))
        broker_session: object | None = (
            broker_found[1] if (broker_found and deps.get_pty_broker() is not None) else None
        )
    else:
        broker_session = deps.registry_owned_broker_session(provider, native_id, reg)

    if broker_session is not None:
        broker_id = deps.broker_session_id(broker_session)
        b_tty, b_pid = deps.broker_slave_tty(broker_session), deps.broker_pid(broker_session)
        if provider_id is ProviderId.CODEX and not deps.broker_session_owns_identity(
            broker_session, "codex", native_id
        ):
            deps.finish_send_text_failure(
                ctx,
                text,
                status=409,
                reason="Codex broker ownership changed; refresh before sending text",
                backend="pty_broker",
                tty=b_tty,
                pid=b_pid,
                error_code="process_identity_unverified",
                extra={"broker_id": broker_id},
            )
            return
        if provider_id is not ProviderId.CODEX and deps.broker_runtime_relation() != "current":
            deps.finish_send_text_failure(
                ctx,
                text,
                status=409,
                reason=spec.broker_stale_reason,
                state=spec.broker_stale_state,
                validated=spec.broker_stale_validated,
                backend="pty_broker",
                tty=b_tty or None if provider_id is ProviderId.OMP else b_tty,
                pid=b_pid or None if provider_id is ProviderId.OMP else b_pid,
                error_code="broker_requires_current_runtime",
                extra={"broker_id": broker_id},
            )
            return
        if spec.checks_pending_composer_ready and native_id.startswith("pending-"):
            try:
                snap = deps.broker_surface_snapshot(public_session_id)
            except (FileNotFoundError, PermissionError, RuntimeError):
                snap = None
            if not deps.first_prompt_surface_is_ready(provider, snap):
                deps.finish_send_text_failure(
                    ctx,
                    text,
                    status=409,
                    reason=f"{spec.display_name} is still starting. No text was sent.",
                    backend="pty_broker",
                    tty=b_tty or None,
                    pid=b_pid or None,
                    error_code="provider_composer_not_ready",
                    extra={"broker_id": broker_id},
                )
                return
        deps.mark_send_text_running(
            ctx, provider_id=provider, binding_id=f"{spec.broker_binding_prefix}:{broker_id}"
        )
        result, offset_after, offset_reason = deps.broker_send_text_with_truth(
            broker_id, text, public_session_id=public_session_id
        )
        if result.get("ok"):
            deps.record_post_send_control(spec, native_id, text, pid=b_pid, tty=b_tty)
        deps.emit_send_text_write_result(
            provider=provider,
            native_id=native_id,
            public_session_id=public_session_id,
            text=text,
            receipt_context=ctx,
            result=result,
            backend="pty_broker",
            tty=b_tty,
            pid=b_pid,
            source_offset_after=offset_after,
            source_offset_reason=(
                (offset_reason or spec.transcript_offset_reason)
                if provider_id is ProviderId.ANTIGRAVITY
                else offset_reason
            ),
            broker_id=broker_id,
            attach_broker_id_to_receipt=spec.attach_broker_id_to_receipt,
            include_byte_counts=True,
            raw_write_response=(provider_id is ProviderId.CODEX),
        )
        return

    if durable_broker_id:
        deps.finish_send_text_failure(
            ctx,
            text,
            status=503,
            reason=spec.broker_unavailable_reason,
            state="failed",
            validated=True,
            backend="pty_broker",
            tty=str(reg.get("terminal_tty") or "") or None,
            pid=coerce_int(reg.get("pid")) or None,
            error_code="broker_unavailable",
            extra={"broker_id": durable_broker_id},
        )
        return

    if provider_id is ProviderId.CODEX:
        _deliver_codex_terminal_app_send(
            spec=spec,
            reg=reg,
            native_id=native_id,
            public_session_id=public_session_id,
            text=text,
            receipt_context=ctx,
            deps=deps,
        )
        return

    tty = str(reg.get("terminal_tty") or "")
    pid = coerce_int(reg.get("pid")) or 0
    if provider_id is ProviderId.OMP:
        inventory = deps.capture_sessions_provider_inventory("omp")
        raw_terms = inventory.get("terminals")
        live_terminals: list[Mapping[str, object]] = (
            [as_map(item) for item in cast(Sequence[object], raw_terms)]
            if isinstance(raw_terms, Sequence) and not isinstance(raw_terms, (str, bytes))
            else []
        )
        identity_matches = (
            deps.omp_pairling_pending_terminal(reg, live_terminals) is not None
            if native_id.startswith("pending-")
            else deps.omp_inventory_registry_process_matches(
                reg, live_terminals, require_direct_control=True
            )
        )
        verified = (
            inventory.get("probe_state") == "exact"
            and bool(inventory.get("membership_complete"))
            and identity_matches
        )
    else:
        current, verified_pid, verification_error = deps.verified_session_signal_target(
            provider, native_id, expected_pid=pid
        )
        verified = (
            not verification_error
            and current is not None
            and verified_pid == pid
            and deps.direct_terminal_binding_verified(current, provider, pid)
        )
    if not verified:
        deps.finish_send_text_failure(
            ctx,
            text,
            status=409,
            reason=spec.identity_changed_reason,
            backend="terminal_app",
            tty=tty or None,
            pid=pid or None,
            error_code="process_identity_unverified",
        )
        return
    if spec.checks_pending_composer_ready and native_id.startswith("pending-"):
        try:
            snap = deps.terminal_app_surface_snapshot(public_session_id, automation_timeout=3.0)
        except (FileNotFoundError, PermissionError, RuntimeError):
            snap = None
        if not deps.first_prompt_surface_is_ready(provider, snap):
            deps.finish_send_text_failure(
                ctx,
                text,
                status=409,
                reason=f"{spec.display_name} is still starting. No text was sent.",
                backend="terminal_app",
                tty=tty or None,
                pid=pid or None,
                error_code="provider_composer_not_ready",
            )
            return
    deps.mark_send_text_running(ctx, provider_id=provider, binding_id=f"terminal_tty:{tty}")
    result = deps.send_terminal_app_text_exact(tty, text)
    if result.get("ok"):
        deps.record_post_send_control(spec, native_id, text, pid=pid, tty=tty)
    deps.emit_send_text_write_result(
        provider=provider,
        native_id=native_id,
        public_session_id=public_session_id,
        text=text,
        receipt_context=ctx,
        result=result,
        backend="terminal_app",
        tty=tty,
        pid=pid,
        source_offset_reason=spec.transcript_offset_reason,
    )


def _empty_pending_log_boundary(
    log: _EventLogLike,
    session_key: str,
    parser_version: object,
) -> tuple[_Row | None, str | None]:
    try:
        transcript_offset = coerce_int(log.prepare_ingest(session_key, parser_version)) or 0
        log_seq = coerce_int(log.last_seq(session_key)) or 0
        log_generation = coerce_int(log.get_generation(session_key)) or 0
    except Exception:  # allow-swallow: log boundary failure returns typed error reason
        return None, "session_log_boundary_failed"
    if transcript_offset == 0 and log_seq == 0 and log_generation > 0:
        return {"transcript_offset": 0, "log_seq": 0, "log_generation": log_generation}, None
    return None, "pending_session_log_not_empty"


def send_text_confirmation_boundary(
    provider: str,
    native_id: str,
    raw_session: str,
    *,
    deps: SendTextDeps,
) -> tuple[_Row | None, str | None]:
    session_key = deps.qualified_session_id(provider, native_id)
    log = deps.ensure_session_event_log()
    ingestor = deps.ensure_session_log_ingestor()
    if log is None or ingestor is None:
        return None, "session_log_unavailable"
    try:
        transcript_path = deps.resolve_session_transcript_path(provider, native_id, raw_session)
    except Exception:  # allow-swallow: transcript resolution error maps to boundary failure
        return None, "transcript_resolution_failed"
    if transcript_path is None:
        if provider == "omp" and native_id.startswith("pending-"):
            inventory = deps.capture_sessions_provider_inventory("omp")
            raw_terms = inventory.get("terminals")
            terminals: list[Mapping[str, object]] = (
                [as_map(item) for item in cast(Sequence[object], raw_terms)]
                if isinstance(raw_terms, Sequence) and not isinstance(raw_terms, (str, bytes))
                else []
            )
            row = deps.registry_get("omp", native_id)
            if (
                inventory.get("probe_state") == "exact"
                and bool(inventory.get("membership_complete"))
                and deps.omp_pairling_pending_terminal(row, terminals) is not None
            ):
                return _empty_pending_log_boundary(log, session_key, deps.omp_parser_version)
        if provider == "antigravity":
            resolved_native = deps.resolve_alias("antigravity", native_id)
            row = deps.registry_get("antigravity", resolved_native)
            broker_ok = (
                row is not None
                and deps.registry_owned_broker_session("antigravity", resolved_native, row) is not None
            )
            direct_ok = bool(
                row is not None
                and row.get("closed_at") is None
                and deps.session_has_verified_provider_process(row, "antigravity")
            )
            if broker_ok or direct_ok:
                return _empty_pending_log_boundary(log, session_key, deps.antigravity_parser_version)
        return None, "transcript_source_unavailable"
    if not ingestor.ensure(session_key, provider, native_id, transcript_path):
        return None, "session_log_registration_failed"
    drained = ingestor.drain_now(session_key)
    if drained.get("ok") is not True:
        return None, str(drained.get("reason") or "session_log_boundary_failed")
    log_generation = coerce_int(drained.get("log_generation")) or 0
    if log_generation <= 0:
        return None, "session_log_generation_unavailable"
    return {
        "transcript_offset": max(0, coerce_int(drained.get("transcript_offset")) or 0),
        "log_seq": max(0, coerce_int(drained.get("log_seq")) or 0),
        "log_generation": log_generation,
    }, None
