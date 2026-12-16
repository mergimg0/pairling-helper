"""Typed Codex rollout proof, canonical rebinding, and promotion helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from daemon_infra import coerce_float, coerce_int

type _Row = MutableMapping[str, object]

_EMPTY_MAP: Mapping[str, object] = {}
_EMPTY_ROLLOUTS: Mapping[int, Sequence[Mapping[str, object]]] = {}
_TTY_FULL_RE = re.compile(r"/dev/ttys[0-9]{3,}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _as_map(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else _EMPTY_MAP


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
class CodexRegistryPromoteDeps:
    approved_codex_transcript_path: Callable[[Path, str], Path | None]
    iso_to_epoch: Callable[[object], float]
    codex_rollout_meta: Callable[[Path], Mapping[str, object] | None]
    safe_agent_native_id: Callable[[str], bool]
    codex_sessions_dir: Path
    codex_spawn_pending_registry_rows: Callable[[str, float], Sequence[Mapping[str, object]]]
    registry_metadata_from_row: Callable[[Mapping[str, object] | None], Mapping[str, object]]
    qualified_session_id: Callable[[str, str], str]
    normalized_send_scope_id: Callable[[str, object], str]
    durable_send_scope_id_from_row: Callable[..., str | None]
    valid_client_action_id: Callable[[str], bool]
    process_alive: Callable[[int], bool]
    codex_registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    registry_process_birth_matches: Callable[[Mapping[str, object], int], bool]
    direct_terminal_binding_verified: Callable[..., bool]
    read_first_prompt_delivery: Callable[[str, str], Mapping[str, object] | None]
    first_prompt_delivery_timeout_seconds: float
    resolve_codex_transcript: Callable[[str], Path | None]
    codex_live_terminal_rows: Callable[[], Sequence[Mapping[str, object]]]
    registry_get: Callable[[str, str], _Row | None]
    codex_discover_terminal_control_for_session: Callable[[str], Mapping[str, object] | None]
    scan_provider_process_rows: Callable[[str], tuple[bool, Sequence[Mapping[str, object]]]]
    process_start_epoch: Callable[[int], float | None]
    process_is_descendant_of: Callable[[int, int], bool]
    codex_open_rollouts_by_pid: Callable[..., object]
    bind_codex_registry_to_terminal: Callable[..., _Row | None]
    user_message_hashes_in_window: Callable[[Path, str, float, float], set[str] | None]
    unique_attested_rollout_path: Callable[[str, str, str], tuple[Path, Mapping[str, object]] | None]
    attested_prompt_rollout_is_unique: Callable[
        [str, str, Path, str, float, float, float, float], bool
    ]
    delivered_first_prompt_identity_proof: Callable[
        [str, str, float, str, Sequence[Mapping[str, object]]], _Row | None
    ]
    rebind_existing_canonical_terminal: Callable[[str, str, Mapping[str, object] | None], _Row | None]


def user_message_hashes_in_window(
    path: Path,
    native_id: str,
    earliest_at: float,
    latest_at: float,
    *,
    deps: CodexRegistryPromoteDeps,
) -> set[str] | None:
    approved = deps.approved_codex_transcript_path(path, native_id)
    if approved is None:
        return None
    hashes: set[str] = set()
    try:
        with approved.open(encoding="utf-8", errors="replace") as transcript:
            for _, line in zip(range(512), transcript):
                try:
                    decoded = cast(object, json.loads(line))
                except (ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(decoded, dict):
                    continue
                obj = cast(Mapping[str, object], decoded)
                if obj.get("type") != "response_item":
                    continue
                payload = _as_map(obj.get("payload"))
                if payload.get("type") != "message" or payload.get("role") != "user":
                    continue
                message_at = deps.iso_to_epoch(obj.get("timestamp") or payload.get("timestamp"))
                if message_at < earliest_at or message_at > latest_at:
                    continue
                content = payload.get("content")
                if isinstance(content, str):
                    text = content
                elif isinstance(content, list):
                    parts: list[str] = []
                    for item in cast(Sequence[object], content):
                        if isinstance(item, str):
                            parts.append(item)
                            continue
                        if not isinstance(item, Mapping):
                            continue
                        item_map = cast(Mapping[str, object], item)
                        value = item_map.get("text")
                        if not isinstance(value, str):
                            value = item_map.get("content")
                        if isinstance(value, str):
                            parts.append(value)
                    text = "\n".join(parts)
                else:
                    continue
                if text:
                    hashes.add(hashlib.sha256(text.encode("utf-8")).hexdigest())
    except OSError:
        return None
    return hashes


def unique_attested_rollout_path(
    native_id: str,
    project: str,
    observed_output_path: str,
    *,
    deps: CodexRegistryPromoteDeps,
) -> tuple[Path, Mapping[str, object]] | None:
    if not observed_output_path:
        return None
    approved_observed = deps.approved_codex_transcript_path(Path(observed_output_path), native_id)
    if approved_observed is None:
        return None
    observed_meta = deps.codex_rollout_meta(approved_observed)
    if (
        not isinstance(observed_meta, Mapping)
        or observed_meta.get("id") != native_id
        or observed_meta.get("cwd") != project
        or observed_meta.get("source") != "cli"
    ):
        return None
    try:
        candidates = list(deps.codex_sessions_dir.rglob(f"rollout-*{native_id}.jsonl"))
    except OSError:
        return None
    exact_paths: set[Path] = set()
    for candidate in candidates:
        approved = deps.approved_codex_transcript_path(candidate, native_id)
        if approved is None:
            continue
        meta = deps.codex_rollout_meta(approved)
        if (
            isinstance(meta, Mapping)
            and meta.get("id") == native_id
            and meta.get("cwd") == project
            and meta.get("source") == "cli"
        ):
            exact_paths.add(approved)
    if exact_paths != {approved_observed}:
        return None
    return approved_observed, observed_meta


def attested_prompt_rollout_is_unique(
    native_id: str,
    project: str,
    output_path: Path,
    prompt_hash: str,
    earliest_rollout_at: float,
    latest_rollout_at: float,
    earliest_message_at: float,
    latest_message_at: float,
    *,
    deps: CodexRegistryPromoteDeps,
) -> bool:
    try:
        candidates = list(deps.codex_sessions_dir.rglob("rollout-*.jsonl"))
    except OSError:
        return False
    matches: set[tuple[str, Path]] = set()
    for candidate in candidates:
        meta = deps.codex_rollout_meta(candidate)
        if not isinstance(meta, Mapping):
            continue
        candidate_native_id = str(meta.get("id") or "")
        candidate_started_at = deps.iso_to_epoch(meta.get("timestamp"))
        if (
            not deps.safe_agent_native_id(candidate_native_id)
            or meta.get("cwd") != project
            or meta.get("source") != "cli"
            or candidate_started_at < earliest_rollout_at
            or candidate_started_at > latest_rollout_at
        ):
            continue
        approved = deps.approved_codex_transcript_path(candidate, candidate_native_id)
        if approved is None:
            return False
        candidate_hashes = deps.user_message_hashes_in_window(
            approved, candidate_native_id, earliest_message_at, latest_message_at
        )
        if candidate_hashes is None:
            return False
        if prompt_hash in candidate_hashes:
            matches.add((candidate_native_id, approved))
    return matches == {(native_id, output_path)}


def delivered_first_prompt_identity_proof(
    native_id: str,
    project: str,
    observed_started_at: float,
    observed_output_path: str,
    process_rows: Sequence[Mapping[str, object]],
    *,
    deps: CodexRegistryPromoteDeps,
) -> _Row | None:
    rollout = deps.unique_attested_rollout_path(native_id, project, observed_output_path)
    if rollout is None:
        return None
    output_path, rollout_meta = rollout
    rollout_started_at = deps.iso_to_epoch(rollout_meta.get("timestamp"))
    if rollout_started_at <= 0 or abs(rollout_started_at - float(observed_started_at or 0)) > 2:
        return None

    proofs: list[tuple[Mapping[str, object], Mapping[str, object], Mapping[str, object]]] = []
    for candidate in deps.codex_spawn_pending_registry_rows(project, observed_started_at):
        pending_native_id = str(candidate.get("native_id") or "")
        candidate_pid = coerce_int(candidate.get("pid")) or 0
        candidate_tty = str(candidate.get("terminal_tty") or "")
        metadata = deps.registry_metadata_from_row(candidate)
        expected_scope = deps.qualified_session_id("codex", pending_native_id)
        action_id = str(metadata.get("spawn_action_id") or "")
        if (
            str(candidate.get("provider") or "") != "codex"
            or candidate.get("closed_at") is not None
            or not pending_native_id.startswith("pending-")
            or metadata.get("spawned_by") != "pairling"
            or metadata.get("capture_backend") != "pty_broker"
            or deps.normalized_send_scope_id("codex", metadata.get("broker_id")) != expected_scope
            or deps.durable_send_scope_id_from_row(
                candidate, provider="codex", native_id=pending_native_id
            )
            != expected_scope
            or not str(metadata.get("capture_id") or "")
            or not str(metadata.get("terminal_log") or "")
            or not deps.valid_client_action_id(action_id)
            or _HEX64_RE.fullmatch(str(metadata.get("spawn_body_hash") or "")) is None
            or candidate_pid <= 0
            or _TTY_FULL_RE.fullmatch(candidate_tty) is None
            or not deps.process_alive(candidate_pid)
            or not deps.codex_registry_process_birth_matches(candidate, candidate_pid)
            or not deps.direct_terminal_binding_verified(
                candidate, "codex", candidate_pid, provider_tty=candidate_tty
            )
        ):
            continue

        delivery = deps.read_first_prompt_delivery("codex", pending_native_id)
        if not isinstance(delivery, Mapping):
            continue
        delivery_hash = str(delivery.get("text_hash") or "")
        delivery_state = str(delivery.get("state") or "")
        retained_text = str(delivery.get("text") or "")
        provider_submit_attested = (
            delivery_state in {"awaiting_provider", "indeterminate"}
            and delivery.get("pty_written") is True
            and delivery.get("write_outcome") == "complete"
            and delivery.get("paste_render_confirmed") is True
            and delivery.get("submit_key_written") is True
            and bool(retained_text)
            and hashlib.sha256(retained_text.encode("utf-8")).hexdigest() == delivery_hash
        )
        if (
            delivery.get("schema_version") != 1
            or delivery.get("provider") != "codex"
            or delivery.get("native_id") != pending_native_id
            or (delivery_state != "delivered" and not provider_submit_attested)
            or str(delivery.get("client_action_id") or "") != action_id
            or not str(delivery.get("device_id") or "")
            or _HEX64_RE.fullmatch(delivery_hash) is None
        ):
            continue

        try:
            candidate_started_at = _parse_float_strict(candidate.get("started_at"))
            process_started_at = _parse_float_strict(metadata.get("process_started_at"))
            created_at = _parse_float_strict(delivery.get("created_at"))
            dispatch_started_at = _parse_float_strict(delivery.get("dispatch_started_at"))
            proof_at = _parse_float_strict(
                delivery.get("finished_at") or delivery.get("provider_wait_started_at")
            )
        except (TypeError, ValueError):
            continue
        proof_window_end = proof_at
        if not (
            candidate_started_at > 0
            and process_started_at > 0
            and abs(candidate_started_at - process_started_at) <= 60
            and candidate_started_at - 1 <= created_at <= candidate_started_at + 10
            and created_at <= dispatch_started_at <= proof_at
            and proof_at <= (candidate_started_at + deps.first_prompt_delivery_timeout_seconds + 15)
            and process_started_at - 2 <= rollout_started_at <= proof_window_end + 15
        ):
            continue
        if not deps.attested_prompt_rollout_is_unique(
            native_id,
            project,
            output_path,
            delivery_hash,
            process_started_at - 2,
            proof_window_end + 15,
            dispatch_started_at,
            proof_window_end + 120,
        ):
            continue

        competing_process = False
        for process_row in process_rows:
            if str(process_row.get("project") or "") != project:
                continue
            process_tty = str(process_row.get("tty") or "")
            if not process_tty or process_tty == candidate_tty:
                continue
            try:
                competing_started_at = _parse_float_strict(process_row.get("started_at"))
            except (TypeError, ValueError):
                competing_started_at = 0.0
            if (
                competing_started_at <= 0
                or process_started_at - 2 <= competing_started_at <= proof_window_end + 15
            ):
                competing_process = True
                break
        if competing_process:
            continue

        control_rows = [
            row
            for row in process_rows
            if (coerce_int(row.get("pid")) or 0) == candidate_pid
            and str(row.get("tty") or "") == candidate_tty
            and str(row.get("project") or "") == project
        ]
        if len(control_rows) != 1:
            continue
        proofs.append((candidate, metadata, control_rows[0]))

    if len(proofs) != 1:
        return None
    candidate, metadata, control_row = proofs[0]
    return {
        "pid": coerce_int(candidate.get("pid")) or 0,
        "tty": str(candidate.get("terminal_tty") or ""),
        "project": project,
        "started_at": (
            coerce_float(control_row.get("started_at"))
            or coerce_float(candidate.get("started_at"))
            or observed_started_at
        ),
        "command": str(control_row.get("command") or metadata.get("command") or ""),
        "native_id": native_id,
        "output_path": str(output_path),
    }


def rebind_existing_canonical_terminal(
    native_id: str,
    project: str,
    exact: Mapping[str, object] | None,
    *,
    deps: CodexRegistryPromoteDeps,
) -> _Row | None:
    if not isinstance(exact, Mapping) or exact.get("closed_at") is not None:
        return None
    metadata = deps.registry_metadata_from_row(exact)
    if metadata.get("broker_id"):
        return None
    pid = coerce_int(exact.get("pid")) or 0
    terminal_tty = str(exact.get("terminal_tty") or "")
    provider_tty = str(metadata.get("provider_tty") or terminal_tty)
    try:
        process_started_at = _parse_float_strict(metadata.get("process_started_at"))
    except (TypeError, ValueError):
        return None
    if (
        pid <= 0
        or process_started_at <= 0
        or not deps.process_alive(pid)
        or not deps.registry_process_birth_matches(exact, pid)
        or _TTY_FULL_RE.fullmatch(provider_tty) is None
        or _TTY_FULL_RE.fullmatch(terminal_tty) is None
    ):
        return None
    output_path = deps.resolve_codex_transcript(native_id)
    if output_path is None:
        return None
    matches: list[Mapping[str, object]] = []
    for candidate in deps.codex_live_terminal_rows():
        candidate_provider_tty = str(candidate.get("provider_tty") or candidate.get("tty") or "")
        candidate_terminal_tty = str(candidate.get("terminal_tty") or candidate_provider_tty)
        try:
            candidate_started_at = _parse_float_strict(candidate.get("started_at"))
        except (TypeError, ValueError):
            continue
        if (
            str(candidate.get("identity_probe_state") or "exact") != "exact"
            or (coerce_int(candidate.get("pid")) or 0) != pid
            or candidate_provider_tty != provider_tty
            or candidate_terminal_tty != terminal_tty
            or abs(candidate_started_at - process_started_at) > 2
            or os.path.realpath(str(candidate.get("project") or "")) != os.path.realpath(project)
        ):
            continue
        matches.append(candidate)
    if len(matches) != 1:
        return None
    return deps.bind_codex_registry_to_terminal(
        native_id,
        project,
        {
            **matches[0],
            "native_id": native_id,
            "output_path": str(output_path),
            "identity_probe_state": "exact",
        },
        discovered_by="existing_canonical_terminal",
    )


def promote_codex(
    native_id: str,
    project: str,
    observed_started_at: float,
    observed_output_path: str = "",
    *,
    deps: CodexRegistryPromoteDeps,
) -> _Row | None:
    exact = deps.registry_get("codex", native_id)
    observed_started_at = float(observed_started_at or 0)
    exact_terminal = deps.codex_discover_terminal_control_for_session(native_id)
    if exact_terminal:
        return deps.bind_codex_registry_to_terminal(
            native_id, project, exact_terminal, discovered_by="open_rollout"
        )
    repaired_exact = deps.rebind_existing_canonical_terminal(native_id, project, exact)
    if repaired_exact is not None:
        return repaired_exact
    if observed_started_at <= 0 or exact:
        return exact
    process_probe_ok, process_rows = deps.scan_provider_process_rows("codex")
    if not process_probe_ok:
        return None
    pending_proofs: list[tuple[Mapping[str, object], str, Mapping[str, object]]] = []
    open_rollout_probe_failed = False
    for candidate in deps.codex_spawn_pending_registry_rows(project, 0):
        if (
            str(candidate.get("provider") or "") != "codex"
            or str(candidate.get("project") or "") != project
            or candidate.get("closed_at") is not None
        ):
            continue
        candidate_pid = coerce_int(candidate.get("pid")) or 0
        candidate_tty = str(candidate.get("terminal_tty") or "")
        candidate_metadata = deps.registry_metadata_from_row(candidate)
        provider_tty = str(candidate_metadata.get("provider_tty") or candidate_tty)
        if (
            candidate_pid <= 0
            or _TTY_FULL_RE.fullmatch(candidate_tty) is None
            or _TTY_FULL_RE.fullmatch(provider_tty) is None
            or not deps.process_alive(candidate_pid)
        ):
            continue
        candidate_started_at = coerce_float(candidate.get("started_at")) or 0.0
        process_started_at = deps.process_start_epoch(candidate_pid) or 0.0
        if (
            candidate_started_at <= 0
            or process_started_at <= 0
            or process_started_at > candidate_started_at + 5
            or candidate_started_at - process_started_at > 60
        ):
            continue
        if not deps.codex_registry_process_birth_matches(
            candidate, candidate_pid
        ) or not deps.direct_terminal_binding_verified(
            candidate, "codex", candidate_pid, provider_tty=provider_tty
        ):
            continue
        family_rows = [
            process
            for process in process_rows
            if str(process.get("tty") or "") == provider_tty
            and str(process.get("project") or "") == project
            and deps.process_is_descendant_of(coerce_int(process.get("pid")) or 0, candidate_pid)
        ]
        verified_family_pids = sorted({
            coerce_int(process.get("pid")) or 0
            for process in family_rows
            if (coerce_int(process.get("pid")) or 0) > 0
        })
        control_row = next(
            (p for p in family_rows if (coerce_int(p.get("pid")) or 0) == candidate_pid),
            None,
        )
        if control_row is None or not verified_family_pids:
            continue
        rollout_probe = deps.codex_open_rollouts_by_pid(
            verified_family_pids, include_probe_status=True
        )
        if isinstance(rollout_probe, tuple):
            probe_pair = cast(tuple[object, object], rollout_probe)
            rollout_probe_ok = bool(probe_pair[0])
            open_rollouts_by_pid: Mapping[int, Sequence[Mapping[str, object]]] = (
                cast(Mapping[int, Sequence[Mapping[str, object]]], probe_pair[1])
                if isinstance(probe_pair[1], Mapping)
                else _EMPTY_ROLLOUTS
            )
        else:
            rollout_probe_ok = True
            open_rollouts_by_pid = (
                cast(Mapping[int, Sequence[Mapping[str, object]]], rollout_probe)
                if isinstance(rollout_probe, Mapping)
                else _EMPTY_ROLLOUTS
            )
        if not rollout_probe_ok:
            open_rollout_probe_failed = True
            continue
        family_rollouts = {
            (
                str(rollout.get("native_id") or ""),
                str(rollout.get("project") or ""),
                str(rollout.get("output_path") or ""),
            )
            for provider_pid in verified_family_pids
            for rollout in (open_rollouts_by_pid.get(provider_pid) or ())
            if str(rollout.get("project") or "") == project and rollout.get("output_path")
        }
        if len(family_rollouts) != 1:
            continue
        rollout_native_id, _, exact_output_path = next(iter(family_rollouts))
        if rollout_native_id != native_id:
            continue
        pending_proofs.append((candidate, exact_output_path, control_row))
    if open_rollout_probe_failed:
        return None
    if len(pending_proofs) == 1:
        row, exact_output_path, control_row = pending_proofs[0]
        pid = coerce_int(row.get("pid")) or 0
        pending_metadata = deps.registry_metadata_from_row(row)
        provider_tty = str(pending_metadata.get("provider_tty") or control_row.get("tty") or "")
        return deps.bind_codex_registry_to_terminal(
            native_id,
            project,
            {
                "pid": pid,
                "tty": provider_tty,
                "project": project,
                "started_at": (
                    coerce_float(control_row.get("started_at"))
                    or coerce_float(row.get("started_at"))
                    or observed_started_at
                ),
                "command": str(control_row.get("command") or pending_metadata.get("command") or ""),
                "native_id": native_id,
                "output_path": exact_output_path,
            },
            discovered_by="registry_open_rollout",
        )
    if pending_proofs:
        return None
    attested = deps.delivered_first_prompt_identity_proof(
        native_id, project, observed_started_at, observed_output_path, process_rows
    )
    if attested is None:
        return None
    return deps.bind_codex_registry_to_terminal(
        native_id, project, attested, discovered_by="delivered_first_prompt"
    )
