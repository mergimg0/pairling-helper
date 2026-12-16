"""Standard-library reference validator for proof-carrying session control."""
from __future__ import annotations

import hashlib
import json
import re
import stat
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

SCHEMA_FILENAME = "proof-carrying-session-control-protocol.schema.json"
_MODULE_PATH = Path(__file__).resolve()
_MODULE_DIR = _MODULE_PATH.parent
PACKAGED_SCHEMA_PATH = _MODULE_DIR / SCHEMA_FILENAME
REPO_ROOT = _MODULE_PATH.parents[2] if len(_MODULE_PATH.parents) > 2 else _MODULE_DIR.parent
REPO_SCHEMA_PATH = REPO_ROOT / "thoughts" / "shared" / "specs" / SCHEMA_FILENAME


def default_schema_path() -> Path:
    for candidate in (PACKAGED_SCHEMA_PATH, REPO_SCHEMA_PATH):
        try:
            metadata = candidate.lstat()
        except OSError:
            continue
        if stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode):
            return candidate
    return PACKAGED_SCHEMA_PATH


DEFAULT_SCHEMA_PATH = default_schema_path()
CREDENTIAL_ROTATION_EXTENSION = (
    "urn:proof-carrying-session-control:extension:credential-rotation:1"
)


class ProtocolValidationError(ValueError):
    pass


@dataclass(frozen=True)
class ProtocolVersion:
    major: int
    minor: int


@dataclass(frozen=True)
class OperationIdentity:
    operation_id: str
    implementation_operation_id: str
    semantic_digest: str

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "OperationIdentity":
        return cls(
            operation_id=str(payload["operation_id"]),
            implementation_operation_id=str(
                payload["implementation_operation_id"]
            ),
            semantic_digest=str(payload["semantic_digest"]),
        )


@dataclass(frozen=True)
class SessionTypestate:
    state: str
    state_version: int
    terminal: bool

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "SessionTypestate":
        return cls(
            state=str(payload["state"]),
            state_version=int(payload["state_version"]),
            terminal=bool(payload["terminal"]),
        )


@dataclass(frozen=True)
class ValidatedMessage:
    kind: str
    version: ProtocolVersion
    message_id: str
    negotiation_context_id: str | None
    payload: Mapping[str, Any]


SignatureVerifier = Callable[[bytes, Mapping[str, Any]], bool]
ProofTokenVerifier = Callable[[bytes, Mapping[str, Any]], bool]


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_schema(path: str | Path | None = None) -> dict[str, Any]:
    candidate = default_schema_path() if path is None else Path(path)
    try:
        metadata = candidate.lstat()
    except OSError as exc:
        raise ProtocolValidationError(f"protocol schema cannot be read: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ProtocolValidationError("protocol schema must be a regular non-symlink file")
    try:
        payload = json.loads(
            candidate.read_text(encoding="utf-8"),
            object_pairs_hook=_strict_object,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ProtocolValidationError(f"invalid JSON constant: {value}")
            ),
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProtocolValidationError(f"protocol schema is invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ProtocolValidationError("protocol schema must be an object")
    return payload


def parse_message(raw: str | bytes) -> dict[str, Any]:
    try:
        payload = json.loads(
            raw,
            object_pairs_hook=_strict_object,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ProtocolValidationError(f"invalid JSON constant: {value}")
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProtocolValidationError(f"protocol message is invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ProtocolValidationError("protocol message must be an object")
    return payload


def _assert_restricted_json(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise ProtocolValidationError(
                f"{path} integer exceeds restricted-json-v1 safe range"
            )
        return
    if isinstance(value, float):
        raise ProtocolValidationError(f"{path} floats are forbidden by restricted-json-v1")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _assert_restricted_json(item, f"{path}[{index}]")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProtocolValidationError(f"{path} contains a non-string object key")
            _assert_restricted_json(item, f"{path}.{key}")
        return
    raise ProtocolValidationError(
        f"{path} contains unsupported restricted-json-v1 type {type(value).__name__}"
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Canonicalize the protocol's integer-only restricted JSON domain."""
    _assert_restricted_json(value)
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ProtocolValidationError(
            "restricted-json-v1 strings must contain valid Unicode scalar values"
        ) from exc


def digest_value(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def expected_binding_digest(binding: Mapping[str, Any]) -> str:
    return digest_value(
        {key: value for key, value in binding.items() if key != "binding_digest"}
    )


def transport_profile(
    profile_id: str,
    *,
    schema: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    authority = dict(schema) if schema is not None else load_schema()
    profiles = authority["x-protocol-semantics"].get("transport_profiles")
    profile = profiles.get(profile_id) if isinstance(profiles, Mapping) else None
    if not isinstance(profile, Mapping):
        raise ProtocolValidationError(
            f"transport profile is not implemented: {profile_id}"
        )
    return deepcopy(dict(profile))


def with_integrity(
    message: Mapping[str, Any],
    *,
    signature: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    result = deepcopy(dict(message))
    result.pop("integrity", None)
    payload_digest = digest_value(result)
    result["integrity"] = {
        "canonicalization": "restricted-json-v1",
        "payload_digest": payload_digest,
        "signature": deepcopy(signature),
    }
    return result


def _resolve_ref(schema: Mapping[str, Any], reference: str) -> Mapping[str, Any]:
    if not reference.startswith("#/"):
        raise ProtocolValidationError(f"external schema reference is unsupported: {reference}")
    current: Any = schema
    for raw_part in reference[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, Mapping) or part not in current:
            raise ProtocolValidationError(f"schema reference does not resolve: {reference}")
        current = current[part]
    if not isinstance(current, Mapping):
        raise ProtocolValidationError(f"schema reference is not an object: {reference}")
    return current


def _same_json(left: Any, right: Any) -> bool:
    try:
        return canonical_json_bytes(left) == canonical_json_bytes(right)
    except ProtocolValidationError:
        return False


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    raise ProtocolValidationError(f"unsupported schema type: {expected}")


def _schema_errors(
    value: Any,
    node: Mapping[str, Any],
    schema: Mapping[str, Any],
    path: str,
) -> list[str]:
    errors: list[str] = []
    reference = node.get("$ref")
    if isinstance(reference, str):
        errors.extend(_schema_errors(value, _resolve_ref(schema, reference), schema, path))

    for child in node.get("allOf", []):
        if isinstance(child, Mapping):
            errors.extend(_schema_errors(value, child, schema, path))

    one_of = node.get("oneOf")
    if isinstance(one_of, list):
        matches = 0
        for child in one_of:
            if isinstance(child, Mapping) and not _schema_errors(
                value, child, schema, path
            ):
                matches += 1
        if matches != 1:
            errors.append(f"{path} must match exactly one schema variant")
            return errors

    if "const" in node and not _same_json(value, node["const"]):
        errors.append(f"{path} must equal {node['const']!r}")
    enum = node.get("enum")
    if isinstance(enum, list) and not any(_same_json(value, item) for item in enum):
        errors.append(f"{path} is not an allowed value")

    expected_type = node.get("type")
    if isinstance(expected_type, str) and not _matches_type(value, expected_type):
        errors.append(f"{path} must be {expected_type}")
        return errors

    if isinstance(value, Mapping):
        required = node.get("required", [])
        if isinstance(required, list):
            for key in required:
                if key not in value:
                    errors.append(f"{path}.{key} is required")
        properties = node.get("properties", {})
        if isinstance(properties, Mapping):
            for key, child in properties.items():
                if key in value and isinstance(child, Mapping):
                    errors.extend(
                        _schema_errors(value[key], child, schema, f"{path}.{key}")
                    )
            if node.get("additionalProperties") is False:
                unexpected = sorted(set(value) - set(properties))
                for key in unexpected:
                    errors.append(f"{path}.{key} is not allowed")

    if isinstance(value, list):
        minimum_items = node.get("minItems")
        maximum_items = node.get("maxItems")
        if isinstance(minimum_items, int) and len(value) < minimum_items:
            errors.append(f"{path} must contain at least {minimum_items} items")
        if isinstance(maximum_items, int) and len(value) > maximum_items:
            errors.append(f"{path} must contain at most {maximum_items} items")
        if node.get("uniqueItems") is True:
            encoded = [canonical_json_bytes(item) for item in value]
            if len(encoded) != len(set(encoded)):
                errors.append(f"{path} items must be unique")
        items = node.get("items")
        if isinstance(items, Mapping):
            for index, item in enumerate(value):
                errors.extend(_schema_errors(item, items, schema, f"{path}[{index}]"))

    if isinstance(value, str):
        minimum_length = node.get("minLength")
        maximum_length = node.get("maxLength")
        if isinstance(minimum_length, int) and len(value) < minimum_length:
            errors.append(f"{path} is shorter than {minimum_length} characters")
        if isinstance(maximum_length, int) and len(value) > maximum_length:
            errors.append(f"{path} is longer than {maximum_length} characters")
        pattern = node.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, value) is None:
            errors.append(f"{path} does not match the required pattern")
        if node.get("format") == "date-time":
            try:
                _parse_timestamp(value)
            except ProtocolValidationError as exc:
                errors.append(f"{path} {exc}")

    if isinstance(value, int) and not isinstance(value, bool):
        minimum = node.get("minimum")
        maximum = node.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(f"{path} must be at least {minimum}")
        if isinstance(maximum, (int, float)) and value > maximum:
            errors.append(f"{path} must be at most {maximum}")
    return errors


def validate_schema_instance(
    value: Any,
    *,
    schema: Mapping[str, Any] | None = None,
    definition: str | None = None,
) -> None:
    authority = dict(schema) if schema is not None else load_schema()
    node: Mapping[str, Any] = authority
    if definition is not None:
        node = _resolve_ref(authority, f"#/$defs/{definition}")
    errors = _schema_errors(value, node, authority, "$")
    if errors:
        raise ProtocolValidationError("schema validation failed: " + "; ".join(errors))


def _parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ProtocolValidationError("must be an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ProtocolValidationError("must be an RFC 3339 UTC timestamp") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ProtocolValidationError("must be an RFC 3339 UTC timestamp")
    return parsed


def _require_time_order(
    issued_at: str,
    expires_at: str,
    *,
    label: str,
    now: datetime | None,
) -> None:
    issued = _parse_timestamp(issued_at)
    expires = _parse_timestamp(expires_at)
    if expires <= issued:
        raise ProtocolValidationError(f"{label} expiry must follow issuance")
    if now is not None and issued > now:
        raise ProtocolValidationError(f"{label} is not yet valid")
    if now is not None and expires <= now:
        raise ProtocolValidationError(f"{label} is stale")


def _validate_typestate(
    payload: Mapping[str, Any], semantics: Mapping[str, Any]
) -> SessionTypestate:
    state = SessionTypestate.from_payload(payload)
    terminal_states = frozenset(map(str, semantics["terminal_states"]))
    if state.terminal != (state.state in terminal_states):
        raise ProtocolValidationError("session terminal flag does not match typestate")
    return state


def _validate_proof(
    proof: Mapping[str, Any],
    *,
    semantics: Mapping[str, Any],
    binding_digest: str,
    session_id: str | None,
    generation: int | None,
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    proof_kind = str(proof["proof_kind"])
    authority_class = str(proof["authority"]["authority_class"])
    allowed = semantics["proof_authorities"].get(proof_kind, [])
    if authority_class not in allowed:
        raise ProtocolValidationError(
            f"proof {proof_kind} has unauthorized authority class {authority_class}"
        )
    if proof["binding_digest"] != binding_digest:
        raise ProtocolValidationError(f"proof {proof_kind} has wrong binding")
    if proof["session_id"] is not None and proof["session_id"] != session_id:
        raise ProtocolValidationError(f"proof {proof_kind} has wrong session")
    if proof["generation"] is not None and proof["generation"] != generation:
        raise ProtocolValidationError(f"proof {proof_kind} has stale generation")
    _require_time_order(
        str(proof["issued_at"]),
        str(proof["expires_at"]),
        label=f"proof {proof_kind}",
        now=now,
    )
    token = proof["token"]
    if token is None:
        if not authenticated_proof_boundary:
            raise ProtocolValidationError(
                f"proof {proof_kind} requires an authenticated proof boundary"
            )
    else:
        if proof_verifier is None:
            raise ProtocolValidationError(
                f"proof {proof_kind} token requires a configured verifier"
            )
        unsigned_proof = {
            key: value for key, value in proof.items() if key != "token"
        }
        if not proof_verifier(canonical_json_bytes(unsigned_proof), token):
            raise ProtocolValidationError(f"proof {proof_kind} token is invalid")


def validate_snapshot(
    snapshot: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None = None,
    authenticated_proof_boundary: bool = False,
) -> None:
    semantics = schema["x-protocol-semantics"]
    binding = snapshot["binding"]
    if binding["binding_digest"] != expected_binding_digest(binding):
        raise ProtocolValidationError("snapshot binding digest is stale")
    binding_digest = str(binding["binding_digest"])
    session = snapshot["session"]
    session_id = str(session["session_id"])
    generation = int(session["generation"])
    if session["binding_digest"] != binding_digest:
        raise ProtocolValidationError("snapshot session has wrong binding")
    typestate = _validate_typestate(session["typestate"], semantics)
    ownership = session["ownership"]
    if typestate.state.startswith("owned_") or typestate.state in {
        "mutation_pending",
        "outcome_unknown",
    }:
        if ownership["state"] != "owned" or ownership["owner_id"] is None:
            raise ProtocolValidationError("owned session typestate requires exact ownership")
    if typestate.state == "ownership_lost" and ownership["state"] != "lost":
        raise ProtocolValidationError("ownership_lost typestate requires lost ownership")
    if ownership["state"] == "owned" and ownership["owner_id"] is None:
        raise ProtocolValidationError("owned session requires an owner id")
    if ownership["state"] != "owned" and ownership["owner_id"] is not None:
        raise ProtocolValidationError("unowned session cannot carry an owner id")
    _require_time_order(
        str(snapshot["issued_at"]),
        str(snapshot["expires_at"]),
        label="snapshot",
        now=now,
    )

    operation_keys: set[tuple[str, str, str]] = set()
    proof_ids: set[str] = set()
    proof_kinds_by_id: dict[str, str] = {}
    proofs_by_id: dict[str, Mapping[str, Any]] = {}
    proof_kinds: set[str] = set()
    for proof in snapshot["proofs"]:
        proof_id = str(proof["proof_id"])
        if proof_id in proof_ids:
            raise ProtocolValidationError(f"duplicate proof id: {proof_id}")
        proof_ids.add(proof_id)
        proof_kind = str(proof["proof_kind"])
        proof_kinds.add(proof_kind)
        proof_kinds_by_id[proof_id] = proof_kind
        proofs_by_id[proof_id] = proof
        _validate_proof(
            proof,
            semantics=semantics,
            binding_digest=binding_digest,
            session_id=session_id,
            generation=generation,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
    for operation in snapshot["operations"]:
        identity = OperationIdentity.from_payload(operation)
        key = (
            identity.operation_id,
            identity.implementation_operation_id,
            identity.semantic_digest,
        )
        if key in operation_keys:
            raise ProtocolValidationError(
                f"duplicate snapshot operation: {identity.operation_id}"
            )
        operation_keys.add(key)
        missing = set(map(str, operation["required_proof_kinds"])) - proof_kinds
        if missing:
            raise ProtocolValidationError(
                f"operation {identity.operation_id} lacks required proofs: {sorted(missing)}"
            )
        if typestate.terminal and operation["mutation"] == "mutation":
            raise ProtocolValidationError(
                "terminal session snapshots cannot advertise mutations"
            )
    lease_ids: set[str] = set()
    lease_scopes: set[str] = set()
    for lease in snapshot["leases"]:
        lease_id = str(lease["lease_id"])
        if lease_id in lease_ids:
            raise ProtocolValidationError(f"duplicate lease id: {lease_id}")
        lease_ids.add(lease_id)
        lease_scope = str(lease["scope"])
        if lease_scope in lease_scopes:
            raise ProtocolValidationError(
                f"snapshot has conflicting active {lease_scope} leases"
            )
        lease_scopes.add(lease_scope)
        if (
            lease["binding_digest"] != binding_digest
            or lease["session_id"] != session_id
            or lease["generation"] != generation
        ):
            raise ProtocolValidationError(f"lease {lease_id} has wrong session binding")
        if lease["proof_id"] not in proof_ids:
            raise ProtocolValidationError(f"lease {lease_id} lacks its authority proof")
        if proof_kinds_by_id[lease["proof_id"]] != "lease_active":
            raise ProtocolValidationError(
                f"lease {lease_id} authority proof is not lease_active"
            )
        authority_proof = proofs_by_id[lease["proof_id"]]
        if (
            authority_proof["authority"]["authority_id"]
            != snapshot["session"]["ownership"]["owner_id"]
        ):
            raise ProtocolValidationError(
                f"lease {lease_id} was not issued by the session owner"
            )
        lease_subject = {
            key: value for key, value in lease.items() if key != "proof_id"
        }
        if authority_proof["subject_digest"] != digest_value(lease_subject):
            raise ProtocolValidationError(
                f"lease {lease_id} has a stale authority proof"
            )
        _require_time_order(
            str(lease["issued_at"]),
            str(lease["expires_at"]),
            label=f"lease {lease_id}",
            now=now,
        )
    cursor = snapshot["cursor"]
    if cursor is not None and cursor["generation"] != generation:
        raise ProtocolValidationError("snapshot cursor has stale generation")


def _operation_for_request(
    body: Mapping[str, Any],
) -> Mapping[str, Any]:
    requested = OperationIdentity.from_payload(body["operation"])
    matches = [
        operation
        for operation in body["snapshot"]["operations"]
        if OperationIdentity.from_payload(operation) == requested
    ]
    if len(matches) != 1:
        raise ProtocolValidationError(
            "requested operation has a stale or unsupported semantic contract"
        )
    return matches[0]


def _validate_snapshot_request_identity(body: Mapping[str, Any]) -> None:
    snapshot = body["snapshot"]
    session = snapshot["session"]
    if body["binding_digest"] != snapshot["binding"]["binding_digest"]:
        raise ProtocolValidationError("request has wrong binding")
    if body["session_id"] != session["session_id"]:
        raise ProtocolValidationError("request has wrong session")
    if body["generation"] != session["generation"]:
        raise ProtocolValidationError("request has stale generation")


def _validate_execute_request(
    body: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    now: datetime | None,
    authenticated_principal_id: str | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    snapshot = body["snapshot"]
    validate_snapshot(
        snapshot,
        schema=schema,
        now=now,
        proof_verifier=proof_verifier,
        authenticated_proof_boundary=authenticated_proof_boundary,
    )
    _validate_snapshot_request_identity(body)
    operation = _operation_for_request(body)
    session = snapshot["session"]
    typestate = _validate_typestate(
        session["typestate"], schema["x-protocol-semantics"]
    )
    if typestate.terminal:
        raise ProtocolValidationError("cannot execute against a terminal session")
    if operation["mutation"] == "mutation" and session["ownership"]["state"] != "owned":
        raise ProtocolValidationError("mutation requires exact session ownership")
    if body["arguments_digest"] != digest_value(body["arguments"]):
        raise ProtocolValidationError("request arguments digest is stale")

    identity = OperationIdentity.from_payload(body["operation"])
    confirmation = body["confirmation"]
    if operation["confirmation"] == "none":
        if confirmation is not None:
            raise ProtocolValidationError("operation does not accept a confirmation token")
    else:
        if confirmation is None:
            raise ProtocolValidationError("operation requires confirmation")
        if OperationIdentity.from_payload(confirmation["operation"]) != identity:
            raise ProtocolValidationError("confirmation has a mismatched operation")
        expected = (
            body["arguments_digest"],
            body["binding_digest"],
            body["session_id"],
            body["generation"],
            snapshot["snapshot_id"],
        )
        actual = (
            confirmation["arguments_digest"],
            confirmation["binding_digest"],
            confirmation["session_id"],
            confirmation["generation"],
            confirmation["snapshot_id"],
        )
        if actual != expected:
            raise ProtocolValidationError("confirmation does not bind exact request arguments")
        proof = next(
            (
                item
                for item in snapshot["proofs"]
                if item["proof_id"] == confirmation["proof_id"]
                and item["proof_kind"] == "confirmation_bound"
            ),
            None,
        )
        if proof is None:
            raise ProtocolValidationError("confirmation lacks a trusted authority proof")
        if proof["authority"]["authority_id"] != confirmation["confirmer_id"]:
            raise ProtocolValidationError(
                "confirmation proof authority does not match the confirmer"
            )
        confirmation_subject = {
            key: value
            for key, value in confirmation.items()
            if key != "proof_id"
        }
        if proof["subject_digest"] != digest_value(confirmation_subject):
            raise ProtocolValidationError(
                "confirmation authority proof does not bind the exact token"
            )
        _require_time_order(
            str(confirmation["issued_at"]),
            str(confirmation["expires_at"]),
            label="confirmation",
            now=now,
        )

    lease = body["lease"]
    lease_scope = operation["lease_scope"]
    if lease_scope is None:
        if lease is not None:
            raise ProtocolValidationError("operation does not accept a lease")
    else:
        if lease is None:
            raise ProtocolValidationError("operation requires a lease")
        if authenticated_principal_id is None:
            raise ProtocolValidationError(
                "lease requires an authenticated transport principal"
            )
        expected_lease = (
            lease_scope,
            authenticated_principal_id,
            body["binding_digest"],
            body["session_id"],
            body["generation"],
        )
        actual_lease = (
            lease["scope"],
            lease["holder_id"],
            lease["binding_digest"],
            lease["session_id"],
            lease["generation"],
        )
        if actual_lease != expected_lease:
            raise ProtocolValidationError("lease does not bind exact request scope")
        snapshot_lease = next(
            (
                item
                for item in snapshot["leases"]
                if item["lease_id"] == lease["lease_id"]
            ),
            None,
        )
        if snapshot_lease is None:
            raise ProtocolValidationError("lease is not present in the fresh snapshot")
        if not _same_json(lease, snapshot_lease):
            raise ProtocolValidationError(
                "lease does not exactly match the fresh snapshot"
            )


def _validate_recovery_handle(
    recovery: Mapping[str, Any],
    *,
    body: Mapping[str, Any],
    now: datetime | None,
    executable: bool,
    schema: Mapping[str, Any],
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    expected = (
        body["action_id"],
        OperationIdentity.from_payload(body["operation"]),
        body["arguments_digest"],
        body["binding_digest"],
        body["session_id"],
        body["generation"],
    )
    actual = (
        recovery["correlation"]["action_id"],
        OperationIdentity.from_payload(recovery["operation"]),
        recovery["arguments_digest"],
        recovery["binding_digest"],
        recovery["session_id"],
        recovery["generation"],
    )
    if actual != expected:
        raise ProtocolValidationError(
            "recovery handle does not bind the exact original action"
        )
    if executable and recovery["strategy"] == "unavailable":
        raise ProtocolValidationError("unavailable recovery strategy cannot be executed")
    _require_time_order(
        str(recovery["not_before"]),
        str(recovery["expires_at"]),
        label="recovery handle",
        now=now,
    )
    proof = recovery["authority_proof"]
    if proof["proof_kind"] != "recovery_correlated":
        raise ProtocolValidationError(
            "recovery handle lacks a recovery_correlated authority proof"
        )
    if (
        recovery["strategy"] in {"manager_receipt", "process_observation"}
        and proof["authority"]["authority_class"] != "control_manager"
    ):
        raise ProtocolValidationError(
            "manager-owned recovery requires control-manager authority"
        )
    _validate_proof(
        proof,
        semantics=schema["x-protocol-semantics"],
        binding_digest=str(recovery["binding_digest"]),
        session_id=str(recovery["session_id"]),
        generation=int(recovery["generation"]),
        now=now,
        proof_verifier=proof_verifier,
        authenticated_proof_boundary=authenticated_proof_boundary,
    )
    recovery_subject = {
        key: value for key, value in recovery.items() if key != "authority_proof"
    }
    if proof["subject_digest"] != digest_value(recovery_subject):
        raise ProtocolValidationError(
            "recovery authority proof does not bind the exact handle"
        )

def _validate_recovery_contract(
    recovery: Mapping[str, Any],
    *,
    operation: Mapping[str, Any],
) -> None:
    retry = operation["retry"]
    if recovery["strategy"] != retry["recovery"]:
        raise ProtocolValidationError(
            "recovery strategy does not match the operation contract"
        )
    provider_operation_id = recovery["correlation"]["provider_operation_id"]
    expects_provider_correlation = retry["correlation"] in {
        "provider_operation_id",
        "client_and_provider",
    }
    if (provider_operation_id is not None) != expects_provider_correlation:
        raise ProtocolValidationError(
            "recovery provider correlation does not match the operation contract"
        )


def _response_operation_context(
    body: Mapping[str, Any],
    *,
    request: Mapping[str, Any] | None,
    schema: Mapping[str, Any],
    definition: str,
    label: str,
) -> Mapping[str, Any]:
    if request is None:
        raise ProtocolValidationError(
            f"{label} requires its exact request context"
        )
    validate_schema_instance(request, schema=schema, definition=definition)
    _validate_snapshot_request_identity(request)
    if (
        "arguments" in request
        and request["arguments_digest"] != digest_value(request["arguments"])
    ):
        raise ProtocolValidationError(
            f"{label} request context has a stale arguments digest"
        )
    expected = (
        request["action_id"],
        request["binding_digest"],
        request["session_id"],
        request["generation"],
        OperationIdentity.from_payload(request["operation"]),
        request["arguments_digest"],
    )
    actual = (
        body["action_id"],
        body["binding_digest"],
        body["session_id"],
        body["generation"],
        OperationIdentity.from_payload(body["operation"]),
        body["arguments_digest"],
    )
    if actual != expected:
        raise ProtocolValidationError(
            f"{label} does not correlate to the exact request"
        )
    return _operation_for_request(request)




def _validate_result(
    body: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
    operation: Mapping[str, Any],
) -> None:
    semantics = schema["x-protocol-semantics"]
    result = body["result"]
    state = _validate_typestate(result["state"], semantics)
    status = result["status"]
    if "recovered_at" in body:
        recovered_at = _parse_timestamp(str(body["recovered_at"]))
        if now is not None and recovered_at > now:
            raise ProtocolValidationError("recovery result is not yet valid")
    if status == "outcome_unknown":
        if state.state != "outcome_unknown":
            raise ProtocolValidationError(
                "outcome_unknown result requires outcome_unknown typestate"
            )
        if result["error"]["code"] != "outcome_unknown":
            raise ProtocolValidationError(
                "outcome_unknown result requires outcome_unknown error"
            )
        _validate_recovery_handle(
            result["recovery"],
            body=body,
            now=now,
            executable=False,
            schema=schema,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
        _validate_recovery_contract(result["recovery"], operation=operation)
    elif status == "in_progress":
        if state.state != "mutation_pending":
            raise ProtocolValidationError(
                "in_progress result requires mutation_pending typestate"
            )
        _validate_recovery_handle(
            result["recovery"],
            body=body,
            now=now,
            executable=False,
            schema=schema,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
        _validate_recovery_contract(result["recovery"], operation=operation)
    elif status == "applied":
        receipt = result["receipt"]
        expected = (
            body["action_id"],
            OperationIdentity.from_payload(body["operation"]),
            body["arguments_digest"],
            body["binding_digest"],
            body["session_id"],
            body["generation"],
            state,
        )
        actual = (
            receipt["action_id"],
            OperationIdentity.from_payload(receipt["operation"]),
            receipt["arguments_digest"],
            receipt["binding_digest"],
            receipt["session_id"],
            receipt["generation"],
            SessionTypestate.from_payload(receipt["resulting_state"]),
        )
        if actual != expected:
            raise ProtocolValidationError("receipt does not bind the exact applied result")
        completed_at = _parse_timestamp(str(receipt["completed_at"]))
        if now is not None and completed_at > now:
            raise ProtocolValidationError("receipt completion is not yet valid")
        evidence = receipt["evidence"]
        proof_ids = [str(proof["proof_id"]) for proof in evidence]
        if len(proof_ids) != len(set(proof_ids)):
            raise ProtocolValidationError(
                "receipt evidence contains duplicate proof ids"
            )
        required_proofs = {"mutation_applied"}
        if state.terminal:
            required_proofs.add("terminality_observed")
        actual_proofs = {str(proof["proof_kind"]) for proof in evidence}
        missing_proofs = required_proofs - actual_proofs
        if missing_proofs:
            raise ProtocolValidationError(
                f"applied receipt lacks required proofs: {sorted(missing_proofs)}"
            )
        receipt_subject = {
            key: value for key, value in receipt.items() if key != "evidence"
        }
        receipt_subject_digest = digest_value(receipt_subject)
        for proof in evidence:
            _validate_proof(
                proof,
                semantics=semantics,
                binding_digest=str(body["binding_digest"]),
                session_id=str(body["session_id"]),
                generation=int(body["generation"]),
                now=now,
                proof_verifier=proof_verifier,
                authenticated_proof_boundary=authenticated_proof_boundary,
            )
            if proof["subject_digest"] != receipt_subject_digest:
                raise ProtocolValidationError(
                    f"receipt proof {proof['proof_kind']} does not bind the exact receipt"
                )
    elif status == "rejected":
        if state.state in {"mutation_pending", "outcome_unknown"}:
            raise ProtocolValidationError(
                "rejected result requires a known non-pending typestate"
            )
        if result["error"]["code"] == "outcome_unknown":
            raise ProtocolValidationError(
                "rejected result cannot represent an unknown outcome"
            )


def _validate_recovery_request(
    body: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    validate_snapshot(
        body["snapshot"],
        schema=schema,
        now=now,
        proof_verifier=proof_verifier,
        authenticated_proof_boundary=authenticated_proof_boundary,
    )
    _validate_snapshot_request_identity(body)
    operation = _operation_for_request(body)
    _validate_recovery_handle(
        body["recovery"],
        body=body,
        now=now,
        executable=True,
        schema=schema,
        proof_verifier=proof_verifier,
        authenticated_proof_boundary=authenticated_proof_boundary,
    )
    _validate_recovery_contract(body["recovery"], operation=operation)


def _validate_event(
    event: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    semantics = schema["x-protocol-semantics"]
    observed_at = _parse_timestamp(str(event["observed_at"]))
    if now is not None and observed_at > now:
        raise ProtocolValidationError("protocol event is not yet observable")
    before_payload = event["before"]
    before = (
        None if before_payload is None else _validate_typestate(before_payload, semantics)
    )
    after = _validate_typestate(event["after"], semantics)
    pair = [None if before is None else before.state, after.state]
    allowed = semantics["typestate_transitions"].get(event["event_type"], [])
    if pair not in allowed:
        raise ProtocolValidationError(
            f"event {event['event_type']} has an invalid typestate transition {pair}"
        )
    if before is None:
        if after.state_version != 1:
            raise ProtocolValidationError("initial event must create state version 1")
    elif after.state_version != before.state_version + 1:
        raise ProtocolValidationError("event state version must advance exactly once")
    if event["cursor"]["generation"] != event["generation"]:
        raise ProtocolValidationError("event cursor has stale generation")
    evidence = event["evidence"]
    proof_ids = [str(proof["proof_id"]) for proof in evidence]
    if len(proof_ids) != len(set(proof_ids)):
        raise ProtocolValidationError("event evidence contains duplicate proof ids")
    required_proofs = set(
        map(str, semantics["event_proof_requirements"][event["event_type"]])
    )
    if after.terminal:
        required_proofs.add("terminality_observed")
    actual_proofs = {str(proof["proof_kind"]) for proof in evidence}
    missing_proofs = required_proofs - actual_proofs
    if missing_proofs:
        raise ProtocolValidationError(
            f"event {event['event_type']} lacks required proofs: "
            f"{sorted(missing_proofs)}"
        )
    event_subject = {
        key: value for key, value in event.items() if key != "evidence"
    }
    event_subject_digest = digest_value(event_subject)
    for proof in evidence:
        _validate_proof(
            proof,
            semantics=semantics,
            binding_digest=str(event["binding_digest"]),
            session_id=str(event["session_id"]),
            generation=int(event["generation"]),
            now=observed_at,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
        if proof["subject_digest"] != event_subject_digest:
            raise ProtocolValidationError(
                f"event proof {proof['proof_kind']} does not bind the exact event"
            )


def _validate_credential_extension(
    extension: Mapping[str, Any],
    *,
    snapshot: Mapping[str, Any],
    schema: Mapping[str, Any],
    now: datetime | None,
    proof_verifier: ProofTokenVerifier | None,
    authenticated_proof_boundary: bool,
) -> None:
    payload = extension["payload"]
    validate_schema_instance(
        payload,
        schema=schema,
        definition="credentialRotationPayload",
    )
    if payload["new_epoch"] <= payload["previous_epoch"]:
        raise ProtocolValidationError("credential epoch must advance monotonically")
    proof = payload["broker_proof"]
    subject = {
        key: value for key, value in payload.items() if key != "broker_proof"
    }
    if proof["subject_digest"] != digest_value(subject):
        raise ProtocolValidationError(
            "credential broker proof does not bind the rotation payload"
        )
    _validate_proof(
        proof,
        semantics=schema["x-protocol-semantics"],
        binding_digest=str(snapshot["binding"]["binding_digest"]),
        session_id=str(snapshot["session"]["session_id"]),
        generation=int(snapshot["session"]["generation"]),
        now=now,
        proof_verifier=proof_verifier,
        authenticated_proof_boundary=authenticated_proof_boundary,
    )
    effective = _parse_timestamp(str(payload["effective_at"]))
    issued = _parse_timestamp(str(proof["issued_at"]))
    expires = _parse_timestamp(str(proof["expires_at"]))
    if not issued <= effective < expires:
        raise ProtocolValidationError(
            "credential rotation effective time is outside its broker proof"
        )


def _validate_negotiation_response(
    body: Mapping[str, Any],
    *,
    request: Mapping[str, Any] | None,
    schema: Mapping[str, Any],
) -> None:
    if request is None:
        raise ProtocolValidationError(
            "negotiation response requires its exact request context"
        )
    validate_schema_instance(
        request,
        schema=schema,
        definition="negotiateRequestBody",
    )
    if body["request_id"] != request["request_id"]:
        raise ProtocolValidationError("negotiation response has wrong request identity")
    for version_range in request["supported_versions"]:
        if version_range["min_minor"] > version_range["max_minor"]:
            raise ProtocolValidationError(
                "negotiation version range minimum exceeds maximum"
            )
    overlap = set(request["required_features"]) & set(request["optional_features"])
    if overlap:
        raise ProtocolValidationError(
            "negotiation request has overlapping required and optional features"
        )
    if not body["accepted"]:
        return

    semantics = schema["x-protocol-semantics"]
    current = semantics["current_version"]
    selected = body["selected_version"]
    if selected["major"] != current["major"] or selected["minor"] not in semantics[
        "compatible_minors"
    ]:
        raise ProtocolValidationError(
            "negotiation response selected an unsupported version"
        )
    if not any(
        item["major"] == selected["major"]
        and item["min_minor"] <= selected["minor"] <= item["max_minor"]
        for item in request["supported_versions"]
    ):
        raise ProtocolValidationError(
            "negotiation response selected a version outside the request"
        )
    core = set(map(str, semantics["core_features"]))
    if set(map(str, body["enabled_features"])) != core:
        raise ProtocolValidationError(
            "negotiation response did not enable the exact core feature set"
        )
    if body["transport_profile"] not in request["transport_profiles"]:
        raise ProtocolValidationError(
            "negotiation response selected a transport not offered by the requester"
        )
    enabled_extensions = set(map(str, body["enabled_extensions"]))
    if not enabled_extensions <= set(map(str, request["supported_extensions"])):
        raise ProtocolValidationError(
            "negotiation response enabled an extension not offered by the requester"
        )
    if not enabled_extensions <= set(map(str, semantics["known_extensions"])):
        raise ProtocolValidationError(
            "negotiation response enabled an unknown extension"
        )


def validate_message(
    payload: Mapping[str, Any],
    *,
    schema: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    enabled_extensions: frozenset[str] = frozenset(),
    negotiation_context_id: str | None = None,
    authenticated_principal_id: str | None = None,
    authenticated_transport: bool = False,
    authenticated_proof_boundary: bool = False,
    signature_verifier: SignatureVerifier | None = None,
    proof_verifier: ProofTokenVerifier | None = None,
    negotiation_request: Mapping[str, Any] | None = None,
    execution_request: Mapping[str, Any] | None = None,
    recovery_request: Mapping[str, Any] | None = None,
) -> ValidatedMessage:
    authority = dict(schema) if schema is not None else load_schema()
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ProtocolValidationError("validation time must be timezone-aware")
    now = now.astimezone(timezone.utc)
    _assert_restricted_json(payload)
    validate_schema_instance(payload, schema=authority)
    if _parse_timestamp(str(payload["sent_at"])) > now:
        raise ProtocolValidationError("protocol message is not yet valid")
    semantics = authority["x-protocol-semantics"]
    current = semantics["current_version"]
    version_payload = payload["protocol_version"]
    version = ProtocolVersion(
        major=int(version_payload["major"]), minor=int(version_payload["minor"])
    )
    if version.major != current["major"] or version.minor not in semantics[
        "compatible_minors"
    ]:
        raise ProtocolValidationError(
            f"unsupported protocol version {version.major}.{version.minor}"
        )

    unsigned = {key: value for key, value in payload.items() if key != "integrity"}
    integrity = payload["integrity"]
    if integrity["payload_digest"] != digest_value(unsigned):
        raise ProtocolValidationError("protocol message integrity digest is stale")
    signature = integrity["signature"]
    if signature is None:
        if not authenticated_transport:
            raise ProtocolValidationError(
                "unsigned protocol message requires an authenticated transport"
            )
    else:
        if signature_verifier is None:
            raise ProtocolValidationError(
                "signed protocol message requires a configured signature verifier"
            )
        if not signature_verifier(canonical_json_bytes(unsigned), signature):
            raise ProtocolValidationError("protocol message signature is invalid")

    kind = str(payload["kind"])
    body = payload["body"]
    message_context = payload["negotiation_context_id"]
    post_negotiation_kinds = {
        "snapshot.publish",
        "execute.request",
        "execute.response",
        "recover.request",
        "recover.response",
        "event.publish",
    }
    if kind in post_negotiation_kinds:
        if negotiation_context_id is None:
            raise ProtocolValidationError(
                "post-negotiation message requires its authenticated negotiation context"
            )
        if message_context != negotiation_context_id:
            raise ProtocolValidationError(
                "protocol message has wrong negotiation context"
            )
    snapshot_context = (
        body["snapshot"]
        if kind in {"snapshot.publish", "execute.request", "recover.request"}
        else None
    )
    extension_ids: set[str] = set()
    known_extensions = set(semantics["known_extensions"])
    for extension in payload["extensions"]:
        extension_id = str(extension["extension_id"])
        if extension_id in extension_ids:
            raise ProtocolValidationError(f"duplicate extension: {extension_id}")
        extension_ids.add(extension_id)
        if extension_id not in known_extensions:
            if extension["critical"]:
                raise ProtocolValidationError(
                    f"unknown critical extension: {extension_id}"
                )
            continue
        if extension_id not in enabled_extensions:
            if extension["critical"]:
                raise ProtocolValidationError(
                    f"critical extension was not negotiated: {extension_id}"
                )
            continue
        if extension_id == CREDENTIAL_ROTATION_EXTENSION:
            if snapshot_context is None:
                raise ProtocolValidationError(
                    "credential rotation extension requires a fresh snapshot"
                )
            _validate_credential_extension(
                extension,
                snapshot=snapshot_context,
                schema=authority,
                now=now,
                proof_verifier=proof_verifier,
                authenticated_proof_boundary=authenticated_proof_boundary,
            )
    if kind == "negotiate.request":
        for version_range in body["supported_versions"]:
            if version_range["min_minor"] > version_range["max_minor"]:
                raise ProtocolValidationError(
                    "negotiation version range minimum exceeds maximum"
                )
        overlap = set(body["required_features"]) & set(body["optional_features"])
        if overlap:
            raise ProtocolValidationError(
                f"negotiation features cannot be both required and optional: {sorted(overlap)}"
            )
    elif kind == "negotiate.response":
        _validate_negotiation_response(
            body,
            request=negotiation_request,
            schema=authority,
        )
    elif kind == "snapshot.publish":
        validate_snapshot(
            body["snapshot"],
            schema=authority,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
    elif kind == "execute.request":
        _validate_execute_request(
            body,
            schema=authority,
            now=now,
            authenticated_principal_id=authenticated_principal_id,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
    elif kind == "execute.response":
        operation = _response_operation_context(
            body,
            request=execution_request,
            schema=authority,
            definition="executeRequestBody",
            label="execute response",
        )
        _validate_result(
            body,
            schema=authority,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
            operation=operation,
        )
    elif kind == "recover.request":
        _validate_recovery_request(
            body,
            schema=authority,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
    elif kind == "recover.response":
        operation = _response_operation_context(
            body,
            request=recovery_request,
            schema=authority,
            definition="recoverRequestBody",
            label="recover response",
        )
        _validate_result(
            body,
            schema=authority,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
            operation=operation,
        )
    elif kind == "event.publish":
        _validate_event(
            body["event"],
            schema=authority,
            now=now,
            proof_verifier=proof_verifier,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )

    return ValidatedMessage(
        kind=kind,
        version=version,
        message_id=str(payload["message_id"]),
        negotiation_context_id=(
            None
            if payload["negotiation_context_id"] is None
            else str(payload["negotiation_context_id"])
        ),
        payload=deepcopy(dict(payload)),
    )


def negotiate(
    request_body: Mapping[str, Any],
    *,
    schema: Mapping[str, Any] | None = None,
    negotiation_context_id: str | None = None,
    supported_transport_profiles: Sequence[str] | None = None,
    supported_extensions: frozenset[str] | None = None,
) -> dict[str, Any]:
    authority = dict(schema) if schema is not None else load_schema()
    validate_schema_instance(
        request_body,
        schema=authority,
        definition="negotiateRequestBody",
    )
    semantics = authority["x-protocol-semantics"]
    implemented_transports = tuple(
        map(str, semantics.get("transport_profiles", {}))
    )
    transports = (
        implemented_transports
        if supported_transport_profiles is None
        else tuple(
            profile
            for profile in map(str, supported_transport_profiles)
            if profile in implemented_transports
        )
    )
    known_extensions = set(map(str, semantics["known_extensions"]))
    extensions = (
        known_extensions
        if supported_extensions is None
        else known_extensions & set(map(str, supported_extensions))
    )
    for version_range in request_body["supported_versions"]:
        if version_range["min_minor"] > version_range["max_minor"]:
            raise ProtocolValidationError(
                "negotiation version range minimum exceeds maximum"
            )
    overlap = set(request_body["required_features"]) & set(
        request_body["optional_features"]
    )
    if overlap:
        raise ProtocolValidationError(
            "negotiation features cannot be both required and optional"
        )
    current = semantics["current_version"]
    compatible = sorted(map(int, semantics["compatible_minors"]), reverse=True)
    selected_minor = next(
        (
            minor
            for minor in compatible
            if any(
                item["major"] == current["major"]
                and item["min_minor"] <= minor <= item["max_minor"]
                for item in request_body["supported_versions"]
            )
        ),
        None,
    )
    required = set(map(str, request_body["required_features"]))
    core = set(map(str, semantics["core_features"]))
    missing = sorted(required - core)
    transport = next(
        (
            item
            for item in request_body["transport_profiles"]
            if item in transports
        ),
        None,
    )
    if selected_minor is None or missing or transport is None:
        code = (
            "unsupported_version"
            if selected_minor is None
            else "unsupported_feature" if missing else "unsupported_transport"
        )
        message = (
            "no compatible major/minor version"
            if selected_minor is None
            else (
                f"unsupported required features: {missing}"
                if missing
                else "no compatible transport profile"
            )
        )
        return {
            "request_id": request_body["request_id"],
            "accepted": False,
            "error": {
                "class": "protocol",
                "code": code,
                "message": message,
                "retryable": False,
            },
        }
    if negotiation_context_id is None:
        raise ProtocolValidationError(
            "accepted negotiation requires a negotiation context id"
        )
    validate_schema_instance(
        negotiation_context_id,
        schema=authority,
        definition="negotiationContextId",
    )
    requested_extensions = set(map(str, request_body["supported_extensions"]))
    return {
        "request_id": request_body["request_id"],
        "accepted": True,
        "selected_version": {"major": current["major"], "minor": selected_minor},
        "enabled_features": sorted(core),
        "transport_profile": transport,
        "enabled_extensions": sorted(requested_extensions & extensions),
    }


def fold_event_stream(
    messages: Sequence[Mapping[str, Any]],
    *,
    schema: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    negotiation_context_id: str | None = None,
    proof_verifier: ProofTokenVerifier | None = None,
    authenticated_transport: bool = False,
    authenticated_proof_boundary: bool = False,
) -> SessionTypestate:
    if not messages:
        raise ProtocolValidationError("event stream must not be empty")
    authority = dict(schema) if schema is not None else load_schema()
    now = now or datetime.now(timezone.utc)
    prior_event: Mapping[str, Any] | None = None
    prior_state: SessionTypestate | None = None
    binding_digest: str | None = None
    session_id: str | None = None
    generation: int | None = None
    stream_id: str | None = None
    prior_sequence: int | None = None
    terminal = False
    for payload in messages:
        validated = validate_message(
            payload,
            schema=authority,
            now=now,
            negotiation_context_id=negotiation_context_id,
            proof_verifier=proof_verifier,
            authenticated_transport=authenticated_transport,
            authenticated_proof_boundary=authenticated_proof_boundary,
        )
        if validated.kind != "event.publish":
            raise ProtocolValidationError("event stream contains a non-event message")
        event = payload["body"]["event"]
        cursor = event["cursor"]
        identity = (
            event["binding_digest"],
            event["session_id"],
            event["generation"],
            cursor["stream_id"],
        )
        if prior_event is None:
            if cursor["sequence"] != 0 or cursor["previous_event_digest"] is not None:
                raise ProtocolValidationError("event stream must start at cursor zero")
            binding_digest, session_id, generation, stream_id = identity
        else:
            if identity != (binding_digest, session_id, generation, stream_id):
                raise ProtocolValidationError("event stream identity changed")
            if cursor["sequence"] != prior_sequence + 1:
                raise ProtocolValidationError("event cursor gap")
            if cursor["previous_event_digest"] != digest_value(prior_event):
                raise ProtocolValidationError("event cursor predecessor digest is stale")
            before = SessionTypestate.from_payload(event["before"])
            if before != prior_state:
                raise ProtocolValidationError("event stream typestate does not fold")
            if terminal:
                raise ProtocolValidationError("event follows terminal session state")
        prior_event = event
        prior_state = SessionTypestate.from_payload(event["after"])
        prior_sequence = int(cursor["sequence"])
        terminal = prior_state.terminal
    if prior_state is None:
        raise ProtocolValidationError("event stream produced no typestate")
    return prior_state
