"""Strictly typed durable session tombstone ledger and safe transcript trash/removal.

Pure Python 3.12 stdlib module extracted from pairlingd.py. Collapses duplicated
rollback/restore logic in pending session deletion while preserving atomic
inode-identity verification and crash-safe recovery.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import state_sidecars as _state_sidecars


class SessionTombstoneStoreError(RuntimeError):
    """Raised when the durable session removal ledger cannot be read or restored."""


def _text(value: object) -> str:
    return str(value).strip() if value else ""


def _int_or_zero(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float, str)):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def _float_or_zero(value: object) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float, str)):
        try:
            return float(value)
        except ValueError:
            return 0.0
    return 0.0


def session_tombstone_key(provider: str, native_id: str) -> str:
    """Build normalized provider:native_id key for the tombstone ledger."""
    return f"{_text(provider).lower()}:{_text(native_id)}"


def read_session_tombstones_unlocked(path: Path) -> dict[str, object]:  # allow-wire-dict
    """Read and validate the JSON tombstone file; caller holds the tombstone lock."""
    cached_items = _state_sidecars.get_cached_tombstones(path)
    if cached_items is not None:
        return {"schema_version": 1, "items": cached_items}
    try:
        parsed = cast(object, json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return {"schema_version": 1, "items": {}}
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SessionTombstoneStoreError(
            f"cannot read durable session removals: {type(error).__name__}"
        ) from error
    if not isinstance(parsed, dict):
        raise SessionTombstoneStoreError("durable session removals are not a JSON object")
    payload = cast(dict[str, object], parsed)
    raw_items = payload.get("items")
    if not isinstance(raw_items, dict):
        raise SessionTombstoneStoreError("durable session removals have no items object")
    items = cast(dict[object, object], raw_items)
    if any(not isinstance(k, str) or not isinstance(v, dict) for k, v in items.items()):
        raise SessionTombstoneStoreError("durable session removals contain an invalid receipt")
    normalized = {str(k): dict(cast(dict[str, object], v)) for k, v in items.items()}
    _state_sidecars.put_cached_tombstones(path, normalized)
    return {"schema_version": 1, "items": normalized}


def write_session_tombstones_unlocked(path: Path, payload: Mapping[str, object]) -> None:
    """Atomically write and fsync the tombstone ledger with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(dict(payload), handle, indent=2, sort_keys=True)
            _ = handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            dir_fd = None
        if dir_fd is not None:
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        with suppress(OSError):
            tmp.unlink(missing_ok=True)
        _state_sidecars.invalidate_cached_tombstones(path)


def _row_is_live_registry_row(row: Mapping[str, object]) -> bool:
    return (
        "closed_at" in row
        and row.get("closed_at") is None
        and not row.get("virtual_transcript_record")
    )


def filter_tombstoned_session_rows(
    rows: Sequence[Mapping[str, object]],
    *,
    read_keys: Callable[[], set[str]],
    row_identity: Callable[[Mapping[str, object]], tuple[str, str]],
) -> list[Mapping[str, object]]:
    """Filter out tombstoned session rows while preserving live registry rows."""
    try:
        tombstones = read_keys()
    except SessionTombstoneStoreError:
        return [row for row in rows if _row_is_live_registry_row(row)]
    if not tombstones:
        return list(rows)
    return [
        row
        for row in rows
        if session_tombstone_key(*row_identity(row)) not in tombstones
        or _row_is_live_registry_row(row)
    ]


def session_removal_error(  # allow-wire-dict
    code: str, message: str, status: int, **details: object,
) -> dict[str, object]:
    """Construct standard removal-endpoint error payload."""
    error: dict[str, object] = {"code": code, "message": message}
    error.update(details)
    return {"ok": False, "status": status, "error": error}


def pending_delete_error(  # allow-wire-dict
    code: str, message: str, status: int, *, session_id: str, receipt: Mapping[str, object],
) -> dict[str, object]:
    """Construct recovery-pending error payload for an incomplete transcript delete."""
    return session_removal_error(
        code, message, status, session_id=session_id, recovery_pending=True,
        trash_name=receipt.get("planned_trash_name"), operation_id=receipt.get("operation_id"),
    )


def session_registry_identity(record: Mapping[str, object] | None) -> dict[str, object] | None:  # allow-wire-dict
    """Snapshot immutable registry identity fields used to detect concurrent mutation."""
    if not isinstance(record, Mapping):
        return None
    metadata = str(record.get("metadata_json") or "")
    closed_raw = record.get("closed_at")
    return {
        "provider": str(record.get("provider") or ""),
        "native_id": str(record.get("native_id") or record.get("id") or ""),
        "pid": _int_or_zero(record.get("pid") or record.get("claude_pid")),
        "terminal_tty": str(record.get("terminal_tty") or ""),
        "closed_at": _float_or_zero(closed_raw) if closed_raw is not None else None,
        "last_heartbeat": _float_or_zero(record.get("last_heartbeat")),
        "claude_uuid": str(record.get("claude_uuid") or ""),
        "metadata_sha256": hashlib.sha256(metadata.encode("utf-8")).hexdigest(),
        "virtual": bool(record.get("virtual_transcript_record")),
    }


def session_file_identity(path: Path) -> dict[str, int]:  # allow-wire-dict
    """Capture inode/size/mtime fingerprint of a transcript file."""
    st = path.stat()
    return {
        "dev": int(st.st_dev), "ino": int(st.st_ino),
        "size": int(st.st_size), "mtime_ns": int(st.st_mtime_ns),
    }


def session_file_identity_matches(path: Path, expected: Mapping[str, object]) -> bool:
    """Return True if path currently matches all four file identity fields."""
    try:
        current = session_file_identity(path)
    except OSError:
        return False
    return all(current.get(key) == expected.get(key) for key in ("dev", "ino", "size", "mtime_ns"))


def planned_trash_destination(home: Path, path: Path, provider: str) -> Path:
    """Validate ~/.Trash (rejecting symlinks) and reserve a unique destination path."""
    trash = home / ".Trash"
    if trash.is_symlink():
        raise OSError("Trash directory is a symlink")
    trash.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not trash.is_dir():
        raise OSError("Trash directory is unavailable")
    return trash / f"Pairling-{provider}-{path.stem}-{secrets.token_hex(8)}{path.suffix}"


def trash_destination_from_receipt(home: Path, name: str) -> Path:
    """Resolve a previously planned Trash filename safely under ~/.Trash."""
    if not name or Path(name).name != name or len(name) > 300:
        raise OSError("invalid planned Trash name")
    trash = home / ".Trash"
    if trash.is_symlink() or not trash.is_dir():
        raise OSError("Trash directory is unavailable")
    return trash / name


def trash_transcript(path: Path, destination: Path, expected_identity: Mapping[str, object]) -> Path:
    """Atomically move an identity-verified transcript into Trash, restoring on mid-move drift."""
    if destination.exists():
        if destination.stat().st_size == 0 and path.exists():
            destination.unlink()
        else:
            raise FileExistsError("planned Trash destination already exists")
    if not session_file_identity_matches(path, expected_identity):
        raise OSError("transcript identity changed before move")

    placeholder_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(placeholder_fd)
    try:
        os.replace(path, destination)
    except Exception:
        with suppress(OSError):
            destination.unlink(missing_ok=True)
        raise
    if not session_file_identity_matches(destination, expected_identity):
        if path.exists():
            raise OSError("transcript identity changed during move; source path was recreated")
        try:
            os.replace(destination, path)
        except OSError as error:
            raise OSError("transcript identity changed during move and restore failed") from error
        raise OSError("transcript identity changed during move; source restored")
    return destination


def rollback_transcript_move(
    source: Path, destination: Path, expected_identity: Mapping[str, object],
) -> bool:
    """Move an identity-verified file back from Trash to source."""
    if source.exists() or not session_file_identity_matches(destination, expected_identity):
        return False
    try:
        os.replace(destination, source)
    except OSError:
        return False
    return session_file_identity_matches(source, expected_identity)


def restore_unverified_transcript_move(source: Path, destination: Path) -> bool:
    """Restore a moved inode that changed after the initial post-move verification."""
    if source.exists() or not destination.exists():
        return False
    try:
        os.replace(destination, source)
    except OSError:
        return False
    return source.exists() and not destination.exists()


@dataclass(frozen=True, slots=True)
class SessionDeleteDeps:
    """Explicit runtime callbacks injected into crash-safe pending delete completion."""

    home: Path
    qualified_session_id: Callable[[str, str], str]
    trash_destination_from_receipt: Callable[[str], Path]
    mutation_record: Callable[[str, str], Mapping[str, object] | None]
    record_is_active: Callable[[str, str, Mapping[str, object]], bool]
    remove_from_ingestor: Callable[[str], None]
    trash_transcript: Callable[[Path, Path, Mapping[str, object]], Path]
    rollback_tombstone: Callable[[str, str, str], bool]
    read_tombstone: Callable[[str, str], Mapping[str, object] | None]
    delete_registry_if_unchanged: Callable[[str, str, Mapping[str, object] | None], bool]
    purge_event_state: Callable[[str], Mapping[str, object]]
    record_tombstone: Callable[[str, str, str, Mapping[str, object] | None], Mapping[str, object]]
    invalidate_caches: Callable[[], None]
    publish_removed: Callable[[str, str, str], None]
    clock: Callable[[], float]


def _try_rollback_receipt(
    deps: SessionDeleteDeps, provider: str, native_id: str, operation_id: str,
    *, accept_absent: bool = True,
) -> bool:
    try:
        rolled = deps.rollback_tombstone(provider, native_id, operation_id)
        if not rolled and accept_absent:
            rolled = deps.read_tombstone(provider, native_id) is None
        return rolled
    except (OSError, SessionTombstoneStoreError):
        return False


def complete_pending_session_delete(  # allow-wire-dict
    deps: SessionDeleteDeps, provider: str, native_id: str, receipt: Mapping[str, object],
) -> dict[str, object]:
    """Execute or recover a two-phase transcript move-to-Trash + registry delete."""
    session_id = deps.qualified_session_id(provider, native_id)
    operation_id = str(receipt.get("operation_id") or "")
    source_path = str(receipt.get("source_path") or "")
    raw_file = receipt.get("source_identity")
    raw_reg = receipt.get("registry_identity")
    planned_name = str(receipt.get("planned_trash_name") or "")
    if (
        not operation_id or not source_path or not isinstance(raw_file, Mapping)
        or not isinstance(raw_reg, Mapping)
    ):
        return pending_delete_error(
            "delete_receipt_invalid", "The pending transcript deletion receipt is incomplete.", 500,
            session_id=session_id, receipt=receipt,
        )
    expected_file = cast(Mapping[str, object], raw_file)
    expected_reg = cast(Mapping[str, object], raw_reg)
    source = Path(source_path)
    try:
        destination = deps.trash_destination_from_receipt(planned_name)
    except OSError:
        return pending_delete_error(
            "delete_receipt_invalid",
            "The pending transcript deletion has an invalid Trash destination.", 500,
            session_id=session_id, receipt=receipt,
        )

    source_matches = session_file_identity_matches(source, expected_file)
    dest_matches = session_file_identity_matches(destination, expected_file)
    if source.exists() and dest_matches:
        return pending_delete_error(
            "delete_recovery_conflict",
            "Both the source transcript and its moved copy exist. Pairling refused to overwrite either file.",
            409, session_id=session_id, receipt=receipt,
        )

    record = deps.mutation_record(provider, native_id)
    if not dest_matches:
        if not source_matches:
            if source.exists() and not destination.exists():
                _ = _try_rollback_receipt(deps, provider, native_id, operation_id, accept_absent=False)
                return session_removal_error(
                    "transcript_identity_changed",
                    "The transcript changed while Pairling was preparing deletion.", 409,
                    session_id=session_id,
                )
            return pending_delete_error(
                "delete_recovery_missing_file",
                "Pairling cannot find either the original transcript or the planned Trash copy.",
                500, session_id=session_id, receipt=receipt,
            )
        if (
            record is None or session_registry_identity(record) != dict(expected_reg)
            or deps.record_is_active(provider, native_id, record)
        ):
            _ = _try_rollback_receipt(deps, provider, native_id, operation_id, accept_absent=False)
            return session_removal_error(
                "session_changed_during_delete",
                "The session changed or became active before its transcript moved.", 409,
                session_id=session_id,
            )
        deps.remove_from_ingestor(session_id)
        try:
            destination = deps.trash_transcript(source, destination, expected_file)
        except OSError as error:
            source_restored = source.exists() and not destination.exists()
            rolled = (
                _try_rollback_receipt(deps, provider, native_id, operation_id, accept_absent=False)
                if source_restored
                else False
            )
            if source_restored and rolled:
                changed = not session_file_identity_matches(source, expected_file)
                return session_removal_error(
                    "transcript_identity_changed" if changed else "transcript_move_failed",
                    (
                        "The transcript changed while Pairling was preparing deletion."
                        if changed
                        else f"Pairling could not move the transcript to Trash: {str(error)[:160]}"
                    ),
                    409 if changed else 500, session_id=session_id,
                )
            return pending_delete_error(
                "transcript_move_failed",
                f"Pairling could not move the transcript to Trash: {str(error)[:160]}", 500,
                session_id=session_id, receipt=receipt,
            )
        if not session_file_identity_matches(destination, expected_file):
            restored = restore_unverified_transcript_move(source, destination)
            if restored and _try_rollback_receipt(deps, provider, native_id, operation_id):
                return session_removal_error(
                    "transcript_identity_changed",
                    "The transcript changed while Pairling was moving it. Pairling restored the file and stopped deletion.",
                    409, session_id=session_id,
                )
            return pending_delete_error(
                "transcript_move_unverified",
                "The moved transcript changed and Pairling could not restore it automatically.",
                500, session_id=session_id, receipt=receipt,
            )

    current_record = deps.mutation_record(provider, native_id)
    if current_record is not None:
        if (
            deps.record_is_active(provider, native_id, current_record)
            or session_registry_identity(current_record) != dict(expected_reg)
        ):
            rolled_back = rollback_transcript_move(source, destination, expected_file)
            if rolled_back and _try_rollback_receipt(deps, provider, native_id, operation_id):
                return session_removal_error(
                    "session_changed_during_delete",
                    "The session changed while its transcript was moving. Pairling restored the transcript and refused registry deletion.",
                    409, session_id=session_id,
                )
            return pending_delete_error(
                "session_changed_during_delete",
                "The session changed while its transcript was moving. Pairling refused registry deletion.",
                409, session_id=session_id, receipt=receipt,
            )
        if not deps.delete_registry_if_unchanged(provider, native_id, expected_reg):
            rolled_back = rollback_transcript_move(source, destination, expected_file)
            if rolled_back and _try_rollback_receipt(deps, provider, native_id, operation_id):
                return session_removal_error(
                    "registry_identity_changed",
                    "The session registry changed before deletion could finish. Pairling restored the transcript.",
                    409, session_id=session_id,
                )
            return pending_delete_error(
                "registry_identity_changed",
                "The session registry changed before deletion could finish.", 409,
                session_id=session_id, receipt=receipt,
            )

    try:
        purged = deps.purge_event_state(session_id)
    except Exception as error:  # noqa: BLE001 - event log purge error returns recovery-pending 500
        return pending_delete_error(
            "event_log_purge_failed",
            f"The transcript moved, but Pairling could not purge its event log: {str(error)[:160]}",
            500, session_id=session_id, receipt=receipt,
        )
    events_purged = _int_or_zero(purged.get("events"))
    try:
        _ = deps.record_tombstone(
            provider, native_id, "transcript_deleted",
            {
                "operation_id": operation_id, "transcript_deleted_at": deps.clock(),
                "trash_name": destination.name, "planned_trash_name": destination.name,
                "event_rows_purged": events_purged,
                "event_cursor_purged": bool(purged.get("cursors")), "rollback_receipt": None,
            },
        )
    except (OSError, SessionTombstoneStoreError):
        return pending_delete_error(
            "tombstone_write_failed_after_move",
            "The transcript moved to Trash, but Pairling could not save the final receipt.", 500,
            session_id=session_id, receipt=receipt,
        )

    deps.invalidate_caches()
    deps.publish_removed(provider, native_id, "moved_to_trash")
    return {
        "ok": True, "status": 200, "session_id": session_id, "provider": provider,
        "native_id": native_id, "removed": True, "transcript": "moved_to_trash",
        "trash_name": destination.name, "event_rows_purged": events_purged,
    }


def make_removed_ok_response(  # allow-wire-dict
    *, session_id: str, provider: str, native_id: str, transcript: str,
    trash_name: object = None, idempotent: bool = False,
) -> dict[str, object]:
    """Build standard 200 OK response payload for session removal/tombstoning."""
    resp: dict[str, object] = {
        "ok": True, "status": 200, "session_id": session_id, "provider": provider,
        "native_id": native_id, "removed": True, "transcript": transcript,
    }
    if idempotent:
        resp["trash_name"] = trash_name
        resp["idempotent"] = True
    return resp
