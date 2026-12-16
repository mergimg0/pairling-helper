"""WAL SQLite sidecar state stores and stat-cached tombstone reader.

Replaces per-write os.fsync() JSON side-files (races.json and
first-prompt-deliveries/*.json) with WAL SQLite tables while transparently
migrating any legacy JSON records on first access. Also caches parsed
tombstones.json keyed by (path, mtime_ns, size) so catalog projections avoid
re-reading and re-parsing disk on every session row.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import TYPE_CHECKING, Final, cast

from daemon_infra import ThreadLocalSqlite, fast_clone_json

if TYPE_CHECKING:
    from pathlib import Path

LEGACY_RACES_MIGRATED_SUFFIX: Final[str] = ".migrated"
LEGACY_DELIVERIES_BACKUP_DIRNAME: Final[str] = "legacy-backup"
_RACES_MIGRATION_KEY: Final[str] = "migration:legacy_races_json_v1"
_DELIVERIES_MIGRATION_KEY: Final[str] = "migration:legacy_first_prompt_deliveries_v1"
_UPSERT_RACE_SQL: Final[str] = (
    "INSERT INTO session_races(race_id, payload_json, updated_at) VALUES (?, ?, ?) "
    "ON CONFLICT(race_id) DO UPDATE SET payload_json = excluded.payload_json, updated_at = excluded.updated_at"
)


class SidecarStoreError(RuntimeError):
    """Typed storage error raised when WAL SQLite sidecar state cannot be read or written."""


def _bootstrap_sidecar_schema(conn: sqlite3.Connection) -> None:
    _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_meta ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL)"
    )
    _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS session_races ("
        "race_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at REAL NOT NULL)"
    )
    _ = conn.execute(
        "CREATE TABLE IF NOT EXISTS first_prompt_deliveries ("
        "provider TEXT NOT NULL, native_id TEXT NOT NULL, state TEXT NOT NULL, "
        "payload_json TEXT NOT NULL, updated_at REAL NOT NULL, PRIMARY KEY (provider, native_id))"
    )
    _ = conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_fpd_state ON first_prompt_deliveries(state, updated_at)"
    )


_SIDECAR_POOL: Final[ThreadLocalSqlite] = ThreadLocalSqlite(
    _bootstrap_sidecar_schema, timeout_seconds=3.0, busy_timeout_ms=3000, ensure_parent=True,
)
_migrated_lock: Final[threading.Lock] = threading.Lock()
_migrated_races: Final[set[str]] = set()
_migrated_deliveries: Final[set[str]] = set()
_tombstone_cache_lock: Final[threading.Lock] = threading.Lock()
_tombstone_cache: Final[dict[str, tuple[int, int, dict[str, dict[str, object]]]]] = {}


def _races_db_path(legacy_json_path: Path) -> Path:
    return legacy_json_path.parent / f"{legacy_json_path.stem}-state.sqlite"


def _deliveries_db_path(delivery_dir: Path) -> Path:
    return delivery_dir / "deliveries.sqlite"


def _begin_immediate(conn: sqlite3.Connection) -> None:
    if not conn.in_transaction:
        _ = conn.execute("BEGIN IMMEDIATE")


def _has_migration_sentinel(conn: sqlite3.Connection, migration_key: str) -> bool:
    row = cast(
        "object",
        conn.execute("SELECT 1 FROM schema_meta WHERE key = ? LIMIT 1", (migration_key,)).fetchone(),
    )
    return row is not None


def _record_migration_sentinel(
    conn: sqlite3.Connection, migration_key: str, value: str, now: float,
) -> None:
    _ = conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value, updated_at) VALUES (?, ?, ?)",
        (migration_key, value, now),
    )


def ensure_races_store_parent(legacy_json_path: Path) -> Path:
    """Ensure the parent directory for the WAL SQLite race store exists."""
    db_path = _races_db_path(legacy_json_path)
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SidecarStoreError(f"failed to create race store directory {db_path.parent}: {exc}") from exc
    return db_path


def _retire_legacy_races_file(legacy_json_path: Path) -> None:
    migrated_path = legacy_json_path.with_name(f"{legacy_json_path.name}{LEGACY_RACES_MIGRATED_SUFFIX}")
    with suppress(OSError):
        os.replace(legacy_json_path, migrated_path)


def _migrate_legacy_races_if_needed(
    legacy_json_path: Path, db_path: Path, *, raise_on_error: bool = True,
) -> None:
    key = str(db_path)
    with _migrated_lock:
        if key in _migrated_races:
            return
    if not legacy_json_path.is_file():
        if db_path.exists():
            with _migrated_lock:
                _migrated_races.add(key)
        return
    try:
        if db_path.exists():
            with _SIDECAR_POOL.connection(str(db_path), auto_commit=False) as conn:
                if _has_migration_sentinel(conn, _RACES_MIGRATION_KEY):
                    _retire_legacy_races_file(legacy_json_path)
                    with _migrated_lock:
                        _migrated_races.add(key)
                    return
    except (OSError, sqlite3.Error) as exc:
        if raise_on_error:
            msg = f"failed to inspect race migration sentinel: {exc}"
            raise SidecarStoreError(msg) from exc
        return
    try:
        raw_text = legacy_json_path.read_text(encoding="utf-8")
    except OSError as exc:
        if raise_on_error:
            msg = f"failed to read legacy races.json: {exc}"
            raise SidecarStoreError(msg) from exc
        return
    try:
        raw_obj = cast("object", json.loads(raw_text))
    except ValueError:
        return
    rows: list[tuple[str, str, float]] = []
    now = time.time()
    if isinstance(raw_obj, dict):
        races_obj = cast("dict[str, object]", raw_obj).get("races")
        if isinstance(races_obj, dict):
            rows = [
                (rid, json.dumps(rec, sort_keys=True), now)
                for rid, rec in cast("dict[str, object]", races_obj).items()
                if isinstance(rec, dict)
            ]
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            if not _has_migration_sentinel(conn, _RACES_MIGRATION_KEY):
                if rows:
                    _ = conn.executemany(
                        "INSERT OR IGNORE INTO session_races(race_id, payload_json, updated_at) "
                        "VALUES (?, ?, ?)",
                        rows,
                    )
                _record_migration_sentinel(conn, _RACES_MIGRATION_KEY, f"migrated:{len(rows)}", now)
    except (OSError, sqlite3.Error) as exc:
        if raise_on_error:
            msg = f"failed to migrate legacy races.json: {exc}"
            raise SidecarStoreError(msg) from exc
        return
    _retire_legacy_races_file(legacy_json_path)
    with _migrated_lock:
        _migrated_races.add(key)


def read_race(
    legacy_json_path: Path, race_id: str, *, raise_on_error: bool = True,
) -> dict[str, object] | None:  # allow-wire-dict
    """Read one race record by ID from WAL SQLite (propagating storage errors by default)."""
    clean_id = str(race_id or "").strip()
    if not clean_id:
        return None
    db_path = _races_db_path(legacy_json_path)
    if not db_path.exists() and not legacy_json_path.is_file():
        return None
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=raise_on_error)
    if not db_path.exists():
        return None
    try:
        with _SIDECAR_POOL.connection(str(db_path), auto_commit=False) as conn:
            row = cast(
                "tuple[str] | None",
                conn.execute(
                    "SELECT payload_json FROM session_races WHERE race_id = ?",
                    (clean_id,),
                ).fetchone(),
            )
    except (OSError, sqlite3.Error) as exc:
        if raise_on_error:
            msg = f"failed to read race {clean_id}: {exc}"
            raise SidecarStoreError(msg) from exc
        return None
    if row is None:
        return None
    try:
        decoded = cast("object", json.loads(row[0]))
    except ValueError:
        return None
    return cast("dict[str, object]", decoded) if isinstance(decoded, dict) else None


def upsert_race(legacy_json_path: Path, race_id: str, payload: Mapping[str, object]) -> None:
    """Atomically insert or update a single race row under BEGIN IMMEDIATE."""
    clean_id = str(race_id or "").strip()
    if not clean_id:
        raise ValueError("race_id is required")
    db_path = ensure_races_store_parent(legacy_json_path)
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=True)
    encoded, now = json.dumps(dict(payload), sort_keys=True), time.time()
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            _ = conn.execute(_UPSERT_RACE_SQL, (clean_id, encoded, now))
    except (OSError, sqlite3.Error) as exc:
        raise SidecarStoreError(f"failed to upsert race {clean_id}: {exc}") from exc


def update_race(
    legacy_json_path: Path,
    race_id: str,
    updater: Callable[[dict[str, object]], Mapping[str, object] | None],  # allow-wire-dict
) -> dict[str, object] | None:  # allow-wire-dict
    """Atomically read-modify-write one race row inside BEGIN IMMEDIATE without touching others."""
    clean_id = str(race_id or "").strip()
    if not clean_id:
        return None
    db_path = ensure_races_store_parent(legacy_json_path)
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=True)
    now = time.time()
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            row = cast(
                "tuple[str] | None",
                conn.execute("SELECT payload_json FROM session_races WHERE race_id = ?", (clean_id,)).fetchone(),
            )
            if row is None:
                return None
            try:
                decoded = cast("object", json.loads(row[0]))
            except ValueError as exc:
                raise SidecarStoreError(f"corrupt race record {clean_id}: {exc}") from exc
            if not isinstance(decoded, dict):
                return None
            current = cast("dict[str, object]", decoded)
            updated = updater(dict(current))
            if updated is None:
                return current
            updated_dict = dict(updated)
            _ = conn.execute(_UPSERT_RACE_SQL, (clean_id, json.dumps(updated_dict, sort_keys=True), now))
            return updated_dict
    except SidecarStoreError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise SidecarStoreError(f"failed to update race {clean_id}: {exc}") from exc


def delete_race(legacy_json_path: Path, race_id: str) -> bool:
    """Atomically delete one race row under BEGIN IMMEDIATE."""
    clean_id = str(race_id or "").strip()
    if not clean_id:
        return False
    db_path = _races_db_path(legacy_json_path)
    if not db_path.exists() and not legacy_json_path.is_file():
        return False
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=True)
    if not db_path.exists():
        return False
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            return conn.execute("DELETE FROM session_races WHERE race_id = ?", (clean_id,)).rowcount > 0
    except (OSError, sqlite3.Error) as exc:
        raise SidecarStoreError(f"failed to delete race {clean_id}: {exc}") from exc


def read_races_store(
    legacy_json_path: Path, *, raise_on_error: bool = True,
) -> dict[str, object]:  # allow-wire-dict
    """Read all race records from WAL SQLite (migrating legacy races.json if present)."""
    db_path = _races_db_path(legacy_json_path)
    if not db_path.exists() and not legacy_json_path.is_file():
        return {"races": {}}
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=raise_on_error)
    if not db_path.exists():
        return {"races": {}}
    races: dict[str, object] = {}
    try:
        with _SIDECAR_POOL.connection(str(db_path), auto_commit=False) as conn:
            raw_rows = cast(
                "list[tuple[str, str]]",
                conn.execute("SELECT race_id, payload_json FROM session_races").fetchall(),
            )
            for rid_s, payload_s in raw_rows:
                try:
                    decoded = cast("object", json.loads(payload_s))
                except ValueError:
                    continue
                if isinstance(decoded, dict):
                    races[rid_s] = decoded
    except (OSError, sqlite3.Error) as exc:
        if raise_on_error:
            raise SidecarStoreError(f"failed to read races store: {exc}") from exc
        return {"races": {}}
    return {"races": races}


def write_races_store(legacy_json_path: Path, data: dict[str, object]) -> None:  # allow-wire-dict
    """Persist full race map atomically in WAL SQLite via row-level upserts under BEGIN IMMEDIATE."""
    db_path = ensure_races_store_parent(legacy_json_path)
    _migrate_legacy_races_if_needed(legacy_json_path, db_path, raise_on_error=True)
    races_raw = data.get("races")
    races_map = cast("dict[str, object]", races_raw) if isinstance(races_raw, dict) else {}
    now = time.time()
    rows = [(rid, json.dumps(rec, sort_keys=True), now) for rid, rec in races_map.items() if isinstance(rec, dict)]
    keep_ids = {rid for rid, _payload, _ts in rows}
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            existing_rows = cast("list[tuple[str]]", conn.execute("SELECT race_id FROM session_races").fetchall())
            stale_ids = [(rid,) for (rid,) in existing_rows if rid not in keep_ids]
            if rows:
                _ = conn.executemany(_UPSERT_RACE_SQL, rows)
            if stale_ids:
                _ = conn.executemany("DELETE FROM session_races WHERE race_id = ?", stale_ids)
    except (OSError, sqlite3.Error) as exc:
        raise SidecarStoreError(f"failed to write races store: {exc}") from exc


def _archive_legacy_delivery_files(delivery_dir: Path, migrated_files: list[Path]) -> None:
    if not migrated_files:
        return
    backup_dir = delivery_dir / LEGACY_DELIVERIES_BACKUP_DIRNAME
    try:
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup_dir.chmod(0o700)
    except OSError:
        return
    for path in migrated_files:
        with suppress(OSError):
            os.replace(path, backup_dir / path.name)


def _migrate_legacy_deliveries_if_needed(delivery_dir: Path, db_path: Path) -> None:
    key = str(db_path)
    with _migrated_lock:
        if key in _migrated_deliveries:
            return
    if not delivery_dir.is_dir():
        return
    if db_path.exists():
        try:
            with _SIDECAR_POOL.connection(str(db_path), auto_commit=False) as conn:
                if _has_migration_sentinel(conn, _DELIVERIES_MIGRATION_KEY):
                    with _migrated_lock:
                        _migrated_deliveries.add(key)
                    return
        except (OSError, sqlite3.Error):
            return
    legacy_files = sorted(delivery_dir.glob("*.json"))
    if not legacy_files:
        if db_path.exists():
            with _migrated_lock:
                _migrated_deliveries.add(key)
        return
    rows: list[tuple[str, str, str, str, float]] = []
    migrated_files: list[Path] = []
    for path in legacy_files:
        try:
            obj = cast("object", json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        rec = cast("dict[str, object]", obj)
        prov = str(rec.get("provider") or "")
        nid = str(rec.get("native_id") or "")
        if not prov or not nid:
            continue
        state = str(rec.get("state") or "")
        raw_ts = rec.get("updated_at")
        updated = float(raw_ts) if isinstance(raw_ts, (int, float)) else time.time()
        rows.append((prov, nid, state, json.dumps(rec, sort_keys=True), updated))
        migrated_files.append(path)
    now = time.time()
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            _begin_immediate(conn)
            if _has_migration_sentinel(conn, _DELIVERIES_MIGRATION_KEY):
                with _migrated_lock:
                    _migrated_deliveries.add(key)
                return
            if rows:
                _ = conn.executemany(
                    "INSERT OR IGNORE INTO first_prompt_deliveries"
                    "(provider, native_id, state, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
                    rows,
                )
            _record_migration_sentinel(conn, _DELIVERIES_MIGRATION_KEY, f"migrated:{len(rows)}", now)
    except (OSError, sqlite3.Error):
        return
    _archive_legacy_delivery_files(delivery_dir, migrated_files)
    with _migrated_lock:
        _migrated_deliveries.add(key)


def read_first_prompt_delivery(
    delivery_dir: Path, provider: str, native_id: str
) -> dict[str, object] | None:  # allow-wire-dict
    """Read one first-prompt delivery state record from WAL SQLite."""
    db_path = _deliveries_db_path(delivery_dir)
    _migrate_legacy_deliveries_if_needed(delivery_dir, db_path)
    if not db_path.exists():
        return None
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            row = cast(
                "tuple[str] | None",
                conn.execute(
                    "SELECT payload_json FROM first_prompt_deliveries "
                    "WHERE provider = ? AND native_id = ?",
                    (provider, native_id),
                ).fetchone(),
            )
    except (OSError, sqlite3.Error):
        return None
    if row is None:
        return None
    try:
        decoded = cast("object", json.loads(row[0]))
    except ValueError:
        return None
    return cast("dict[str, object]", decoded) if isinstance(decoded, dict) else None


def write_first_prompt_delivery(
    delivery_dir: Path,
    record: dict[str, object],  # allow-wire-dict
    *,
    updated_at: float,
) -> None:
    """Upsert one first-prompt delivery record in WAL SQLite (zero per-file fsync)."""
    provider = str(record.get("provider") or "")
    native_id = str(record.get("native_id") or "")
    if provider not in {"claude", "codex", "omp", "antigravity"} or not native_id:
        msg = "invalid first-prompt delivery identity"
        raise ValueError(msg)
    delivery_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    delivery_dir.chmod(0o700)
    db_path = _deliveries_db_path(delivery_dir)
    _migrate_legacy_deliveries_if_needed(delivery_dir, db_path)
    payload = {**record, "updated_at": updated_at}
    state = str(payload.get("state") or "")
    encoded = json.dumps(payload, sort_keys=True)
    with _SIDECAR_POOL.connection(str(db_path)) as conn:
        _begin_immediate(conn)
        _ = conn.execute(
            "INSERT INTO first_prompt_deliveries(provider, native_id, state, payload_json, updated_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(provider, native_id) DO UPDATE SET "
            "state = excluded.state, payload_json = excluded.payload_json, "
            "updated_at = excluded.updated_at",
            (provider, native_id, state, encoded, updated_at),
        )


def list_first_prompt_deliveries(delivery_dir: Path) -> list[dict[str, object]]:  # allow-wire-dict
    """List all persisted first-prompt delivery records for startup recovery."""
    db_path = _deliveries_db_path(delivery_dir)
    _migrate_legacy_deliveries_if_needed(delivery_dir, db_path)
    if not db_path.exists():
        return []
    out: list[dict[str, object]] = []
    try:
        with _SIDECAR_POOL.connection(str(db_path)) as conn:
            raw_rows = cast(
                "list[tuple[str]]",
                conn.execute("SELECT payload_json FROM first_prompt_deliveries").fetchall(),
            )
            for (payload_s,) in raw_rows:
                try:
                    decoded = cast("object", json.loads(payload_s))
                except ValueError:
                    continue
                if isinstance(decoded, dict):
                    out.append(cast("dict[str, object]", decoded))
    except (OSError, sqlite3.Error):
        return []
    return out


def get_cached_tombstones(path: Path) -> dict[str, dict[str, object]] | None:  # allow-wire-dict
    """Return cloned tombstone items if path stat matches cached (mtime_ns, size)."""
    key = str(path)
    try:
        st = path.stat()
    except OSError:
        with _tombstone_cache_lock:
            _ = _tombstone_cache.pop(key, None)
        return None
    with _tombstone_cache_lock:
        hit = _tombstone_cache.get(key)
    if hit is not None and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
        return cast("dict[str, dict[str, object]]", fast_clone_json(hit[2]))
    return None


def put_cached_tombstones(path: Path, items: dict[str, dict[str, object]]) -> None:  # allow-wire-dict
    """Store validated tombstones keyed by current file stat."""
    key = str(path)
    try:
        st = path.stat()
    except OSError:
        return
    snapshot = cast("dict[str, dict[str, object]]", fast_clone_json(items))
    with _tombstone_cache_lock:
        _tombstone_cache[key] = (st.st_mtime_ns, st.st_size, snapshot)


def invalidate_cached_tombstones(path: Path) -> None:
    """Drop cached tombstone entry after write."""
    with _tombstone_cache_lock:
        _ = _tombstone_cache.pop(str(path), None)


def batch_generations_and_last_seqs(
    conn: sqlite3.Connection, session_keys: list[str],
) -> dict[str, tuple[int, int]]:
    """Batch-load `(generation, last_seq)` for many sessions in bounded SQL IN queries."""
    unique = list(dict.fromkeys(str(k) for k in session_keys if k))
    if not unique:
        return {}
    generations: dict[str, int] = {}
    floors: dict[str, int] = {}
    last_seqs: dict[str, int] = {}
    for offset in range(0, len(unique), 400):
        chunk = unique[offset : offset + 400]
        ph = ",".join("?" for _ in chunk)
        gen_rows = cast(
            "list[tuple[object, object]]",
            conn.execute(f"SELECT session_key, generation FROM ingest_cursors WHERE session_key IN ({ph})", chunk).fetchall(),  # noqa: S608
        )
        for sk, gen in gen_rows:
            generations[str(sk)] = max(1, int(str(gen)))
        missing = [k for k in chunk if k not in generations]
        if missing:
            m_ph = ",".join("?" for _ in missing)
            floor_rows = cast(
                "list[tuple[object, object]]",
                conn.execute(f"SELECT session_key, min_generation FROM session_generation_floors WHERE session_key IN ({m_ph})", missing).fetchall(),  # noqa: S608
            )
            for sk, min_gen in floor_rows:
                floors[str(sk)] = max(1, int(str(min_gen)))
        seq_rows = cast(
            "list[tuple[object, object]]",
            conn.execute(
                f"SELECT session_key, COALESCE(MAX(seq), 0) AS last FROM session_events WHERE session_key IN ({ph}) GROUP BY session_key",  # noqa: S608
                chunk,
            ).fetchall(),
        )
        for sk, last_s in seq_rows:
            last_seqs[str(sk)] = int(str(last_s))
    return {key: (generations.get(key, floors.get(key, 1)), last_seqs.get(key, 0)) for key in unique}


def close_sidecar_connections() -> None:
    """Close pooled SQLite connections on daemon shutdown."""
    _SIDECAR_POOL.close_all_connections()
