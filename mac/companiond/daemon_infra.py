"""Shared concurrency, caching, rate-limiting, SQLite pooling, and DI context.

Replaces dozens of ad-hoc module-level (lock, OrderedDict, timestamp) triples
and duplicated thread-local SQLite connection managers inside pairlingd.py.
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import os, sqlite3, sys, threading, time, weakref
from collections import OrderedDict, deque
from collections.abc import Callable, Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast


def fast_clone_json(value: object) -> object:
    """Fast recursive clone for JSON-compatible stdlib trees (avoids copy.deepcopy overhead)."""
    if value is None or isinstance(value, (str, int, float, bool, bytes)):
        return value
    if isinstance(value, dict):
        d = cast("dict[object, object]", value)
        return {k: fast_clone_json(v) for k, v in d.items()}
    if isinstance(value, list):
        return [fast_clone_json(item) for item in cast("list[object]", value)]
    if isinstance(value, tuple):
        return tuple(fast_clone_json(item) for item in cast("tuple[object, ...]", value))
    if isinstance(value, set):
        return {fast_clone_json(item) for item in cast("set[object]", value)}
    return value


class _GateSlot:
    __slots__ = ("lock", "users")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.users = 0


class SingleflightGate[K]:
    """Per-key mutual exclusion so concurrent cache misses coalesce without blocking other keys."""

    _meta: threading.Lock
    _slots: dict[K, _GateSlot]

    def __init__(self) -> None:
        self._meta = threading.Lock()
        self._slots = {}

    @contextmanager
    def acquire(self, key: K) -> Generator[None, None, None]:
        with self._meta:
            slot = self._slots.get(key)
            if slot is None:
                slot = _GateSlot()
                self._slots[key] = slot
            slot.users += 1
        try:
            with slot.lock:
                yield
        finally:
            with self._meta:
                cur = self._slots.get(key)
                if cur is slot:
                    slot.users -= 1
                    if slot.users == 0:
                        del self._slots[key]


class AsyncAuditQueue:
    """Bounded non-blocking ring queue flushing batched audit entries on a background thread."""
    _max_pending: int
    _flush_interval: float
    _lock: threading.Lock
    _wake: threading.Event
    _stop: threading.Event
    _pending: deque[Callable[[], None]]
    _thread: threading.Thread | None
    _dropped: int
    _write_errors: int
    _warn_interval: float
    _last_warn: dict[str, float]
    _on_warning: Callable[[str, str], None] | None

    def __init__(
        self, *, max_pending: int = 4096, flush_interval: float = 0.1,
        warn_interval: float = 30.0, on_warning: Callable[[str, str], None] | None = None,
    ) -> None:
        self._max_pending, self._flush_interval = max(64, max_pending), max(0.01, flush_interval)
        self._lock, self._wake, self._stop = threading.Lock(), threading.Event(), threading.Event()
        self._pending, self._thread = deque(), None
        self._dropped, self._write_errors = 0, 0
        self._warn_interval, self._last_warn, self._on_warning = max(0.0, float(warn_interval)), {}, on_warning

    def _emit_warning(self, kind: str, detail: str) -> None:
        now = time.monotonic()
        with self._lock:
            last = self._last_warn.get(kind, -1e9)
            if self._warn_interval > 0.0 and (now - last) < self._warn_interval:
                return
            self._last_warn[kind] = now
        if self._on_warning is not None:
            with suppress(Exception): self._on_warning(kind, detail)
        else:
            _ = sys.stderr.write(f"[async-audit] {kind}: {detail}\n")
            with suppress(OSError): _ = sys.stderr.flush()

    def _ensure_worker_locked(self) -> None:
        if self._thread is not None and self._thread.is_alive(): return
        worker = threading.Thread(target=self._run, name="pairling-async-audit", daemon=True)
        self._thread = worker
        worker.start()

    def enqueue(self, writer: Callable[[], None]) -> None:
        dropped_now = 0
        with self._lock:
            if len(self._pending) >= self._max_pending:
                _ = self._pending.popleft()
                self._dropped += 1
                dropped_now = self._dropped
            self._pending.append(writer)
            should_wake = len(self._pending) >= 64
            self._ensure_worker_locked()
        if dropped_now: self._emit_warning("dropped", f"queue full ({self._max_pending}); total_dropped={dropped_now}")
        if should_wake: self._wake.set()

    def flush_now(self) -> int:
        with self._lock:
            if not self._pending: return 0
            batch = list(self._pending)
            self._pending.clear()
        for writer in batch:
            try: writer()
            except Exception as exc:
                with self._lock:
                    self._write_errors += 1
                    err_total = self._write_errors
                self._emit_warning("write_error", f"{type(exc).__name__}: {str(exc)[:160]} (total={err_total})")
        return len(batch)

    def _run(self) -> None:
        while not self._stop.is_set():
            _ = self._wake.wait(timeout=self._flush_interval)
            self._wake.clear()
            _ = self.flush_now()
        _ = self.flush_now()

    @property
    def dropped_count(self) -> int:
        with self._lock: return self._dropped

    @property
    def write_error_count(self) -> int:
        with self._lock: return self._write_errors

    @property
    def pending_count(self) -> int:
        with self._lock: return len(self._pending)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"pending": len(self._pending), "dropped": self._dropped, "write_errors": self._write_errors, "max_pending": self._max_pending}

    def close(self, timeout: float = 1.0) -> None:
        self._stop.set()
        self._wake.set()
        worker = self._thread
        if worker is not None and worker.is_alive(): worker.join(timeout=timeout)
        _ = self.flush_now()


class TTLCache[K, V]:
    """Thread-safe bounded LRU cache with monotonic TTL expiration."""

    _max_entries: int
    _default_ttl: float
    _clock: Callable[[], float]
    _lock: threading.Lock
    _entries: OrderedDict[K, tuple[float, V]]

    def __init__(
        self,
        max_entries: int = 256,
        default_ttl: float = 5.0,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_entries = max(1, max_entries)
        self._default_ttl = max(0.0, default_ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries = OrderedDict()

    def get(self, key: K, *, ttl: float | None = None) -> tuple[bool, V | None]:
        limit = self._default_ttl if ttl is None else max(0.0, ttl)
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return False, None
            stored_at, value = entry
            if limit > 0.0 and (now - stored_at) >= limit:
                del self._entries[key]
                return False, None
            self._entries.move_to_end(key)
            return True, value

    def set(self, key: K, value: V) -> None:
        now = self._clock()
        with self._lock:
            self._entries[key] = (now, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                _ = self._entries.popitem(last=False)

    def get_or_compute(
        self,
        key: K,
        producer: Callable[[], V],
        *,
        ttl: float | None = None,
        should_cache: Callable[[V], bool] | None = None,
    ) -> V:
        hit, cached = self.get(key, ttl=ttl)
        if hit:
            return cached  # type: ignore[return-value]
        value = producer()
        if should_cache is None or should_cache(value):
            self.set(key, value)
        return value

    def pop(self, key: K) -> V | None:
        with self._lock:
            entry = self._entries.pop(key, None)
            return None if entry is None else entry[1]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class SlidingWindowRateLimiter:
    """Thread-safe bounded per-key sliding-window rate limiter."""

    _max_events: int
    _window_seconds: float
    _max_keys: int
    _clock: Callable[[], float]
    _lock: threading.Lock
    _buckets: OrderedDict[str, deque[float]]

    def __init__(
        self,
        max_events: int,
        window_seconds: float,
        *,
        max_keys: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_events = max(1, max_events)
        self._window_seconds = max(0.001, window_seconds)
        self._max_keys = max(16, max_keys)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets = OrderedDict()

    def allow(
        self,
        key: str,
        *,
        max_events: int | None = None,
        window_seconds: float | None = None,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        limit = self._max_events if max_events is None else max(1, max_events)
        window = self._window_seconds if window_seconds is None else max(0.001, window_seconds)
        now = self._clock()
        cutoff = now - window
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque[float]()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)
            while bucket and bucket[0] <= cutoff:
                _ = bucket.popleft()
            if len(bucket) >= limit:
                wait = max(1, int(window - (now - bucket[0])) + 1)
                return False, wait
            bucket.append(now)
            while len(self._buckets) > self._max_keys:
                _ = self._buckets.popitem(last=False)
            return True, 0

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


class ReusableConnectionProxy:
    """Thin wrapper whose `.close()` commits instead of closing the pooled sqlite3 connection."""

    _conn: sqlite3.Connection

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def execute(self, sql: str, parameters: object = ()) -> sqlite3.Cursor:
        if parameters == ():
            return self._conn.execute(sql)
        return self._conn.execute(sql, cast(tuple[object, ...], parameters))

    def executemany(self, sql: str, seq_of_parameters: object) -> sqlite3.Cursor:
        return self._conn.executemany(sql, cast(list[tuple[object, ...]], seq_of_parameters))

    def executescript(self, sql_script: str) -> sqlite3.Cursor:
        return self._conn.executescript(sql_script)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.commit()

    def __enter__(self) -> ReusableConnectionProxy:
        _ = self._conn.__enter__()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> bool | None:
        return cast(bool | None, self._conn.__exit__(exc_type, exc_val, exc_tb))  # type: ignore[arg-type]


class _SqliteSlot(threading.local):
    conn: sqlite3.Connection | None = None
    db_path: str | None = None
    file_id: tuple[int, int] | None = None
    in_use: bool = False
    generation: int = 0


class ThreadLocalSqlite:
    """Thread-local WAL SQLite pool with inode check and locked one-time bootstrap.

    Fixes two recurring bugs from duplicated pools in pairlingd.py:
    1. Protects the bootstrapped (path, dev, ino) set under a dedicated lock.
    2. Applies busy_timeout on sqlite3.connect(), detects file replacement via
       (st_dev, st_ino), and runs PRAGMA journal_mode=WAL once per database file.
    """

    _bootstrap: Callable[[sqlite3.Connection], None]
    _timeout_seconds: float
    _busy_timeout_ms: int
    _ensure_parent: bool
    _isolation_level: Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"] | None
    _schema_lock: threading.Lock
    _bootstrapped_keys: set[tuple[str, int, int]]
    _conn_lock: threading.Lock
    _all_conns: dict[sqlite3.Connection, weakref.ReferenceType[threading.Thread]]
    _generation: int
    _local: _SqliteSlot
    _savepoint_seq: int

    def __init__(
        self,
        bootstrap: Callable[[sqlite3.Connection], None],
        *,
        timeout_seconds: float = 3.0,
        busy_timeout_ms: int = 3000,
        ensure_parent: bool = False,
        isolation_level: Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"] | None = "DEFERRED",
    ) -> None:
        self._bootstrap = bootstrap
        self._timeout_seconds = timeout_seconds
        self._busy_timeout_ms = busy_timeout_ms
        self._ensure_parent = ensure_parent
        self._isolation_level = isolation_level
        self._schema_lock = threading.Lock()
        self._bootstrapped_keys = set()
        self._conn_lock = threading.Lock()
        self._all_conns = {}
        self._generation = 0
        self._local = _SqliteSlot()
        self._savepoint_seq = 0

    @staticmethod
    def _stat_id(db_path: str) -> tuple[int, int] | None:
        try:
            st = os.stat(db_path)
            return (int(st.st_dev), int(st.st_ino))
        except OSError:
            return None

    def _open_and_bootstrap(self, db_path: str) -> tuple[sqlite3.Connection, tuple[int, int] | None]:
        if self._ensure_parent:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=self._timeout_seconds, isolation_level=self._isolation_level, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        _ = conn.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms}")
        file_id = self._stat_id(db_path)
        key = (db_path, file_id[0], file_id[1]) if file_id is not None else None
        if key is None or key not in self._bootstrapped_keys:
            with self._schema_lock:
                if key is None or key not in self._bootstrapped_keys:
                    _ = conn.execute("PRAGMA journal_mode=WAL")
                    _ = conn.execute("PRAGMA synchronous=NORMAL")
                    self._bootstrap(conn)
                    conn.commit()
                    if key is not None:
                        self._bootstrapped_keys.add(key)
        _ = conn.execute("PRAGMA synchronous=NORMAL")
        _ = conn.execute("PRAGMA temp_store=MEMORY")
        _ = conn.execute("PRAGMA cache_size=-32000")
        with suppress(sqlite3.Error):
            _ = conn.execute("PRAGMA mmap_size=268435456")
        with self._conn_lock:
            self._all_conns[conn] = weakref.ref(threading.current_thread())
        return conn, file_id

    def invalidate_schema_cache(self, db_path: str | None = None) -> None:
        with self._schema_lock:
            if db_path is None:
                self._bootstrapped_keys.clear()
            else:
                self._bootstrapped_keys = {k for k in self._bootstrapped_keys if k[0] != db_path}

    def close_thread_connection(self) -> None:
        conn = self._local.conn
        self._local.conn = self._local.db_path = self._local.file_id = None
        self._local.in_use = False
        self._local.generation = 0
        if conn is not None:
            with self._conn_lock:
                _ = self._all_conns.pop(conn, None)
            with suppress(sqlite3.Error):
                conn.close()

    def close_all_connections(self) -> None:
        """Close current-thread and exited-thread connections; retire live-thread slots safely."""
        self.close_thread_connection()
        current = threading.current_thread()
        closeable: list[sqlite3.Connection] = []
        with self._conn_lock:
            self._generation += 1
            for conn, owner_ref in list(self._all_conns.items()):
                owner = owner_ref()
                if owner is None or owner is current or not owner.is_alive():
                    _ = self._all_conns.pop(conn, None)
                    closeable.append(conn)
        for conn in closeable:
            with suppress(sqlite3.Error):
                conn.close()

    def _stale_thread_connection(self, db_path: str) -> bool:
        if self._local.conn is None:
            return False
        if self._local.generation != self._generation or self._local.db_path != db_path:
            return True
        current_id = self._stat_id(db_path)
        return current_id is None or current_id != self._local.file_id

    @contextmanager
    def connection(self, db_path: str, *, auto_commit: bool = True) -> Generator[sqlite3.Connection, None, None]:
        if not self._local.in_use:
            if self._stale_thread_connection(db_path):
                self.close_thread_connection()
            conn = self._local.conn
            if conn is None:
                gen = self._generation
                conn, file_id = self._open_and_bootstrap(db_path)
                self._local.conn, self._local.db_path, self._local.file_id, self._local.generation = conn, db_path, file_id, gen
            self._local.in_use = True
            try:
                yield conn
                if auto_commit:
                    conn.commit()
            except sqlite3.DatabaseError:
                with suppress(sqlite3.Error):
                    conn.rollback()
                self.close_thread_connection()
                raise
            except BaseException:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    self.close_thread_connection()
                raise
            finally:
                self._local.in_use = False
                if self._local.conn is not None and self._local.generation != self._generation:
                    self.close_thread_connection()
            return

        if self._local.conn is not None and self._local.db_path == db_path:
            active = self._local.conn
            self._savepoint_seq += 1
            sp_name = f"pairling_sp_{self._savepoint_seq}"
            _ = active.execute(f"SAVEPOINT {sp_name}")
            try:
                yield active
                _ = active.execute(f"RELEASE SAVEPOINT {sp_name}")
            except BaseException:
                with suppress(sqlite3.Error):
                    _ = active.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                    _ = active.execute(f"RELEASE SAVEPOINT {sp_name}")
                raise
            return

        nested, _ = self._open_and_bootstrap(db_path)
        try:
            yield nested
            if auto_commit:
                nested.commit()
        except BaseException:
            nested.rollback()
            raise
        finally:
            with self._conn_lock:
                _ = self._all_conns.pop(nested, None)
            nested.close()


def is_callable_unpatched(*callables: object) -> bool:
    """Return False when any callable is a mock/patch replacement."""
    return not any(hasattr(fn, "assert_called") or getattr(fn, "side_effect", None) is not None for fn in callables)  # allow-mock-compat

def coerce_str(value: object) -> str:
    """Normalize optional string values once without repeating `str(x or '').strip()`."""
    return "" if value is None else (value.strip() if isinstance(value, str) else str(value).strip())

def coerce_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool) or value is None: return default
    if isinstance(value, int): return value
    if isinstance(value, float): return int(value)
    if isinstance(value, str):
        if not (stripped := value.strip()): return default
        try: return int(stripped)
        except ValueError: return default
    return default

def coerce_float(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None: return default
    if isinstance(value, (int, float)): return float(value)
    if isinstance(value, str):
        if not (stripped := value.strip()): return default
        try: return float(stripped)
        except ValueError: return default
    return default

@dataclass(slots=True)
class AppContext:
    """Explicit container owning daemon caches and thread-local SQLite pools."""
    caches: list[TTLCache[object, object]] = field(default_factory=list)
    pools: list[ThreadLocalSqlite] = field(default_factory=list)
    limiters: list[SlidingWindowRateLimiter] = field(default_factory=list)

    def register_cache[K, V](self, cache: TTLCache[K, V]) -> TTLCache[K, V]:
        self.caches.append(cache)  # type: ignore[arg-type]
        return cache
    def register_pool(self, pool: ThreadLocalSqlite) -> ThreadLocalSqlite:
        self.pools.append(pool)
        return pool
    def register_limiter(self, limiter: SlidingWindowRateLimiter) -> SlidingWindowRateLimiter:
        self.limiters.append(limiter)
        return limiter
    def clear_all_caches(self) -> None:
        for cache in self.caches: cache.clear()
    def clear_all_limiters(self) -> None:
        for limiter in self.limiters: limiter.clear()
    def close_current_thread_resources(self) -> None:
        for pool in self.pools: pool.close_thread_connection()
    def close_all_resources(self) -> None:
        for pool in self.pools: pool.close_all_connections()
