"""Runtime observability, correlation, golden signals, log rotation, and security helpers."""
from __future__ import annotations

import hashlib, json, os, re, resource, secrets, shutil, stat, sys, tempfile, threading, time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

REQUEST_ID_HEADER: Final[str] = "X-Pairling-Request-ID"
PROOF_REQUEST_ID_HEADER: Final[str] = "Pairling-Request-ID"
_REQUEST_ID_SAFE_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._:-]{1,96}\Z")
CRITICAL_IMPORT_MODULES: Final[frozenset[str]] = frozenset({"request_proof", "runtime_manifest", "pairling_devices"})
SCREEN_CONTROL_REAUTH_DOMAIN_V1: Final[str] = "pairling.screen-control.v1"
FORBIDDEN_OPEN_EXTENSIONS: Final[frozenset[str]] = frozenset({
    ".app", ".command", ".tool", ".workflow", ".terminal",
    ".scpt", ".scptd", ".webloc", ".inetloc", ".pkg", ".dmg",
})
_LOG_ROTATION_DEFAULT_MAX_BYTES: Final[int] = 10 * 1024 * 1024
_LOG_ROTATION_DEFAULT_GENERATIONS: Final[int] = 2


def sanitize_request_id(raw: object) -> str | None:
    if isinstance(raw, str):
        candidate = raw.strip()
        if candidate and _REQUEST_ID_SAFE_RE.fullmatch(candidate): return candidate
    return None

def extract_or_mint_request_id(headers: object) -> str:
    getter = getattr(headers, "get", None)
    if callable(getter):
        for name in (REQUEST_ID_HEADER, PROOF_REQUEST_ID_HEADER):
            if (valid := sanitize_request_id(getter(name))) is not None: return valid
    return f"req_{secrets.token_hex(8)}"

def clean_log_path(raw_path: object) -> str:
    text = str(raw_path or "").strip()
    return (text.split("?", 1)[0].split("#", 1)[0].replace("\r", "").replace("\n", "")[:256] or "/") if text else "/"


def format_access_log_line(
    *, req_id: str, method: str, raw_path: str, status: int, duration_ms: float,
    device_id: str = "", error_code: str = "", transport: str = "tcp",
) -> str:
    record: dict[str, object] = {
        "event": "http.access", "req_id": sanitize_request_id(req_id) or "unknown",
        "method": str(method or "UNKNOWN")[:16], "path": clean_log_path(raw_path),
        "status": int(status), "duration_ms": round(max(0.0, float(duration_ms)), 2),
        "transport": str(transport or "tcp")[:24],
    }
    if clean_dev := str(device_id or "").strip()[:64]: record["device_id"] = clean_dev
    if clean_err := str(error_code or "").strip()[:64]: record["error_code"] = clean_err
    return json.dumps(record, separators=(",", ":"), ensure_ascii=True)

def format_error_log_line(
    *, req_id: str, method: str, raw_path: str, status: int, duration_ms: float,
    exc_type: str, exc_message: str, device_id: str = "", error_code: str = "internal_error",
    transport: str = "tcp",
) -> str:
    record: dict[str, object] = {
        "event": "http.error", "req_id": sanitize_request_id(req_id) or "unknown",
        "method": str(method or "UNKNOWN")[:16], "path": clean_log_path(raw_path),
        "status": int(status), "duration_ms": round(max(0.0, float(duration_ms)), 2),
        "transport": str(transport or "tcp")[:24], "error_code": str(error_code or "internal_error")[:64],
        "exc_type": str(exc_type or "Exception")[:64],
        "exc_message": str(exc_message or "").replace("\r", " ").replace("\n", " ")[:240],
    }
    if clean_dev := str(device_id or "").strip()[:64]: record["device_id"] = clean_dev
    return json.dumps(record, separators=(",", ":"), ensure_ascii=True)


class RateLimitedWarningLog:
    """Thread-safe bounded per-key rate-limited warning emitter."""
    def __init__(self, *, min_interval_seconds: float = 30.0, max_keys: int = 256, clock: Callable[[], float] = time.monotonic) -> None:
        self._min_interval, self._max_keys, self._clock = max(0.0, float(min_interval_seconds)), max(16, int(max_keys)), clock
        self._lock = threading.Lock()
        self._state: OrderedDict[str, tuple[float, int]] = OrderedDict()

    def warn(self, key: str, message: str, *, sink: Callable[[str], None] | None = None) -> bool:
        now, suppressed = self._clock(), 0
        with self._lock:
            entry = self._state.get(key)
            if entry is not None:
                last_at, prev_suppressed = entry
                if self._min_interval > 0.0 and (now - last_at) < self._min_interval:
                    self._state[key] = (last_at, prev_suppressed + 1)
                    self._state.move_to_end(key)
                    return False
                suppressed = prev_suppressed
            self._state[key] = (now, 0)
            self._state.move_to_end(key)
            while len(self._state) > self._max_keys: _ = self._state.popitem(last=False)
        line = f"[pairlingd-warn] {key}: {message}" + (f" (suppressed={suppressed})" if suppressed > 0 else "") + "\n"
        if sink is not None: sink(line)
        else:
            _ = sys.stderr.write(line)
            with suppress(OSError): _ = sys.stderr.flush()
        return True

class ImportFailureRegistry:
    """Tracks degraded first-party imports for /health and /readyz."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, tuple[str, str]] = {}

    def record(self, module_label: str, exc: BaseException) -> None:
        label = str(module_label or "unknown").strip() or "unknown"
        msg = str(exc).replace("\r", " ").replace("\n", " ")[:200]
        with self._lock: self._failures[label] = (type(exc).__name__, msg)

    def clear(self) -> None:
        with self._lock: self._failures.clear()

    def critical_failure_reason(self) -> str | None:
        with self._lock: labels = tuple(self._failures.keys())
        for label in labels:
            parts = {p.strip() for p in re.split(r"[/,\s]+", label) if p.strip()}
            for critical in CRITICAL_IMPORT_MODULES:
                if critical == label or critical in parts: return f"critical_import_failed:{critical}"
        return None

    def to_payload(self) -> dict[str, object]:
        with self._lock:
            return {label: {"error_type": et, "message": em} for label, (et, em) in sorted(self._failures.items())}


@dataclass(slots=True)
class _RouteStat:
    requests: int = 0
    errors_4xx: int = 0
    errors_5xx: int = 0
    total_ms: float = 0.0
    max_ms: float = 0.0
    samples: deque[float] = field(default_factory=lambda: deque(maxlen=64))


class RouteGoldenSignals:
    """Bounded per-route-class request/error/latency tracker for /health."""

    def __init__(self, *, max_routes: int = 128, window_size: int = 64) -> None:
        self._max_routes, self._window_size = max(8, int(max_routes)), max(8, int(window_size))
        self._lock = threading.Lock()
        self._totals = [0, 0, 0]
        self._routes: dict[str, _RouteStat] = {}

    def record(self, route_class: str, status: int, duration_ms: float) -> None:
        bucket, dur = clean_log_path(route_class), max(0.0, float(duration_ms))
        is_4xx, is_5xx = 400 <= status < 500, status >= 500
        with self._lock:
            self._totals[0] += 1
            self._totals[1] += int(is_4xx)
            self._totals[2] += int(is_5xx)
            row = self._routes.get(bucket)
            if row is None:
                if len(self._routes) >= self._max_routes:
                    bucket = "_other"
                    row = self._routes.get(bucket)
                if row is None:
                    row = _RouteStat(samples=deque(maxlen=self._window_size))
                    self._routes[bucket] = row
            row.requests += 1
            row.errors_4xx += int(is_4xx)
            row.errors_5xx += int(is_5xx)
            row.total_ms += dur
            if dur > row.max_ms:
                row.max_ms = dur
            row.samples.append(dur)

    def to_payload(self) -> dict[str, object]:
        with self._lock:
            totals = {"requests": self._totals[0], "errors_4xx": self._totals[1], "errors_5xx": self._totals[2]}
            routes_out: dict[str, object] = {}
            for bucket, row in sorted(self._routes.items()):
                samples = sorted(row.samples)
                p95 = samples[int(0.95 * (len(samples) - 1))] if samples else 0.0
                routes_out[bucket] = {
                    "requests": row.requests, "errors_4xx": row.errors_4xx, "errors_5xx": row.errors_5xx,
                    "avg_ms": round(row.total_ms / row.requests, 2) if row.requests else 0.0,
                    "p95_ms": round(p95, 2), "max_ms": round(row.max_ms, 2),
                }
        return {"totals": totals, "routes": routes_out, "route_limit": self._max_routes}


class AdmissionMetrics:
    """Thread-safe rejection counters and live active/limit snapshot for admission semaphores."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rejected: dict[str, int] = {}

    def record_rejection(self, bucket: str) -> int:
        with self._lock:
            nxt = self._rejected.get(bucket, 0) + 1
            self._rejected[bucket] = nxt
            return nxt

    def rejected_count(self, bucket: str) -> int:
        with self._lock:
            return self._rejected.get(bucket, 0)

    def to_payload(self, semaphores: Mapping[str, tuple[threading.BoundedSemaphore, int]]) -> dict[str, object]:
        with self._lock:
            rej_copy = dict(self._rejected)
        out: dict[str, object] = {}
        for name, (sem, limit) in semaphores.items():
            raw_val = getattr(sem, "_value", limit)
            avail = int(raw_val) if isinstance(raw_val, int) else limit
            out[name] = {"active": max(0, min(limit, limit - avail)), "limit": limit, "rejected": rej_copy.get(name, 0)}
        return out


def to_payload_fd_snapshot() -> dict[str, int]:
    try: open_fds = len(os.listdir("/dev/fd"))
    except OSError: open_fds = -1
    try: limit = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
    except (OSError, ValueError): limit = 0
    return {
        "open": open_fds, "soft_limit": limit,
        "threshold": max(0, min(limit - 32, int(limit * 0.85))) if limit > 0 else 0,
        "warn_threshold": max(0, int(limit * 0.70)) if limit > 0 else 0,
    }


def _safe_float(value: object) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def to_payload_push_health_axis(
    *, contract_version: str, provider: Mapping[str, object], outbox: Sequence[Mapping[str, object]],
    deliveries: Sequence[Mapping[str, object]], device_count: int,
    ok_outcomes: frozenset[str], neutral_outcomes: frozenset[str],
) -> dict[str, object]:
    counts: dict[str, int] = {"pending": 0, "sending": 0, "credential_blocked": 0, "dead_letter": 0, "delivered": 0}
    last_error: dict[str, object] | None = None
    last_error_at, last_ok_at = -1.0, None
    for row in outbox:
        state = str(row.get("state") or "").strip().lower()
        if state in counts:
            counts[state] += 1
        outcome = str(row.get("last_outcome") or "").strip().lower()
        row_ts = _safe_float(row.get("updated_at") or row.get("created_at"))
        if state in {"credential_blocked", "dead_letter"} or (outcome and outcome not in ok_outcomes and outcome not in neutral_outcomes):
            if row_ts >= last_error_at:
                last_error_at = row_ts
                last_error = {"code": outcome or state or "delivery_error", "state": state or "unknown", "device_id": str(row.get("device_id") or "")[:64], "at": row_ts if row_ts > 0 else None}
        elif state == "delivered" and row_ts > 0 and (last_ok_at is None or row_ts > last_ok_at):
            last_ok_at = row_ts
    for row in deliveries:
        outcome = str(row.get("outcome") or "").strip().lower()
        row_ts = _safe_float(row.get("sent_at") or row.get("ts"))
        if outcome in ok_outcomes and row_ts > 0 and (last_ok_at is None or row_ts > last_ok_at):
            last_ok_at = row_ts
        elif outcome and outcome not in ok_outcomes and outcome not in neutral_outcomes and row_ts >= last_error_at:
            last_error_at = row_ts
            last_error = {"code": outcome, "state": "failed", "device_id": str(row.get("device_id") or "")[:64], "at": row_ts if row_ts > 0 else None}
    provider_err = str(provider.get("error") or provider.get("provider_configuration_error") or "").strip()
    if provider_err and last_error is None:
        last_error = {"code": "provider_error", "state": "provider", "message": provider_err[:200], "at": None}
    return {
        "contract_version": contract_version, "ok": counts["credential_blocked"] == 0 and not provider_err,
        "devices": int(device_count), "provider_mode": str(provider.get("mode") or "unknown"),
        "provider_configured": bool(provider.get("configured", provider.get("ready", False))),
        "outbox": {
            "pending": counts["pending"], "sending": counts["sending"],
            "credential_blocked": counts["credential_blocked"], "dead_letter": counts["dead_letter"],
            "active": counts["pending"] + counts["sending"] + counts["credential_blocked"],
        },
        "last_error": last_error, "last_ok_at": last_ok_at,
    }


def rotate_log_file_if_oversized(
    path: Path, *, max_bytes: int = _LOG_ROTATION_DEFAULT_MAX_BYTES,
    keep_generations: int = _LOG_ROTATION_DEFAULT_GENERATIONS,
) -> bool:
    """Size-capped copy-truncate log rotation safe for launchd-owned FDs."""
    limit, gens = max(1024, int(max_bytes)), max(1, int(keep_generations))
    try:
        st = path.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_size <= limit:
        return False
    parent = path.parent
    for idx in range(gens, 1, -1):
        older, newer = parent / f"{path.name}.{idx - 1}", parent / f"{path.name}.{idx}"
        if older.exists() and not older.is_symlink():
            with suppress(OSError):
                os.replace(older, newer)
    tmp_path: Path | None = None
    try:
        fd, raw_tmp = tempfile.mkstemp(prefix=f".{path.name}.rot.", dir=str(parent))
        tmp_path = Path(raw_tmp)
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "wb") as dst, path.open("rb") as src:
            shutil.copyfileobj(src, dst, length=256 * 1024)
            dst.flush()
            with suppress(OSError):
                os.fsync(dst.fileno())
        os.replace(tmp_path, parent / f"{path.name}.1")
        tmp_path = None
        os.truncate(path, 0)
        for std_fd in (1, 2):
            with suppress(OSError):
                fd_st = os.fstat(std_fd)
                if (fd_st.st_dev, fd_st.st_ino) == (st.st_dev, st.st_ino):
                    _ = os.lseek(std_fd, 0, os.SEEK_END)
        return True
    except OSError:
        if tmp_path is not None:
            with suppress(OSError):
                tmp_path.unlink()
        return False


def rotate_pairling_logs(
    logs_dir: Path, *, filenames: Sequence[str] = ("companiond.err", "companiond.log"),
    max_bytes: int = _LOG_ROTATION_DEFAULT_MAX_BYTES, keep_generations: int = _LOG_ROTATION_DEFAULT_GENERATIONS,
) -> list[str]:
    if not logs_dir.is_dir():
        return []
    return [n for n in filenames if rotate_log_file_if_oversized(logs_dir / n, max_bytes=max_bytes, keep_generations=keep_generations)]


def build_screen_control_signing_message(*, install_id: str, device_id: str, session_id: str, challenge: str) -> bytes:
    return f"{SCREEN_CONTROL_REAUTH_DOMAIN_V1}\n{install_id}\n{device_id}\n{session_id}\n{challenge}".encode("utf-8")


class ScreenControlReauthStore:
    """Single-use, session-bound Secure Enclave challenge store for screen control upgrades."""

    def __init__(
        self, *, get_se_pubkey: Callable[[str], str | None], verify_p256_signature: Callable[[str, bytes, bytes], bool],
        ttl_seconds: int = 60, max_entries: int = 512, clock: Callable[[], float] = time.time,
    ) -> None:
        self._get_se_pubkey, self._verify_p256, self._clock = get_se_pubkey, verify_p256_signature, clock
        self.ttl_seconds, self._max_entries = max(5, min(int(ttl_seconds), 180)), max(16, min(int(max_entries), 2048))
        self._lock = threading.Lock()
        self._challenges: OrderedDict[str, tuple[bytes, float]] = OrderedDict()

    @staticmethod
    def _binding_digest(device_id: str, session_id: str) -> bytes:
        return hashlib.sha256(f"{device_id}\0{session_id}".encode("utf-8")).digest()

    def _prune_locked(self, now: float) -> None:
        for ch in [k for k, (_, exp) in self._challenges.items() if exp <= now]:
            _ = self._challenges.pop(ch, None)

    def issue_challenge(self, *, device_id: str, session_id: str) -> str:
        challenge, now = secrets.token_hex(32), self._clock()
        with self._lock:
            self._prune_locked(now)
            while len(self._challenges) >= self._max_entries:
                _ = self._challenges.popitem(last=False)
            self._challenges[challenge] = (self._binding_digest(device_id, session_id), now + self.ttl_seconds)
        return challenge

    def verify_and_consume(
        self, *, device_id: str, install_id: str, session_id: str, challenge: str, signature_der: bytes,
    ) -> bool:
        clean_ch = str(challenge or "").strip()
        if len(clean_ch) != 64 or not signature_der or len(signature_der) > 256:
            return False
        try:
            _ = bytes.fromhex(clean_ch)
        except ValueError:
            return False
        if any((not f or "\n" in f or "\r" in f) for f in (device_id, install_id, session_id)):
            return False
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            entry = self._challenges.pop(clean_ch, None)
        if entry is None or now > entry[1] or not secrets.compare_digest(entry[0], self._binding_digest(device_id, session_id)):
            return False
        pubkey_b64 = self._get_se_pubkey(device_id)
        if not pubkey_b64:
            return False
        msg = build_screen_control_signing_message(
            install_id=install_id.strip(), device_id=device_id, session_id=session_id, challenge=clean_ch,
        )
        return bool(self._verify_p256(pubkey_b64, msg, signature_der))


def validate_open_target_path(path: str, *, is_forbidden_fn: Callable[[Path], bool] | None = None) -> None:
    target = Path(path)
    if is_forbidden_fn is not None and is_forbidden_fn(target): raise PermissionError("Path is in a forbidden location")
    for part in (target.name, *target.parts):
        if any(part.lower().endswith(ext) for ext in FORBIDDEN_OPEN_EXTENSIONS): raise PermissionError("Refusing to open executable or bundle target")

def build_open_command(app: str, path: str, *, sublime_app: str) -> list[str]:
    return ["/usr/bin/open", "-R", "--", path] if app == "finder" else ["/usr/bin/open", "-a", sublime_app, "--", path]
