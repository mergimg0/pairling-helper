#!/usr/bin/env python3
"""File-descriptor watchdog: warn early at 70%, restart cleanly at 85% / limit-32."""

from __future__ import annotations

import os
import resource
import threading
import time
from typing import Callable

HEADROOM = 32
FRACTION = 0.85
WARN_FRACTION = 0.70
WARN_COOLDOWN_SECONDS = 300.0
RAISE_SOFT_TO = 8192
EXIT_STATUS = 70


def fd_count() -> int:
    """This process's open descriptor count, without spawning anything."""
    try:
        return len(os.listdir("/dev/fd"))
    except OSError:
        return -1


def soft_limit() -> int:
    try:
        return int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
    except Exception:  # noqa: BLE001 - a broken rlimit read must not crash the daemon
        return 0


def raise_soft_limit() -> tuple[int, int]:
    """Raise a small soft limit toward min(hard, RAISE_SOFT_TO). Returns (before, after)."""
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = RAISE_SOFT_TO if hard == resource.RLIM_INFINITY else min(hard, RAISE_SOFT_TO)
        if soft >= target:
            return int(soft), int(soft)
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        return int(soft), int(target)
    except Exception:  # noqa: BLE001
        return soft_limit(), soft_limit()


def restart_threshold(limit: int, *, headroom: int = HEADROOM, fraction: float = FRACTION) -> int:
    if limit <= 0:
        return 0
    return max(0, min(limit - headroom, int(limit * fraction)))


def warn_threshold(limit: int, *, fraction: float = WARN_FRACTION) -> int:
    return max(0, int(limit * fraction)) if limit > 0 else 0


def should_warn(count: int, limit: int, *, fraction: float = WARN_FRACTION) -> bool:
    if count < 0 or limit <= 0:
        return False
    return count >= warn_threshold(limit, fraction=fraction)


def should_restart(count: int, limit: int, *, headroom: int = HEADROOM, fraction: float = FRACTION) -> bool:
    if count < 0:
        return True
    if limit <= 0:
        return False
    return count >= restart_threshold(limit, headroom=headroom, fraction=fraction)


def snapshot() -> dict[str, int]:
    """Return current open FD count, soft limit, and thresholds for /health."""
    count = fd_count()
    limit = soft_limit()
    return {
        "open": count,
        "soft_limit": limit,
        "threshold": restart_threshold(limit),
        "warn_threshold": warn_threshold(limit),
    }


def start(
    *,
    logger: Callable[[str], None],
    exit_fn: Callable[[int], None] = os._exit,
    interval_seconds: float = 30.0,
    now_fn: Callable[[], float] = time.time,
) -> threading.Thread:
    """Raise the soft limit, warn at 70% high-water, and exit for launchd restart near exhaustion."""
    before, after = raise_soft_limit()
    thresh = restart_threshold(after)
    logger(
        f"started (fds now {fd_count()}, soft limit {after}"
        + (f", raised from {before}" if after != before else "")
        + f", restart threshold {thresh if after > 0 else 'n/a'})"
    )

    def run() -> None:
        last_warn_at = -1e9
        while True:
            time.sleep(max(5.0, float(interval_seconds)))
            count = fd_count()
            limit = soft_limit()
            if should_restart(count, limit):
                logger(
                    f"file descriptors {count}/{limit} passed the restart threshold; "
                    f"exiting {EXIT_STATUS} so launchd starts a clean process"
                )
                exit_fn(EXIT_STATUS)
            elif should_warn(count, limit):
                now = now_fn()
                if now - last_warn_at >= WARN_COOLDOWN_SECONDS:
                    last_warn_at = now
                    logger(f"high-water warning: file descriptors {count}/{limit} exceeded {int(WARN_FRACTION * 100)}% threshold")

    thread = threading.Thread(target=run, name="pairling-fd-watchdog", daemon=True)
    thread.start()
    return thread
