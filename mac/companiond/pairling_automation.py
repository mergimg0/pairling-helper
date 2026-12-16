"""Fail-closed client for the stable Pairling macOS automation helper.

The companion daemon remains the phone authorization and action-receipt boundary.
This module only authenticates that daemon to the launchd-managed helper. It
never runs AppleScript or selects an alternate Terminal requester.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import os
import plistlib
import socket
import stat
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

try:
    from runtime_paths import app_support_root
except ImportError:
    app_support_root = None


AUTOMATION_HELPER_BUNDLE_ID = "dev.pairling.automation"
AUTOMATION_HELPER_TEAM_ID = "965AVD34A3"
AUTOMATION_HELPER_SCHEMA_VERSION = 1
AUTOMATION_HELPER_MAX_REQUEST_BYTES = 768 * 1024
AUTOMATION_HELPER_MAX_RESPONSE_BYTES = 512 * 1024
AUTOMATION_HELPER_DEFAULT_TIMEOUT_MILLISECONDS = 3_000
AUTOMATION_HELPER_TYPE_SEGMENTS_TIMEOUT_MILLISECONDS = 6_000
AUTOMATION_HELPER_MIN_TIMEOUT_MILLISECONDS = 250
AUTOMATION_HELPER_MAX_TIMEOUT_MILLISECONDS = 15_000
AUTOMATION_HELPER_CAPABILITY_CACHE_SECONDS = 60.0
AUTOMATION_HELPER_SUPPORTED_SPECIAL_KEYS = frozenset({
    "enter",
    "escape",
    "up",
    "down",
    "left",
    "right",
    "tab",
    "ctrl_c",
    "backspace",
})
_IDENTITY_INVALIDATION_ERROR_CODES = frozenset({
    "automation_helper_invalid",
    "automation_helper_missing",
})
_INFO_PLIST_CACHE_LOCK = threading.Lock()
_INFO_PLIST_CACHE: dict[Path, tuple[tuple[int, int, int], dict[str, Any]]] = {}
_AUTH_RETRY_ERROR_CODES = frozenset({
    "unauthorized",
    "authentication_failed",
    "invalid_authentication",
})
_PERMISSION_ERROR_CODES = frozenset({
    "mac_permissions_needed",
    "accessibility_not_granted",
    "accessibility_permission_required",
    "terminal_automation_not_granted",
    "terminal_automation_not_permitted",
    "terminal_automation_denied",
    "automation_not_permitted",
    "permission_denied",
    "permissions_needed",
})


def _regular_file_signature(path: Path) -> tuple[int, int, int] | None:
    try:
        metadata = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        return None
    return (metadata.st_mtime_ns, metadata.st_size, metadata.st_ino)


class AutomationHelperError(RuntimeError):
    """A safe, typed failure at the local automation boundary."""

    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


class AutomationHelperUnavailableError(AutomationHelperError):
    """The stable helper cannot safely receive a request."""


class AutomationHelperMutationIndeterminate(AutomationHelperError):
    """A mutation may have reached the helper before its result was lost."""


def _unavailable(code: str = "automation_helper_unavailable") -> AutomationHelperUnavailableError:
    return AutomationHelperUnavailableError(code, "Pairling automation helper is unavailable.")


def _verify_signed_helper(app_path: Path) -> None:
    """Verify the immutable app identity before trusting its socket response."""

    info_path = app_path / "Contents" / "Info.plist"
    try:
        app_stat = os.lstat(app_path)
        executable = app_path / "Contents" / "MacOS" / "PairlingAutomation"
        executable_stat = os.lstat(executable)
        info_stat = os.lstat(info_path)
    except OSError as exc:
        raise _unavailable("automation_helper_missing") from exc
    if stat.S_ISLNK(info_stat.st_mode) or not stat.S_ISREG(info_stat.st_mode):
        raise _unavailable("automation_helper_invalid")
    info_sig = (info_stat.st_mtime_ns, info_stat.st_size, info_stat.st_ino)
    with _INFO_PLIST_CACHE_LOCK:
        cached_info = _INFO_PLIST_CACHE.get(info_path)
    if cached_info is not None and cached_info[0] == info_sig:
        info: Any = cached_info[1]
    else:
        try:
            info = plistlib.loads(info_path.read_bytes())
        except (OSError, plistlib.InvalidFileException) as exc:
            raise _unavailable("automation_helper_missing") from exc
        if isinstance(info, dict):
            with _INFO_PLIST_CACHE_LOCK:
                if len(_INFO_PLIST_CACHE) >= 32:
                    _INFO_PLIST_CACHE.clear()
                _INFO_PLIST_CACHE[info_path] = (info_sig, info)
    if (
        not stat.S_ISDIR(app_stat.st_mode)
        or stat.S_ISLNK(app_stat.st_mode)
        or app_stat.st_uid != os.geteuid()
        or not stat.S_ISREG(executable_stat.st_mode)
        or stat.S_ISLNK(executable_stat.st_mode)
        or executable_stat.st_uid != os.geteuid()
        or not isinstance(info, dict)
        or info.get("CFBundleIdentifier") != AUTOMATION_HELPER_BUNDLE_ID
    ):
        raise _unavailable("automation_helper_invalid")

    verified = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", str(app_path)],
        capture_output=True,
        check=False,
        text=True,
    )
    details = subprocess.run(
        ["/usr/bin/codesign", "-dvv", str(app_path)],
        capture_output=True,
        check=False,
        text=True,
    )
    if verified.returncode != 0 or details.returncode != 0:
        raise _unavailable("automation_helper_invalid")
    metadata = f"{details.stdout}\n{details.stderr}"
    if (
        f"Identifier={AUTOMATION_HELPER_BUNDLE_ID}" not in metadata
        or f"TeamIdentifier={AUTOMATION_HELPER_TEAM_ID}" not in metadata
    ):
        raise _unavailable("automation_helper_invalid")


def _terminal_is_not_running(blocked: dict[str, Any]) -> bool:
    result = blocked.get("result")
    capability = result.get("terminal_capability") if isinstance(result, dict) else None
    automation = capability.get("terminal_automation") if isinstance(capability, dict) else None
    return isinstance(automation, dict) and automation.get("state") == "target_missing"


class AutomationHelperClient:
    """Typed, owner-only caller for the signed Pairling helper socket."""

    def __init__(
        self,
        *,
        root: Path | None = None,
        default_timeout_milliseconds: int = AUTOMATION_HELPER_DEFAULT_TIMEOUT_MILLISECONDS,
        identity_validator: Callable[[Path], None] = _verify_signed_helper,
    ) -> None:
        if not AUTOMATION_HELPER_MIN_TIMEOUT_MILLISECONDS <= default_timeout_milliseconds <= AUTOMATION_HELPER_MAX_TIMEOUT_MILLISECONDS:
            raise ValueError("invalid default automation helper timeout")
        if root is None:
            support_root = (
                app_support_root()
                if app_support_root
                else Path.home() / "Library" / "Application Support" / "Pairling"
            )
            root = support_root / "automation"
        self._root = Path(root).expanduser().resolve(strict=False)
        self._app_path = self._root / "Pairling.app"
        self._executable_path = self._app_path / "Contents" / "MacOS" / "PairlingAutomation"
        self._socket_path = self._root / "automation.sock"
        self._secret_path = self._root / "local-secret"
        self._default_timeout_milliseconds = default_timeout_milliseconds
        self._identity_validator = identity_validator
        self._capability_cache: tuple[float, dict[str, Any]] | None = None
        self._identity_verified_at = 0.0
        self._identity_verified_stat: tuple[int, int, int] | None = None
        self._secret_cache: tuple[tuple[int, int, int], bytes] | None = None
        self._socket_lock = threading.Lock()
        self._persistent_sock: socket.socket | None = None
        self._persistent_sock_inode: int | None = None

    def _close_persistent_socket_locked(self) -> None:
        sock = self._persistent_sock
        self._persistent_sock = None
        self._persistent_sock_inode = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def close(self) -> None:
        with self._socket_lock:
            self._close_persistent_socket_locked()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _invalidate_caches(self, *, include_identity: bool = False) -> None:
        self._capability_cache = None
        self._secret_cache = None
        with self._socket_lock:
            self._close_persistent_socket_locked()
        if include_identity:
            self._identity_verified_at = 0.0
            self._identity_verified_stat = None

    def _has_fresh_ready_capability(self, now: float | None = None) -> bool:
        if self._capability_cache is None:
            return False
        current = time.monotonic() if now is None else now
        cached_at, cached = self._capability_cache
        return (
            current - cached_at <= AUTOMATION_HELPER_CAPABILITY_CACHE_SECONDS
            and self._capability_response_is_ready(cached)
            and not self._needs_fresh_identity(current)
        )

    def _needs_fresh_identity(self, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        if self._identity_verified_at <= 0.0 or self._identity_verified_stat is None:
            return True
        if current - self._identity_verified_at > AUTOMATION_HELPER_CAPABILITY_CACHE_SECONDS:
            return True
        current_stat = _regular_file_signature(self._executable_path)
        return current_stat is None or current_stat != self._identity_verified_stat

    @staticmethod
    def _capability_response_is_ready(response: dict[str, Any]) -> bool:
        if response.get("ok") is not True:
            return False
        result = response.get("result")
        capability = result.get("terminal_capability") if isinstance(result, dict) else None
        return isinstance(capability, dict) and capability.get("terminal_control_ready") is True

    def capability(
        self,
        *,
        fresh: bool = False,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        now = time.monotonic()
        if not fresh and self._capability_cache is not None:
            cached_at, cached = self._capability_cache
            if (
                now - cached_at <= AUTOMATION_HELPER_CAPABILITY_CACHE_SECONDS
                and not self._needs_fresh_identity(now)
            ):
                return cached
        response = self._request(
            "status",
            {},
            timeout_ms=timeout_ms,
            fresh_identity=fresh or self._needs_fresh_identity(now),
        )
        self._capability_cache = (time.monotonic(), response)
        return response

    def probe(
        self,
        *,
        prompt: bool = False,
        setup_capability: str | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        if prompt:
            if not setup_capability:
                raise ValueError("setup capability is required to request permissions")
            response = self._request(
                "requestPermissions",
                {"openAccessibilitySettings": True},
                timeout_ms=timeout_ms,
                setup_capability=setup_capability,
                fresh_identity=True,
            )
        else:
            response = self._request("probeTerminal", {}, timeout_ms=timeout_ms, fresh_identity=True)
        if self._capability_response_is_ready(response):
            self._capability_cache = (time.monotonic(), response)
        return response

    def read_tab(self, tty: str, *, timeout_ms: int) -> dict[str, Any]:
        return self._request("readTerminalTab", {"tty": tty}, timeout_ms=timeout_ms)

    def send_text(
        self,
        tty: str,
        text: str,
        *,
        bracketed_paste: bool,
        timeout_ms: int,
    ) -> dict[str, Any]:
        if not isinstance(bracketed_paste, bool):
            raise ValueError("bracketed_paste must be a bool")
        if (blocked := self._mutation_capability(timeout_ms=timeout_ms)) is not None:
            return blocked
        response = self._request(
            "sendTerminalText",
            {
                "tty": tty,
                "text": text,
                "bracketedPaste": bracketed_paste,
            },
            mutation=True,
            timeout_ms=timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    @staticmethod
    def _normalize_segment(segment: Any) -> tuple[str, str]:
        if isinstance(segment, dict):
            seg_type = segment.get("type")
            if seg_type in ("text", "key"):
                value = segment.get(seg_type)
                if isinstance(value, str) and value:
                    return (seg_type, value)
                raise ValueError("segments must be non-empty text or key pairs")
            if len(segment) == 1:
                kind, value = next(iter(segment.items()))
                if kind in ("text", "key") and isinstance(value, str) and value:
                    return (kind, value)
            raise ValueError("segments must be non-empty text or key pairs")
        if isinstance(segment, (tuple, list)) and len(segment) == 2:
            kind, value = segment
            if kind in ("text", "key") and isinstance(value, str) and value:
                return (kind, value)
        raise ValueError("segments must be non-empty text or key pairs")

    def type_segments(
        self,
        tty: str,
        segments: list[tuple[str, str]] | list[dict[str, str]],
        *,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        """Type ("text", literal) and ("key", name) pairs in order, in one request.

        The helper's `result.completed_segments` says how many it posted.
        """
        if not segments:
            raise ValueError("segments must be non-empty text or key pairs")
        normalized = [self._normalize_segment(segment) for segment in segments]
        if timeout_ms is None:
            effective_timeout_ms = AUTOMATION_HELPER_TYPE_SEGMENTS_TIMEOUT_MILLISECONDS
        else:
            resolved = self._resolve_timeout(timeout_ms)
            effective_timeout_ms = max(resolved, AUTOMATION_HELPER_TYPE_SEGMENTS_TIMEOUT_MILLISECONDS)
        if not self._has_fresh_ready_capability():
            if (blocked := self._mutation_capability(timeout_ms=effective_timeout_ms)) is not None:
                return blocked
        response = self._request(
            "typeTerminalSegments",
            {
                "tty": tty,
                "segments": [{kind: value} for kind, value in normalized],
            },
            mutation=True,
            timeout_ms=effective_timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    def send_escape(self, tty: str, *, timeout_ms: int) -> dict[str, Any]:
        if (blocked := self._mutation_capability(timeout_ms=timeout_ms)) is not None:
            return blocked
        response = self._request(
            "sendSpecialKey",
            {"tty": tty, "key": "escape"},
            mutation=True,
            timeout_ms=timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    def send_special_key(self, tty: str, key: str, *, timeout_ms: int) -> dict[str, Any]:
        if (blocked := self._mutation_capability(timeout_ms=timeout_ms)) is not None:
            return blocked
        response = self._request(
            "sendSpecialKey",
            {"tty": tty, "key": key},
            mutation=True,
            timeout_ms=timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    def start_session(
        self,
        command: str,
        ownership_marker: str,
        *,
        timeout_ms: int,
    ) -> dict[str, Any]:
        blocked = self._fresh_mutation_capability(timeout_ms=timeout_ms)
        if blocked is not None and _terminal_is_not_running(blocked):
            # The helper cannot hold permission over an app that is not running,
            # so with Terminal quit it reports Terminal as not permitted. A
            # start opens Terminal and asks again: the helper answered ready
            # half a second later when this was measured.
            subprocess.run(
                ["/usr/bin/open", "-g", "-a", "Terminal"],
                check=False,
                capture_output=True,
                timeout=10,
            )
            deadline = time.monotonic() + 5.0
            while blocked is not None and time.monotonic() < deadline:
                time.sleep(0.25)
                blocked = self._fresh_mutation_capability(timeout_ms=timeout_ms)
        if blocked is not None:
            return blocked
        response = self._request(
            "startPairlingSession",
            {"command": command, "ownershipMarker": ownership_marker},
            mutation=True,
            timeout_ms=timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    def inspect_tab(self, tty: str, *, timeout_ms: int) -> dict[str, Any]:
        return self._request("inspectTerminalTab", {"tty": tty}, timeout_ms=timeout_ms)

    def close_owned_session(
        self,
        tty: str,
        ownership_marker: str,
        *,
        timeout_ms: int,
    ) -> dict[str, Any]:
        if (blocked := self._fresh_mutation_capability(timeout_ms=timeout_ms)) is not None:
            return blocked
        response = self._request(
            "closePairlingSession",
            {"tty": tty, "ownershipMarker": ownership_marker},
            mutation=True,
            timeout_ms=timeout_ms,
            fresh_identity=self._needs_fresh_identity(),
        )
        return self._finalize_mutation_response(response)

    def list_screen_sources(
        self,
        *,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        effective_timeout = 5_000 if timeout_ms is None else timeout_ms
        return self._request(
            "listScreenSources",
            {},
            mutation=False,
            timeout_ms=effective_timeout,
            fresh_identity=self._needs_fresh_identity(),
        )

    def manage_screen_session(
        self,
        *,
        action: str,
        device_id: str,
        install_id: str,
        session_id: str | None = None,
        target_kind: str | None = None,
        target_id: int | None = None,
        codec: str | None = None,
        quality_preset: str | None = None,
        high_sharpness_444: bool | None = None,
        route_hint: str | None = None,
        client_label: str | None = None,
        prompt_permissions: bool | None = None,
        viewport_width_px: int | None = None,
        viewport_height_px: int | None = None,
        preferred_bundle_id: str | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        effective_timeout = 5_000 if timeout_ms is None else timeout_ms
        arguments: dict[str, Any] = {
            "action": action,
            "deviceID": device_id,
            "installID": install_id,
        }
        if session_id is not None:
            arguments["sessionID"] = session_id
        if target_kind is not None:
            arguments["targetKind"] = target_kind
        if target_id is not None:
            arguments["targetID"] = int(target_id)
        if codec is not None:
            arguments["codec"] = codec
        if quality_preset is not None:
            arguments["qualityPreset"] = quality_preset
        if high_sharpness_444 is not None:
            arguments["highSharpness444"] = bool(high_sharpness_444)
        if route_hint is not None:
            arguments["routeHint"] = route_hint
        if client_label is not None:
            arguments["clientLabel"] = client_label[:128]
        if prompt_permissions is not None:
            arguments["promptPermissions"] = bool(prompt_permissions)
        if viewport_width_px is not None:
            arguments["viewportWidthPx"] = int(viewport_width_px)
        if viewport_height_px is not None:
            arguments["viewportHeightPx"] = int(viewport_height_px)
        if preferred_bundle_id is not None:
            arguments["preferredBundleID"] = str(preferred_bundle_id)[:256]
        return self._request(
            "manageScreenSession",
            arguments,
            mutation=False,
            timeout_ms=effective_timeout,
            fresh_identity=self._needs_fresh_identity(),
        )

    def _mutation_capability(
        self,
        *,
        timeout_ms: int,
        fresh: bool = False,
    ) -> dict[str, Any] | None:
        if (
            not fresh
            and self._capability_cache is not None
            and not self._capability_response_is_ready(self._capability_cache[1])
        ):
            fresh = True
        try:
            response = self.capability(fresh=fresh, timeout_ms=timeout_ms)
        except AutomationHelperError as exc:
            self._capability_cache = None
            return {
                "requestID": None,
                "ok": False,
                "error": {"code": exc.code, "safeMessage": exc.safe_message},
                "mutationOutcome": "failed_before_mutation",
                "helper": None,
                "result": None,
            }
        if response.get("ok") is not True:
            self._capability_cache = None
            return response
        result = response.get("result")
        capability = result.get("terminal_capability") if isinstance(result, dict) else None
        if isinstance(capability, dict) and capability.get("terminal_control_ready") is True:
            return None
        self._capability_cache = None
        return {
            "requestID": response.get("requestID"),
            "ok": False,
            "error": {
                "code": "mac_permissions_needed",
                "safeMessage": "Finish Pairling setup on the Mac before controlling Terminal.",
            },
            "mutationOutcome": "failed_before_mutation",
            "helper": response.get("helper"),
            "result": result if isinstance(result, dict) else None,
        }

    def _fresh_mutation_capability(self, *, timeout_ms: int) -> dict[str, Any] | None:
        return self._mutation_capability(timeout_ms=timeout_ms, fresh=True)

    def _finalize_mutation_response(self, response: dict[str, Any]) -> dict[str, Any]:
        if response.get("ok") is True:
            return response
        result = response.get("result")
        capability = result.get("terminal_capability") if isinstance(result, dict) else None
        error = response.get("error") if isinstance(response.get("error"), dict) else {}
        error_code = str(error.get("code") or "")
        if (
            (isinstance(capability, dict) and capability.get("terminal_control_ready") is not True)
            or error_code in _PERMISSION_ERROR_CODES
        ):
            self._capability_cache = None
            return {
                "requestID": response.get("requestID"),
                "ok": False,
                "error": {
                    "code": "mac_permissions_needed",
                    "safeMessage": "Finish Pairling setup on the Mac before controlling Terminal.",
                },
                "mutationOutcome": response.get("mutationOutcome") or "failed_before_mutation",
                "helper": response.get("helper"),
                "result": result if isinstance(result, dict) else None,
            }
        return response

    def _request(
        self,
        operation: str,
        arguments: dict[str, Any],
        *,
        mutation: bool = False,
        timeout_ms: int | None = None,
        setup_capability: str | None = None,
        fresh_identity: bool = False,
    ) -> dict[str, Any]:
        timeout = self._resolve_timeout(timeout_ms)
        attempt_fresh = fresh_identity
        for attempt in range(2):
            request_id = str(uuid.uuid4()).upper()
            try:
                self._verify_local_identity(fresh=attempt_fresh)
                local_secret = self._load_local_secret()
                payload: dict[str, Any] = {
                    "schemaVersion": AUTOMATION_HELPER_SCHEMA_VERSION,
                    "requestID": request_id,
                    "operation": operation,
                    "arguments": arguments,
                    "timeoutMilliseconds": timeout,
                    "authentication": base64.urlsafe_b64encode(local_secret).decode("ascii").rstrip("="),
                }
                if setup_capability is not None:
                    payload["setupCapability"] = setup_capability
                response = self._send(payload, timeout_ms=timeout)
                self._validate_response(response, request_id=request_id)
                error = response.get("error") if isinstance(response.get("error"), dict) else {}
                if (
                    attempt == 0
                    and not attempt_fresh
                    and response.get("ok") is False
                    and str(error.get("code") or "") in _AUTH_RETRY_ERROR_CODES
                ):
                    self._invalidate_caches(include_identity=True)
                    attempt_fresh = True
                    continue
                return response
            except AutomationHelperMutationIndeterminate as exc:
                self._invalidate_caches(
                    include_identity=exc.code in _IDENTITY_INVALIDATION_ERROR_CODES
                )
                raise
            except AutomationHelperError as exc:
                self._invalidate_caches(
                    include_identity=exc.code in _IDENTITY_INVALIDATION_ERROR_CODES
                )
                if mutation:
                    raise AutomationHelperMutationIndeterminate(
                        exc.code,
                        "Pairling could not determine whether Terminal received the request.",
                    ) from exc
                raise
        raise _unavailable("automation_helper_unavailable")

    def _resolve_timeout(self, timeout_ms: int | None) -> int:
        timeout = self._default_timeout_milliseconds if timeout_ms is None else timeout_ms
        if not isinstance(timeout, int) or not AUTOMATION_HELPER_MIN_TIMEOUT_MILLISECONDS <= timeout <= AUTOMATION_HELPER_MAX_TIMEOUT_MILLISECONDS:
            raise ValueError("invalid automation helper timeout")
        return timeout

    def _verify_local_identity(self, *, fresh: bool) -> None:
        self._require_secure_directory(self._root)
        now = time.monotonic()
        current_stat = _regular_file_signature(self._executable_path)
        if (
            not fresh
            and current_stat is not None
            and current_stat == self._identity_verified_stat
            and self._identity_verified_at > 0.0
            and now - self._identity_verified_at <= AUTOMATION_HELPER_CAPABILITY_CACHE_SECONDS
        ):
            return
        try:
            self._identity_validator(self._app_path)
        except AutomationHelperError:
            self._identity_verified_at = 0.0
            self._identity_verified_stat = None
            raise
        except Exception as exc:
            self._identity_verified_at = 0.0
            self._identity_verified_stat = None
            raise _unavailable("automation_helper_invalid") from exc
        self._identity_verified_at = time.monotonic()
        self._identity_verified_stat = _regular_file_signature(self._executable_path)

    def _load_local_secret(self) -> bytes:
        try:
            metadata = os.lstat(self._secret_path)
        except OSError as exc:
            self._secret_cache = None
            raise _unavailable("automation_helper_missing") from exc
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            self._secret_cache = None
            raise _unavailable("automation_helper_invalid")
        secret_sig = (metadata.st_mtime_ns, metadata.st_size, metadata.st_ino)
        if self._secret_cache is not None and self._secret_cache[0] == secret_sig:
            return self._secret_cache[1]
        try:
            secret = self._secret_path.read_bytes()
        except OSError as exc:
            self._secret_cache = None
            raise _unavailable("automation_helper_unreachable") from exc
        if len(secret) != 32:
            self._secret_cache = None
            raise _unavailable("automation_helper_invalid")
        self._secret_cache = (secret_sig, secret)
        return secret

    @staticmethod
    def _require_secure_directory(path: Path) -> None:
        try:
            metadata = os.lstat(path)
        except OSError as exc:
            raise _unavailable("automation_helper_missing") from exc
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise _unavailable("automation_helper_invalid")

    def _require_secure_socket(self) -> int:
        try:
            metadata = os.lstat(self._socket_path)
        except OSError as exc:
            raise _unavailable("automation_helper_unreachable") from exc
        if (
            not stat.S_ISSOCK(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise _unavailable("automation_helper_invalid")
        return int(metadata.st_ino)

    def _send(self, payload: dict[str, Any], *, timeout_ms: int) -> dict[str, Any]:
        try:
            encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        except (TypeError, ValueError) as exc:
            raise _unavailable("automation_helper_invalid") from exc
        if len(encoded) > AUTOMATION_HELPER_MAX_REQUEST_BYTES:
            raise _unavailable("automation_helper_invalid")

        sock_inode = self._require_secure_socket()
        response_bytes: bytes | None = None
        with self._socket_lock:
            for attempt in range(2):
                had_cached = self._persistent_sock is not None
                if self._persistent_sock is not None and self._persistent_sock_inode != sock_inode:
                    self._close_persistent_socket_locked()
                    had_cached = False
                try:
                    if self._persistent_sock is None:
                        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        conn.settimeout(timeout_ms / 1_000)
                        conn.connect(str(self._socket_path))
                        self._persistent_sock = conn
                        self._persistent_sock_inode = sock_inode
                    else:
                        conn = self._persistent_sock
                        conn.settimeout(timeout_ms / 1_000)

                    conn.sendall(encoded)
                    buf = bytearray()
                    while True:
                        chunk = conn.recv(4_096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > AUTOMATION_HELPER_MAX_RESPONSE_BYTES:
                            self._close_persistent_socket_locked()
                            raise _unavailable("automation_helper_invalid")
                        if b"\n" in chunk:
                            break

                    if not buf and attempt == 0 and had_cached:
                        # One-shot test server or restarted helper closed idle socket: reconnect transparently.
                        self._close_persistent_socket_locked()
                        continue

                    if b"\n" not in buf:
                        self._close_persistent_socket_locked()
                    response_bytes = bytes(buf)
                    break
                except AutomationHelperError:
                    self._close_persistent_socket_locked()
                    raise
                except (OSError, TimeoutError) as exc:
                    self._close_persistent_socket_locked()
                    if attempt == 0 and had_cached:
                        continue
                    raise _unavailable("automation_helper_unreachable") from exc

        line = (response_bytes or b"").split(b"\n", 1)[0]
        if not line:
            raise _unavailable("automation_helper_unreachable")
        try:
            parsed = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise _unavailable("automation_helper_invalid") from exc
        if not isinstance(parsed, dict):
            raise _unavailable("automation_helper_invalid")
        return parsed

    def _validate_response(self, response: dict[str, Any], *, request_id: str) -> None:
        if response.get("requestID") != request_id or not isinstance(response.get("ok"), bool):
            raise _unavailable("automation_helper_invalid")
        helper = response.get("helper")
        if (
            not isinstance(helper, dict)
            or helper.get("bundleID") != AUTOMATION_HELPER_BUNDLE_ID
            or helper.get("executablePath") != str(self._executable_path)
            or not isinstance(helper.get("version"), str)
        ):
            raise _unavailable("automation_helper_invalid")
        error = response.get("error")
        if error is not None and (
            not isinstance(error, dict)
            or not isinstance(error.get("code"), str)
            or not isinstance(error.get("safeMessage"), str)
        ):
            raise _unavailable("automation_helper_invalid")
        outcome = response.get("mutationOutcome")
        if outcome is not None and outcome not in {
            "confirmed",
            "failed_before_mutation",
            "outcome_unknown",
        }:
            raise _unavailable("automation_helper_invalid")
        if response.get("result") is not None and not isinstance(response.get("result"), dict):
            raise _unavailable("automation_helper_invalid")


def terminal_permission_failure_summary(
    *,
    code: str,
    safe_message: str,
) -> dict[str, Any]:
    """Return the stable, safe capability shape when the helper cannot answer."""
    helper_state = {
        "automation_helper_missing": "helper_missing",
        "automation_helper_invalid": "helper_invalid",
        "automation_helper_unreachable": "helper_unreachable",
    }.get(code, "unknown_error")
    return {
        "target": "Terminal",
        "helper": {"state": helper_state},
        "accessibility": {"state": "unknown_error"},
        "terminal_automation": {"state": "unknown_error"},
        "terminal_probe": {"state": "unknown_error", "checked_at": None},
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "blocking_reasons": [safe_message],
        "terminal_control_ready": False,
    }


def terminal_permissions_summary(
    *,
    fresh: bool = True,
    client: AutomationHelperClient | None = None,
) -> dict[str, Any]:
    """Read the helper's non-prompting Terminal capability in one shared shape."""
    try:
        response = (client or AutomationHelperClient()).capability(fresh=fresh)
    except AutomationHelperUnavailableError as exc:
        return terminal_permission_failure_summary(
            code=exc.code,
            safe_message=exc.safe_message,
        )
    except Exception:
        return terminal_permission_failure_summary(
            code="unknown_error",
            safe_message="Pairling could not verify Mac permissions.",
        )

    result = response.get("result") if isinstance(response, dict) else None
    capability = (
        result.get("terminal_capability")
        if isinstance(result, dict)
        else None
    )
    if response.get("ok") is True and isinstance(capability, dict):
        summary = dict(capability)
        summary["target"] = "Terminal"
        summary["terminal_control_ready"] = (
            summary.get("terminal_control_ready") is True
        )
        return summary

    error = response.get("error") if isinstance(response, dict) else None
    code = (
        str(error.get("code") or "unknown_error")
        if isinstance(error, dict)
        else "unknown_error"
    )
    safe_message = (
        str(error.get("safeMessage") or "Pairling could not verify Mac permissions.")
        if isinstance(error, dict)
        else "Pairling could not verify Mac permissions."
    )
    return terminal_permission_failure_summary(
        code=code,
        safe_message=safe_message,
    )
