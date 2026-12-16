#!/usr/bin/env python3
"""Daemon-side production publishers for standard Pairling APNs alerts."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable

from push_event_catalog import build_push_event, standard_alert_payload

NOTIFICATION_CONTROL_PROOF_CONTRACT = "pairling.notification-control.v1"


def _sign_notification_control_proof(
    *,
    proof_secret: str,
    control: str,
    action: str,
    nonce: str,
    device_id: str,
    install_id: str,
    session_id: str,
    category: str,
    issued_at: float,
    expires_at: float,
    title: str,
    body: str,
) -> tuple[str, str]:
    visible_digest = hashlib.sha256(f"{title}\0{body}".encode("utf-8")).hexdigest()
    canonical = "\n".join([
        NOTIFICATION_CONTROL_PROOF_CONTRACT,
        control,
        action,
        nonce,
        device_id,
        install_id,
        session_id,
        category,
        f"{issued_at:.3f}",
        f"{expires_at:.3f}",
        visible_digest,
    ])
    signature = hmac.new(
        proof_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return visible_digest, signature


class TurnStateAlertPublisher:
    """Publish attention and turn-done APNs events from turn-state JSON files."""

    def __init__(
        self,
        *,
        turn_state_dir: Path,
        push_dispatcher,
        claude_session_resolver: Callable[[str], str] | None = None,
        device_authorization_fn: Callable[[str], dict[str, Any] | None] | None = None,
        notification_nonce_fn: Callable[[], str] | None = None,
        now_fn=time.time,
        sleep_fn=time.sleep,
        poll_interval: float = 2.0,
        failed_retry_interval: float = 30.0,
        max_state_age_seconds: float = 60 * 60 * 24,
        min_turn_done_seconds: float = 180.0,
        prime_existing: bool = True,
        mac_install_id: str = "",
        suppress_session_fn: Callable[[str], bool] | None = None,
        background_activity_fn: Callable[[str], dict[str, Any] | None] | None = None,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.turn_state_dir = turn_state_dir
        self.push_dispatcher = push_dispatcher
        self.claude_session_resolver = claude_session_resolver or (lambda _uuid: "")
        self.device_authorization_fn = device_authorization_fn
        self.notification_nonce_fn = notification_nonce_fn or (lambda: secrets.token_urlsafe(24))
        self.now_fn = now_fn
        self.sleep_fn = sleep_fn
        self.poll_interval = poll_interval
        self.failed_retry_interval = failed_retry_interval
        self.max_state_age_seconds = max_state_age_seconds
        self.min_turn_done_seconds = min_turn_done_seconds
        self.prime_existing = prime_existing
        self.mac_install_id = _bounded_optional(mac_install_id, 160)
        self.suppress_session_fn = suppress_session_fn
        self.background_activity_fn = background_activity_fn
        self.logger = logger
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_state: dict[str, dict[str, Any]] = {}
        self._waiting_background_sessions: dict[str, dict[str, Any]] = {}
        self._last_attempts: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._dir_cache: tuple[tuple[int, int], list[Path]] | None = None
        self._file_cache: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}
        self._last_prune_at: float = 0.0
        self._primed = not prime_existing

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.run_forever,
            name="pairling-standard-turn-publisher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as exc:  # pragma: no cover - defensive daemon boundary.
                self._log(f"standard turn publisher scan failed: {type(exc).__name__}: {exc}")
            self.sleep_fn(self.poll_interval)

    def scan_once(self) -> list[dict[str, Any]]:
        devices = self._standard_push_devices()
        if not devices:
            return []
        states = self._recent_turn_states()
        if not self._primed:
            self._last_state = {
                item["state_key"]: item["visible"]
                for item in states
            }
            self._primed = True
            return []

        results: list[dict[str, Any]] = []
        seen_state_keys = {item["state_key"] for item in states}
        for key in list(self._last_state):
            if key not in seen_state_keys:
                self._last_state.pop(key, None)

        for item in states:
            previous = self._last_state.get(item["state_key"])
            self._last_state[item["state_key"]] = item["visible"]
            if self.suppress_session_fn is not None and self.suppress_session_fn(str(item.get("session_id") or "")):
                continue
            events = self._events_for_transition(item, previous)
            for event in events:
                for device in devices:
                    if not self._device_wants_event(device, event["kind"], event):
                        continue
                    authorized_event = self._event_for_device(device, event)
                    if authorized_event is None:
                        continue
                    result = self._publish(device["device_id"], authorized_event)
                    if result is not None:
                        results.append(result)
        return results

    def _recent_turn_states(self) -> list[dict[str, Any]]:
        now = float(self.now_fn())
        states: list[dict[str, Any]] = []
        should_prune = (now - self._last_prune_at) >= 600.0
        prune_cutoff = min(now, time.time()) - max(
            7 * 86400.0,
            float(self.max_state_age_seconds) * 4.0,
        )
        recent_cutoff = now - float(self.max_state_age_seconds)
        if should_prune:
            self._last_prune_at = now
        try:
            stat_items: list[tuple[float, tuple[int, int], str]] = []
            live_keys: set[str] = set()
            with os.scandir(self.turn_state_dir) as entries:
                for entry in entries:
                    name = entry.name
                    if not name.endswith(".json") or name.startswith("."):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    mtime = st.st_mtime
                    if should_prune and mtime < prune_cutoff:
                        try:
                            os.unlink(entry.path)
                        except OSError:
                            pass
                        self._file_cache.pop(entry.path, None)
                        continue
                    if mtime < recent_cutoff:
                        continue
                    live_keys.add(entry.path)
                    stat_items.append(
                        (mtime, (int(st.st_mtime_ns), int(st.st_size)), entry.path)
                    )
            if len(self._file_cache) > len(live_keys) + 64:
                for cached_key in list(self._file_cache):
                    if cached_key not in live_keys:
                        self._file_cache.pop(cached_key, None)
            stat_items.sort(key=lambda item: item[0], reverse=True)
        except OSError:
            self._dir_cache = None
            return []
        for _mtime, file_sig, raw_path in stat_items[:300]:
            cache_key = raw_path
            path = Path(raw_path)
            cached = self._file_cache.get(cache_key)
            if cached is not None and cached[0] == file_sig:
                payload: Any = cached[1]
            else:
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    self._file_cache.pop(cache_key, None)
                    continue
                if not isinstance(payload, dict):
                    self._file_cache.pop(cache_key, None)
                    continue
                if len(self._file_cache) >= 512:
                    self._file_cache.clear()
                self._file_cache[cache_key] = (file_sig, payload)
            state = self._visible_state(path, payload)
            if state is not None:
                states.append(state)
        return states

    def _visible_state(self, path: Path, payload: dict[str, Any]) -> dict[str, Any] | None:
        raw_session = str(payload.get("session_id") or path.stem).strip()
        provider, native_id = _parse_session_ref(raw_session)
        if ":" not in raw_session:
            explicit_provider = str(payload.get("provider") or "").strip().lower()
            if _safe_provider_slug(explicit_provider):
                provider = explicit_provider
        if provider == "codex":
            route_id = f"codex:{native_id}"
        else:
            route_id = raw_session
        raw_state = str(payload.get("state") or "idle").strip().lower()
        raw_event = str(payload.get("event") or "").strip().lower()
        started_at = _optional_float(payload.get("started_at"))
        last_update = _optional_float(payload.get("last_update")) or float(self.now_fn())
        visible = {
            "route_id": route_id,
            "raw_state": raw_state,
            "raw_event": raw_event,
            "started_at": started_at,
            "last_update": last_update,
            "provider": provider,
            "tool": _bounded_optional(payload.get("tool"), 80),
            "request_nonce": _bounded_optional(payload.get("request_nonce"), 160),
            "mac_install_id": _bounded_optional(payload.get("mac_install_id"), 160) or self.mac_install_id,
        }
        return {
            "state_key": path.stem,
            "session_id": route_id,
            "visible": visible,
        }

    def _background_activity_for_session(self, session_id: str) -> dict[str, Any] | None:
        if self.background_activity_fn is None:
            return None
        try:
            res = self.background_activity_fn(self._route_session_id_for_event(session_id))
            return res if isinstance(res, dict) else None
        except Exception:
            return None

    def _events_for_transition(self, item: dict[str, Any], previous: dict[str, Any] | None) -> list[dict[str, Any]]:
        visible = item["visible"]
        raw_state = visible["raw_state"]
        raw_event = visible["raw_event"]
        state_key = str(item.get("state_key") or "")
        was_done = bool(previous and _is_done_state(previous.get("raw_state"), previous.get("raw_event")))
        is_done = _is_done_state(raw_state, raw_event)
        events: list[dict[str, Any]] = []
        if not is_done:
            self._waiting_background_sessions.pop(state_key, None)
        elif previous and not was_done:
            started = _optional_float(visible.get("started_at"))
            duration = float(visible.get("last_update") or self.now_fn()) - started if started else 0.0
            bg = self._background_activity_for_session(str(item.get("session_id") or ""))
            if bg and int(bg.get("active_ephemeral_count") or 0) > 0:
                summary = str(bg.get("summary") or "Waiting on background task").strip()
                primary = str(bg.get("primary_label") or "").strip()
                wait_summary = f"{summary}: {primary}" if primary and primary not in summary else summary
                ev = self._event_payload(
                    "waiting_background",
                    item,
                    duration_seconds=duration,
                    waiting_on=wait_summary,
                )
                events.append(ev)
                self._waiting_background_sessions[state_key] = {
                    "started_at": started,
                    "observed_at": float(self.now_fn()),
                }
            else:
                # Emit candidate turn_result for any completed turn; per-device
                # turn_done_min_seconds filtering runs in _device_wants_event.
                ev = self._event_payload("turn_result", item, duration_seconds=duration)
                ev["_duration_seconds"] = duration
                events.append(ev)
        elif is_done and state_key in self._waiting_background_sessions:
            bg = self._background_activity_for_session(str(item.get("session_id") or ""))
            if not bg or int(bg.get("active_ephemeral_count") or 0) == 0:
                wait_meta = self._waiting_background_sessions.pop(state_key, {})
                started = _optional_float(wait_meta.get("started_at")) or _optional_float(visible.get("started_at"))
                duration = float(self.now_fn()) - started if started else 0.0
                ev = self._event_payload("turn_result", item, duration_seconds=duration)
                ev["_duration_seconds"] = duration
                events.append(ev)
        if raw_state in {"attention", "failed"} and (not previous or previous.get("raw_state") != raw_state):
            events.append(self._event_payload("action_required" if raw_state == "attention" else "turn_failed", item))
        return events

    def publish_turn_failed(
        self,
        session_id: str,
        *,
        project: str,
        reason: str,
        observed_at: float,
    ) -> list[dict[str, Any]]:
        payload = self._event_payload(
            "turn_failed",
            {"session_id": session_id, "visible": {"raw_state": "failed", "last_update": observed_at}},
            waiting_on=reason[:160] if reason else "Open the failed turn.",
            project=project,
        )
        results: list[dict[str, Any]] = []
        for device in self._standard_push_devices():
            authorized = self._event_for_device(device, payload)
            result = self._publish(device["device_id"], authorized) if authorized else None
            if result is not None:
                results.append(result)
        return results

    def publish_file_changed(
        self,
        session_id: str,
        *,
        project: str,
        file_count: int = 1,
        summary: str = "",
        observed_at: float,
    ) -> list[dict[str, Any]]:
        now = float(self.now_fn())
        debounce_key = f"file_changed:{session_id}"
        last_sent = float(getattr(self, "_event_debounce", {}).get(debounce_key, 0.0))
        if now - last_sent < 60.0:
            return []
        if not hasattr(self, "_event_debounce"):
            self._event_debounce: dict[str, float] = {}
        self._event_debounce[debounce_key] = now
        route_session = self._route_session_id_for_event(session_id)
        provider, native_id = _parse_session_ref(route_session)
        label = f"{file_count} files" if file_count != 1 else "1 file"
        cleaned_summary = str(summary or "").strip()
        result_summary = (
            cleaned_summary[:160]
            if cleaned_summary
            else f"Modified {label} in {project or 'project'}."
        )
        event = build_push_event(
            event_id=f"push_file_{_stable_hash({'s': route_session, 't': int(now // 60)})[:20]}",
            kind="file_changed",
            source="session-events",
            provider=provider,
            session_id=route_session,
            project=project,
            observed_at=observed_at,
            phase="tool",
            result_summary=result_summary,
            action_route="pairling://session/" + route_session,
        )
        payload = standard_alert_payload(event)
        payload.update({
            "kind": "file_changed",
            "session_id": native_id,
            "provider": provider,
            "project": project[:60],
            "collapse_id": event.collapse_id,
            "dedupe_key": event.dedupe_key,
        })
        if self.mac_install_id:
            payload["mac_install_id"] = self.mac_install_id
        results: list[dict[str, Any]] = []
        for device in self._standard_push_devices():
            if not device.get("file_changes_enabled", False):
                continue
            authorized = self._event_for_device(device, payload)
            result = self._publish(device["device_id"], authorized) if authorized else None
            if result is not None:
                results.append(result)
        return results

    def publish_deploy_result(
        self,
        session_id: str,
        *,
        project: str,
        build_label: str,
        summary: str,
        observed_at: float,
    ) -> list[dict[str, Any]]:
        route_session = self._route_session_id_for_event(session_id)
        provider, native_id = _parse_session_ref(route_session)
        event = build_push_event(
            event_id=f"push_deploy_{_stable_hash({'s': route_session, 'b': build_label, 't': int(observed_at)})[:20]}",
            kind="deploy_result",
            source="session-events",
            provider=provider,
            session_id=route_session,
            project=project,
            observed_at=observed_at,
            phase="done",
            build_label=build_label[:60],
            result_summary=summary[:120],
            action_route="pairling://session/" + route_session,
        )
        payload = standard_alert_payload(event)
        payload.update({
            "kind": "deploy_result",
            "session_id": native_id,
            "provider": provider,
            "project": project[:60],
            "build_label": event.build_label,
            "result_summary": event.result_summary,
            "collapse_id": event.collapse_id,
            "dedupe_key": event.dedupe_key,
        })
        if self.mac_install_id:
            payload["mac_install_id"] = self.mac_install_id
        results: list[dict[str, Any]] = []
        for device in self._standard_push_devices():
            if not device.get("deploy_results_enabled", True):
                continue
            authorized = self._event_for_device(device, payload)
            result = self._publish(device["device_id"], authorized) if authorized else None
            if result is not None:
                results.append(result)
        return results

    def publish_tool_risk(
        self,
        session_id: str,
        *,
        project: str,
        tool: str,
        risk_summary: str,
        observed_at: float,
    ) -> list[dict[str, Any]]:
        route_session = self._route_session_id_for_event(session_id)
        provider, native_id = _parse_session_ref(route_session)
        event = build_push_event(
            event_id=f"push_risk_{_stable_hash({'s': route_session, 'tool': tool, 't': int(observed_at)})[:20]}",
            kind="tool_risk",
            source="session-events",
            provider=provider,
            session_id=route_session,
            project=project,
            observed_at=observed_at,
            phase="risk",
            current_step=tool[:60],
            risk_summary=risk_summary[:120],
            action_route="pairling://session/" + route_session,
        )
        payload = standard_alert_payload(event)
        payload.update({
            "kind": "tool_risk",
            "session_id": native_id,
            "provider": provider,
            "project": project[:60],
            "risk_summary": event.risk_summary,
            "collapse_id": event.collapse_id,
            "dedupe_key": event.dedupe_key,
        })
        if self.mac_install_id:
            payload["mac_install_id"] = self.mac_install_id
        results: list[dict[str, Any]] = []
        for device in self._standard_push_devices():
            if not device.get("tool_risk_enabled", True):
                continue
            authorized = self._event_for_device(device, payload)
            result = self._publish(device["device_id"], authorized) if authorized else None
            if result is not None:
                results.append(result)
        return results

    def publish_waiting(self, session_id: str, *, waiting_on: str, project: str,
                        observed_at: float,
                        title: str = "A session is waiting on you") -> list[dict[str, Any]]:
        """Alert each phone that takes alerts that a session has started
        waiting on its person: a question, a prompt only they can answer, or
        a turn that stopped on an error. The alert is named by the session and
        the moment the wait began, so one wait alerts once."""
        payload = self._event_payload(
            "action_required",
            {"session_id": session_id, "visible": {
                "raw_state": "attention", "last_update": observed_at,
            }},
            waiting_on=waiting_on,
            project=project,
        )
        payload["title"] = title
        results: list[dict[str, Any]] = []
        for device in self._standard_push_devices():
            authorized = self._event_for_device(device, payload)
            result = self._publish(device["device_id"], authorized) if authorized else None
            if result is not None:
                results.append(result)
        return results

    def _event_payload(self, kind: str, item: dict[str, Any], *, duration_seconds: float | None = None,
                       waiting_on: str | None = None, project: str | None = None) -> dict[str, Any]:
        visible = item["visible"]
        session_id = self._route_session_id_for_event(item["session_id"])
        digest = _stable_hash({
            "kind": kind,
            "session_id": session_id,
            "last_update": int(float(visible.get("last_update") or self.now_fn())),
            "state": visible.get("raw_state"),
        })[:24]
        if kind == "turn_result":
            minutes = max(3, int(round((duration_seconds or 0) / 60)))
            result_summary = f"Turn finished after about {minutes} minutes"
            required_action = None
            risk_summary = None
        elif kind == "waiting_background":
            result_summary = (waiting_on or "Waiting on background work to finish.")[:120]
            required_action = None
            risk_summary = None
        else:
            result_summary = None
            required_action = (
                (waiting_on or "A session is waiting for your decision.")
                if kind == "action_required" else "Open the failed turn."
            )
            risk_summary = "The session reported failure." if kind == "turn_failed" else None
        parsed_provider, native_id = _parse_session_ref(session_id)
        visible_provider = str(visible.get("provider") or "").strip().lower()
        provider = visible_provider if _safe_provider_slug(visible_provider) else parsed_provider
        event = build_push_event(
            event_id=f"push_auto_{kind}_{digest}",
            kind=kind,
            source="turn-state",
            provider=provider,
            session_id=session_id,
            project=project,
            observed_at=float(visible.get("last_update") or self.now_fn()),
            phase="done" if kind == "turn_result" else ("waiting" if kind == "waiting_background" else ("failed" if kind == "turn_failed" else "attention")),
            current_step=visible.get("tool"),
            result_summary=result_summary,
            required_action=required_action,
            risk_summary=risk_summary,
            action_route="pairling://session/" + session_id,
        )
        payload = standard_alert_payload(event)
        payload.update({
            "result_summary": event.result_summary,
            "required_action": event.required_action,
            "risk_summary": event.risk_summary,
            "phase": event.phase,
            "collapse_id": event.collapse_id,
            "dedupe_key": event.dedupe_key,
            "kind": kind,
            "session_id": native_id,
            "provider": provider,
        })
        if kind == "action_required" and visible.get("request_nonce"):
            payload["request_nonce"] = visible.get("request_nonce")
            payload["wait_id"] = visible.get("request_nonce")
        if visible.get("tool") and kind in {"action_required", "tool_risk"}:
            payload["permission_tool"] = visible.get("tool")
        if kind in {"action_required", "tool_risk"} and risk_summary:
            payload["permission_risk"] = risk_summary
        if self.mac_install_id:
            payload["mac_install_id"] = self.mac_install_id
        return payload

    def _route_session_id_for_event(self, session_id: str) -> str:
        provider, native_id = _parse_session_ref(session_id)
        if provider == "claude" and native_id:
            resolved = self.claude_session_resolver(native_id)
            if resolved:
                return f"claude:{resolved}"
        if provider == "codex" and native_id:
            return f"codex:{native_id}"
        return session_id

    def _standard_push_devices(self) -> list[dict[str, Any]]:
        try:
            status = self.push_dispatcher.status()
        except Exception as exc:
            self._log(f"push status unavailable for standard turn publisher: {type(exc).__name__}: {exc}")
            return []
        if not _provider_can_deliver(status):
            return []
        devices = status.get("devices") if isinstance(status, dict) else []
        out: list[dict[str, Any]] = []
        for device in devices if isinstance(devices, list) else []:
            if isinstance(device, dict) and device.get("standard_push_enabled") and device.get("device_id"):
                out.append(device)
        return out

    def _device_wants_event(self, device: dict[str, Any], kind: str, event: dict[str, Any] | None = None) -> bool:
        if kind == "turn_result":
            if not device.get("turn_done_enabled"):
                return False
            if isinstance(event, dict) and "_duration_seconds" in event:
                min_secs = device.get("turn_done_min_seconds")
                threshold = float(min_secs) if isinstance(min_secs, (int, float)) else float(self.min_turn_done_seconds)
                if float(event.get("_duration_seconds") or 0.0) < threshold:
                    return False
            return True
        if kind == "file_changed":
            return bool(device.get("file_changes_enabled", False))
        if kind == "deploy_result":
            return bool(device.get("deploy_results_enabled", True))
        if kind == "tool_risk":
            return bool(device.get("tool_risk_enabled", True))
        return True

    def _event_for_device(
        self,
        device: dict[str, Any],
        event: dict[str, Any],
    ) -> dict[str, Any] | None:
        personalized = dict(event)
        personalized.pop("_duration_seconds", None)
        if device.get("hide_lock_screen_details") and personalized.get("kind") != "push_diagnostic":
            kind = str(personalized.get("kind") or "")
            if kind == "action_required":
                personalized["title"] = "Pairling needs your decision"
                personalized["body"] = "Open Pairling or use the controls below."
            elif kind == "turn_failed":
                personalized["title"] = "Pairling turn failed"
                personalized["body"] = "Open Pairling to review the failure."
            elif kind == "turn_result":
                personalized["title"] = "Pairling turn finished"
                personalized["body"] = "Open Pairling to review the result."
            elif kind == "waiting_background":
                personalized["title"] = "Waiting on background task"
                personalized["body"] = "Open Pairling to inspect active background work."
            elif kind == "tool_risk":
                personalized["title"] = "Pairling tool risk"
                personalized["body"] = "Open Pairling to review the flagged tool action."
            elif kind == "deploy_result":
                personalized["title"] = "Pairling deploy result"
                personalized["body"] = "Open Pairling to review the result."
            elif kind == "file_changed":
                personalized["title"] = "Pairling files updated"
                personalized["body"] = "Open Pairling to review file changes."
        requires_decision = personalized.get("kind") == "action_required" and bool(personalized.get("request_nonce"))
        supports_interrupt_action = personalized.get("kind") in {"action_required", "turn_failed", "tool_risk"}
        if not requires_decision and not supports_interrupt_action:
            return personalized
        if self.device_authorization_fn is None:
            return None if requires_decision else personalized

        device_id = str(device.get("device_id") or "")
        try:
            authorization = self.device_authorization_fn(device_id)
        except Exception:
            return None if requires_decision else personalized
        if not isinstance(authorization, dict):
            return None if requires_decision else personalized
        scopes = frozenset(authorization.get("scopes") or ())
        install_id = str(authorization.get("install_id") or "")
        proof_secret = str(authorization.get("proof_secret") or "")
        event_install_id = str(personalized.get("mac_install_id") or "")
        if not device_id or not install_id or event_install_id != install_id:
            return None if requires_decision else personalized

        issued_at = float(self.now_fn())
        expires_at = issued_at + 120.0
        credential_expires_at = authorization.get("credential_expires_at")
        if credential_expires_at is not None:
            try:
                expires_at = min(expires_at, float(credential_expires_at))
            except (TypeError, ValueError, OverflowError):
                return None if requires_decision else personalized
        if expires_at <= issued_at:
            return None if requires_decision else personalized

        provider = str(personalized.get("provider") or "").strip()
        native_id = str(personalized.get("session_id") or "").strip()
        full_session_id = f"{provider}:{native_id}" if provider and native_id and ":" not in native_id else native_id
        bounded_title = str(personalized.get("title") or "Pairling needs approval")[:90]
        bounded_body = str(personalized.get("body") or "Review the requested action before work continues.")[:220]
        personalized["title"] = bounded_title
        personalized["body"] = bounded_body
        effective_category = "PAIRLING_SESSION_ATTENTION"

        if requires_decision:
            if "approval:decide" not in scopes:
                return None
            effective_category = "PAIRLING_APPROVAL_DECISION"
            request_nonce = str(personalized.get("request_nonce") or "")
            personalized.update({
                "category": effective_category,
                "authorization_contract": "pairling.authorization.v1",
                "authorization_control": "approval.decide",
                "authorization_device_id": device_id,
                "authorization_install_id": install_id,
                "authorization_session_id": full_session_id,
                "authorization_issued_at": issued_at,
                "authorization_expires_at": expires_at,
            })
            if proof_secret and full_session_id and request_nonce:
                vis_digest, sig = _sign_notification_control_proof(
                    proof_secret=proof_secret,
                    control="approval.decide",
                    action="decide",
                    nonce=request_nonce,
                    device_id=device_id,
                    install_id=install_id,
                    session_id=full_session_id,
                    category=effective_category,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    title=bounded_title,
                    body=bounded_body,
                )
                personalized.update({
                    "authorization_proof_contract": NOTIFICATION_CONTROL_PROOF_CONTRACT,
                    "authorization_visible_digest": vis_digest,
                    "authorization_signature": sig,
                })

        if supports_interrupt_action and "session:signal" in scopes:
            nonce = _bounded_optional(self.notification_nonce_fn(), 256)
            if full_session_id and nonce:
                personalized.update({
                    "notification_action_nonce": nonce,
                    "notification_action_contract": "pairling.authorization.v1",
                    "notification_action_control": "session.interrupt",
                    "notification_action_device_id": device_id,
                    "notification_action_install_id": install_id,
                    "notification_action_session_id": full_session_id,
                    "notification_action_action": "interrupt",
                    "notification_action_issued_at": issued_at,
                    "notification_action_expires_at": expires_at,
                })
                if proof_secret:
                    vis_digest, sig = _sign_notification_control_proof(
                        proof_secret=proof_secret,
                        control="session.interrupt",
                        action="interrupt",
                        nonce=nonce,
                        device_id=device_id,
                        install_id=install_id,
                        session_id=full_session_id,
                        category=effective_category,
                        issued_at=issued_at,
                        expires_at=expires_at,
                        title=bounded_title,
                        body=bounded_body,
                    )
                    personalized.update({
                        "notification_action_proof_contract": NOTIFICATION_CONTROL_PROOF_CONTRACT,
                        "notification_action_visible_digest": vis_digest,
                        "notification_action_signature": sig,
                    })
        return personalized

    def _publish(self, device_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        key = (device_id, payload["kind"], payload["event_id"])
        now = float(self.now_fn())
        previous = self._last_attempts.get(key)
        if previous and previous.get("ok"):
            return None
        if previous and now - float(previous.get("attempted_at") or 0) < self.failed_retry_interval:
            return None
        delivery = self.push_dispatcher.record_event(device_id=device_id, payload=payload)
        self._last_attempts[key] = {
            "attempted_at": now,
            "ok": bool(delivery.get("ok")),
        }
        return delivery

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)


class MacHealthAlertPublisher:
    """Publish a bounded Mac-health alert when coordinator readiness becomes unsafe."""

    def __init__(
        self,
        *,
        push_dispatcher,
        health_snapshot_fn: Callable[[], dict[str, Any]],
        now_fn=time.time,
        sleep_fn=time.sleep,
        poll_interval: float = 30.0,
        cooldown_seconds: float = 30 * 60,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.push_dispatcher = push_dispatcher
        self.health_snapshot_fn = health_snapshot_fn
        self.now_fn = now_fn
        self.sleep_fn = sleep_fn
        self.poll_interval = poll_interval
        self.cooldown_seconds = cooldown_seconds
        self.logger = logger
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_signature: str | None = None
        self._last_sent_at: dict[tuple[str, str], float] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.run_forever,
            name="pairling-mac-health-publisher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as exc:  # pragma: no cover - defensive daemon boundary.
                self._log(f"mac health publisher scan failed: {type(exc).__name__}: {exc}")
            self.sleep_fn(self.poll_interval)

    def scan_once(self) -> list[dict[str, Any]]:
        devices = self._standard_push_devices()
        if not devices:
            return []
        health = self.health_snapshot_fn()
        coordinator = health.get("coordinator") if isinstance(health.get("coordinator"), dict) else {}
        readiness = str(coordinator.get("readiness") or "unknown")[:40]
        severity = str(coordinator.get("severity") or readiness)[:40]
        summary = str(coordinator.get("summary") or "The paired Mac helper needs attention.")[:180]
        unsafe = not bool(health.get("ok")) or readiness not in {"ready", "warning"}
        observed_at = float(self.now_fn())
        signature, payload = self._alert_payload(
            readiness=readiness,
            severity=severity,
            summary=summary,
            observed_at=observed_at,
        )
        if not unsafe:
            self._last_signature = signature
            return []
        if signature == self._last_signature:
            return []
        self._last_signature = signature
        results: list[dict[str, Any]] = []
        for device in devices:
            key = (device["device_id"], signature)
            now = float(self.now_fn())
            if now - float(self._last_sent_at.get(key) or 0) < self.cooldown_seconds:
                continue
            delivery = self.push_dispatcher.record_event(device_id=device["device_id"], payload=payload)
            self._last_sent_at[key] = now
            results.append(delivery)
        return results

    @staticmethod
    def _alert_payload(
        *,
        readiness: str,
        severity: str,
        summary: str,
        observed_at: float,
    ) -> tuple[str, dict[str, Any]]:
        state_signature = _stable_hash({
            "readiness": readiness,
            "severity": severity,
            "summary": summary,
        })
        dedupe_key = state_signature[:32]
        collapse_id = f"pairling.mac_route_risk.{dedupe_key}"

        def build_payload(event_id: str) -> dict[str, Any]:
            event = build_push_event(
                event_id=event_id,
                kind="mac_route_risk",
                source="mac-health",
                observed_at=observed_at,
                phase="stale",
                risk_level="critical" if severity == "critical" else "warning",
                risk_summary=summary,
                route_health=readiness,
                action_route="pairling://health",
                dedupe_key=dedupe_key,
                collapse_id=collapse_id,
            )
            payload = standard_alert_payload(event)
            payload.update({
                # The relay's name for it; see ALERT_PAIRLING_EXTRA_KEYS.
                "health_posture": readiness,
                "health_severity": severity,
                "health_summary": summary,
                "phase": "risk",
                "route_health": event.route_health,
                "collapse_id": event.collapse_id,
                "dedupe_key": event.dedupe_key,
            })
            return payload

        provisional = build_payload("push_auto_mac_health_" + state_signature[:24])
        identity = {
            key: value
            for key, value in provisional.items()
            if key not in {"event_id", "observed_at", "collapse_id", "dedupe_key"}
        }
        content_signature = _stable_hash(identity)
        return content_signature, build_payload(
            "push_auto_mac_health_" + content_signature[:24]
        )

    def _standard_push_devices(self) -> list[dict[str, Any]]:
        try:
            status = self.push_dispatcher.status()
        except Exception as exc:
            self._log(f"push status unavailable for mac health publisher: {type(exc).__name__}: {exc}")
            return []
        if not _provider_can_deliver(status):
            return []
        devices = status.get("devices") if isinstance(status, dict) else []
        return [
            item for item in devices if isinstance(item, dict)
            and item.get("standard_push_enabled")
            and item.get("device_id")
        ]

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)


class SentinelBackgroundEvaluator:
    """Periodically evaluate worker/token sentinel state for opted-in devices."""

    def __init__(
        self,
        *,
        sentinel_center,
        push_dispatcher,
        worker_stats_fn: Callable[[], dict[str, Any]],
        human_idle_minutes_fn: Callable[[], float | None] | None = None,
        token_sessions_fn: Callable[[], list[dict[str, Any]]] | None = None,
        now_fn=time.time,
        sleep_fn=time.sleep,
        poll_interval: float = 60.0,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.sentinel_center = sentinel_center
        self.push_dispatcher = push_dispatcher
        self.worker_stats_fn = worker_stats_fn
        self.human_idle_minutes_fn = human_idle_minutes_fn or (lambda: None)
        self.token_sessions_fn = token_sessions_fn or (lambda: [])
        self.now_fn = now_fn
        self.sleep_fn = sleep_fn
        self.poll_interval = poll_interval
        self.logger = logger
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.run_forever,
            name="pairling-sentinel-publisher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as exc:  # pragma: no cover - defensive daemon boundary.
                self._log(f"sentinel publisher scan failed: {type(exc).__name__}: {exc}")
            self.sleep_fn(self.poll_interval)

    def scan_once(self) -> list[dict[str, Any]]:
        devices = self._sentinel_devices()
        if not devices:
            return []
        worker_stats = self.worker_stats_fn()
        token_sessions = self.token_sessions_fn()
        human_idle = self.human_idle_minutes_fn()
        results: list[dict[str, Any]] = []
        for device in devices:
            results.append(self.sentinel_center.evaluate_now(
                worker_stats=worker_stats,
                token_sessions=token_sessions,
                human_idle_minutes=human_idle,
                device_id=device["device_id"],
                force=False,
            ))
        return results

    def _sentinel_devices(self) -> list[dict[str, Any]]:
        try:
            status = self.push_dispatcher.status()
        except Exception as exc:
            self._log(f"push status unavailable for sentinel publisher: {type(exc).__name__}: {exc}")
            return []
        if not _provider_can_deliver(status):
            return []
        devices = status.get("devices") if isinstance(status, dict) else []
        return [
            item for item in devices if isinstance(item, dict)
            and item.get("standard_push_enabled")
            and item.get("worker_sentinel_enabled")
            and item.get("device_id")
        ]

    def _log(self, message: str) -> None:
        if self.logger:
            self.logger(message)


def _safe_provider_slug(value: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", str(value or "")))


def _parse_session_ref(session_id: str) -> tuple[str, str]:
    text = str(session_id or "").strip()
    if ":" in text:
        raw_provider, native_id = text.split(":", 1)
        provider = raw_provider.strip().lower()
        if _safe_provider_slug(provider) and _safe_stem(native_id):
            return provider, native_id
    if _safe_stem(text):
        return "claude", text
    return "claude", ""


def _provider_can_deliver(status: dict[str, Any]) -> bool:
    provider = status.get("provider") if isinstance(status, dict) else None
    return not isinstance(provider, dict) or bool(provider.get("configured"))


def _safe_stem(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,180}", str(value or "")))


def _is_done_state(raw_state: Any, raw_event: Any) -> bool:
    state = str(raw_state or "").strip().lower()
    event = str(raw_event or "").strip().lower()
    return state in {"idle", "done", "completed"} or event in {"stop", "session_end"}


def _optional_float(value: Any) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _bounded_optional(value: Any, limit: int) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    return text[:limit]


def _stable_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
