"""Generic strictly typed dispatch helpers for repetitive satellite routes.

Collapses exact-duplicate handler families in pairlingd.py:
- /workstate-feed, /model-status, /substrate-status, /substrate-feed (4 -> 1)
- /push/preferences, /push/test, /push/live-activity-token, /push/live-activity-test (4 -> 1)
- /aperture-cli/status, /aperture-cli/providers, /aperture-cli/launch-contexts (3 -> 1)
- /safety/request-activation, /safety/open-full-disk-access (2 -> 1)
Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

type QueryMap = dict[str, list[str]]


class JsonReplyHandler(Protocol):
    def send_error(self, code: int, message: str | None = None) -> None: ...


def _send_handler_json(  # allow-wire-dict
    handler: object,
    payload: dict[str, object],
    *,
    status: int | None = None,
) -> None:
    fn = cast(Callable[..., None], getattr(handler, "_send_json"))
    if status is None:
        fn(payload)
    else:
        fn(payload, status=status)


class ErrorReplyFn(Protocol):
    def __call__(self, handler: object, status: int, code: str, message: str) -> None: ...


def parse_substrate_query(q: QueryMap, *, default_since: str) -> tuple[str, str, int, list[str]] | str:
    """Parse common `(run, since, limit, event_types)` query args or return error text."""
    run = q.get("run", [""])[0].strip()
    if not run:
        return "run is required"
    since = q.get("since", [default_since])[0]
    try:
        limit = int(q.get("limit", ["50"])[0])
    except ValueError:
        return "limit must be an integer"
    event_types: list[str] = []
    for raw_value in q.get("type", []):
        event_types.extend(part.strip() for part in raw_value.split(",") if part.strip())
    return run, since, limit, event_types


def serve_substrate_endpoint(  # allow-wire-dict
    handler: JsonReplyHandler,
    q: QueryMap,
    *,
    default_since: str,
    fetcher: Callable[..., dict[str, object]],
    error_type: type[Exception],
    with_event_types: bool = False,
) -> None:
    parsed = parse_substrate_query(q, default_since=default_since)
    if isinstance(parsed, str):
        handler.send_error(400, parsed)
        return
    run, since, limit, event_types = parsed
    try:
        if with_event_types:
            payload = fetcher(run, since=since, limit=limit, event_types=event_types)
        else:
            payload = fetcher(run, since=since, limit=limit)
    except error_type as exc:
        handler.send_error(502, str(exc))
        return
    _send_handler_json(handler, payload)


def serve_aperture_read(  # allow-wire-dict
    handler: JsonReplyHandler,
    *,
    reply_error: ErrorReplyFn,
    loader: Callable[..., dict[str, object]] | None,
    home: Path,
    env: Mapping[str, str] | None = None,
) -> None:
    if loader is None:
        reply_error(handler, 503, "aperture_cli_integration_unavailable", "Aperture CLI integration is unavailable")
        return
    _send_handler_json(handler, loader(home=home, env=os.environ if env is None else env))


def serve_safety_action(  # allow-wire-dict
    handler: JsonReplyHandler,
    *,
    reply_error: ErrorReplyFn,
    bridge: object | None,
    action: Callable[[], dict[str, object]],
    failure_status: int,
) -> None:
    if bridge is None:
        reply_error(handler, 503, "safety_unavailable", "Safety monitor bridge is unavailable")
        return
    result = action()
    _send_handler_json(handler, result, status=200 if result.get("ok") else failure_status)


def serve_device_push_action(  # allow-wire-dict
    handler: JsonReplyHandler,
    *,
    reply_error: ErrorReplyFn,
    dispatcher: object | None,
    read_json: Callable[[], dict[str, object]],
    resolve_device: Callable[[object], str | None],
    action: Callable[[str, dict[str, object]], dict[str, object]],
    error_type: type[Exception],
    failure_status: int | None = None,
) -> None:
    if dispatcher is None:
        reply_error(handler, 503, "push_unavailable", "Push dispatcher is unavailable")
        return
    try:
        payload = read_json()
        device_id = resolve_device(payload.get("device_id"))
        if device_id is None:
            return
        result = action(device_id, payload)
    except (ValueError, json.JSONDecodeError) as exc:
        reply_error(handler, 400, "bad_request", str(exc))
        return
    except error_type as exc:
        status_val = getattr(exc, "status", 500)
        code_val = getattr(exc, "code", "push_error")
        msg_val = getattr(exc, "message", str(exc))
        reply_error(
            handler,
            status_val if isinstance(status_val, int) else 500,
            str(code_val),
            str(msg_val),
        )
        return
    if failure_status is None:
        _send_handler_json(handler, result)
    else:
        _send_handler_json(handler, result, status=200 if result.get("ok") else failure_status)


def mirror_cached_summary(state_path: Path, *, contract_version: str) -> dict[str, object]:  # allow-wire-dict
    """Read cached project-mirror summary JSON, returning misconfigured fallback on miss."""
    with suppress(OSError, ValueError, json.JSONDecodeError):
        parsed = cast(object, json.loads(state_path.read_text()))
        if isinstance(parsed, Mapping):
            summary = cast(Mapping[str, object], parsed).get("summary")
            if isinstance(summary, Mapping):
                return dict(cast(Mapping[str, object], summary))
    return {
        "contract_version": contract_version,
        "status": "misconfigured",
        "ready": 0,
        "syncing": 0,
        "offline": 0,
        "conflicted": 0,
        "total": 0,
        "updated_at": None,
        "summary": "Project mirror state has not been initialized.",
    }


def mirror_cli_json(  # allow-wire-dict
    cli_path: Path,
    args: Sequence[str],
    *,
    contract_version: str,
    timeout: int = 45,
) -> tuple[int, dict[str, object]]:
    """Invoke companion-mirror CLI and parse JSON stdout with structured failure fallback."""
    if not cli_path.exists():
        return 127, {
            "ok": False,
            "contract_version": contract_version,
            "error": f"mirror CLI missing: {cli_path}",
        }
    try:
        proc = subprocess.run(
            [sys.executable, str(cli_path), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001 - subprocess timeout/OS failure maps to JSON error
        return 1, {
            "ok": False,
            "contract_version": contract_version,
            "error": f"{type(exc).__name__}: {exc}",
        }
    try:
        parsed = cast(object, json.loads(proc.stdout or "{}"))
        payload: dict[str, object] = (
            dict(cast(Mapping[str, object], parsed))
            if isinstance(parsed, Mapping)
            else {"ok": False, "contract_version": contract_version, "error": "invalid mirror payload"}
        )
    except json.JSONDecodeError:
        payload = {
            "ok": False,
            "contract_version": contract_version,
            "error": (proc.stderr or proc.stdout or "mirror command produced invalid JSON")[:2000],
        }
    if proc.returncode != 0 and "ok" not in payload:
        payload["ok"] = False
    if proc.stderr and "stderr" not in payload:
        payload["stderr"] = proc.stderr.strip()[:2000]
    return proc.returncode, payload


def _write_raw_json(handler: object, status: int, payload: Mapping[str, object], *, compact: bool) -> None:
    body = (
        json.dumps(dict(payload), separators=(",", ":")).encode()
        if compact
        else json.dumps(dict(payload)).encode()
    )
    cast(Callable[[int], None], getattr(handler, "send_response"))(status)
    send_hdr = cast(Callable[[str, str], None], getattr(handler, "send_header"))
    send_hdr("Content-Type", "application/json")
    send_hdr("Content-Length", str(len(body)))
    cast(Callable[[], None], getattr(handler, "end_headers"))()
    wfile = cast(object, getattr(handler, "wfile"))
    _ = cast(Callable[[bytes], int], getattr(wfile, "write"))(body)


type MirrorCliRunner = Callable[[Sequence[str], int], tuple[int, Mapping[str, object]]]


def _send_handler_mapping(
    handler: object, payload: Mapping[str, object], *, status: int | None = None,
) -> None:
    _send_handler_json(handler, dict(payload), status=status)


def serve_mirror_query(
    handler: object,
    q: QueryMap,
    *,
    subcommand: str,
    ok_codes: tuple[int, ...],
    require_projects_on_error: bool,
    run_cli: MirrorCliRunner,
) -> None:
    """Serve GET /mirror/status or /mirror/conflicts."""
    project = (q.get("project") or [None])[0]
    args = [subcommand]
    if project:
        args.extend(["--project", project])
    code, payload = run_cli(args, 45)
    failed = code not in ok_codes and (not require_projects_on_error or not payload.get("projects"))
    if failed:
        _write_raw_json(handler, 502, payload, compact=True)
        return
    _send_handler_mapping(handler, payload)


def serve_mirror_projects(
    handler: object,
    *,
    state_path: Path,
    contract_version: str,
    run_cli: MirrorCliRunner,
    now_ts: float,
) -> None:
    """Serve GET /mirror/projects from cached state with CLI fallback."""
    state: Mapping[str, object] | None = None
    with suppress(OSError, ValueError, json.JSONDecodeError):
        parsed = cast(object, json.loads(state_path.read_text()))
        if isinstance(parsed, Mapping):
            state = cast(Mapping[str, object], parsed)
    if state is None:
        code, state = run_cli(["status"], 45)
        if code != 0 and not state.get("projects"):
            _write_raw_json(handler, 502, state, compact=False)
            return
    _send_handler_json(handler, {
        "contract_version": contract_version,
        "summary": state.get("summary"),
        "projects": state.get("projects"),
        "ts": now_ts,
    })


def serve_mirror_mutation(
    handler: JsonReplyHandler,
    q: QueryMap,
    *,
    subcommand: str,
    read_body: Callable[[], bytes],
    run_cli: MirrorCliRunner,
    with_timeout: bool = False,
) -> None:
    """Serve POST /mirror/flush or /mirror/resume."""
    try:
        parsed = cast(object, json.loads(read_body() or b"{}"))
        payload: Mapping[str, object] = (
            cast(Mapping[str, object], parsed) if isinstance(parsed, Mapping) else {}
        )
    except json.JSONDecodeError:
        handler.send_error(400, "body must be JSON")
        return
    project = str(payload.get("project") or (q.get("project") or [""])[0] or "").strip()
    args = [subcommand]
    cli_timeout = 60
    if with_timeout:
        raw_t = payload.get("timeout") or (q.get("timeout") or ["60"])[0] or 60
        timeout = int(raw_t) if isinstance(raw_t, (int, float, str)) and not isinstance(raw_t, bool) else 60
        clamped = max(10, min(timeout, 300))
        args.extend(["--timeout", str(clamped)])
        cli_timeout = max(20, min(timeout + 20, 330))
    if project:
        args.extend(["--project", project])
    else:
        args.append("--all")
    code, result = run_cli(args, cli_timeout)
    if code != 0:
        _write_raw_json(handler, 409, result, compact=False)
        return
    _send_handler_mapping(handler, result)


def validate_safety_ack_ids(
    payload: Mapping[str, object],
    *,
    max_ids: int,
    max_id_bytes: int,
    visible_events: Sequence[object],
) -> list[str] | tuple[int, str, str]:
    """Validate /safety/ack ID list against bounds, uniqueness, and live visible events."""
    raw_ids = payload.get("ids")
    if not isinstance(raw_ids, list) or not raw_ids:
        return 400, "bad_request", "ids must be a non-empty list."
    ids_list = cast(list[object], raw_ids)
    if len(ids_list) > max_ids:
        return 400, "too_many_ids", f"At most {max_ids} safety event IDs may be acknowledged at once."
    normalized: list[str] = []
    for value in ids_list:
        if not isinstance(value, str):
            return 400, "bad_request", "Every safety event ID must be a string."
        event_id = value.strip()
        if not event_id or len(event_id.encode("utf-8")) > max_id_bytes:
            return 400, "bad_request", "A safety event ID is empty or too large."
        normalized.append(event_id)
    if len(set(normalized)) != len(normalized):
        return 400, "duplicate_ids", "Safety event IDs must be unique."
    visible_ids = {
        str(cast(Mapping[str, object], event).get("id") or "")
        for event in visible_events
        if isinstance(event, Mapping) and cast(Mapping[str, object], event).get("id")
    }
    if any(event_id not in visible_ids for event_id in normalized):
        return 409, "unknown_safety_event", "One or more safety events are no longer visible."
    return normalized
