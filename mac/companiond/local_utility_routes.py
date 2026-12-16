"""Aperture CLI open, LLM one-shot/SSE routes, and /corpus transcript inventory."""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

from phone_tools_routes import send_error_compat, send_json_compat

type _DirRow = MutableMapping[str, object]


class _AuthorizedPathLike(Protocol):
    path: Path
    root: Path

_TTY_PATH_RE = re.compile(r"/dev/ttys[0-9]{3,}")
_UNSET = object()


def _text(value: object) -> str:
    return str(value or "").strip()


class _WFileLike(Protocol):
    def write(self, data: bytes) -> object: ...
    def flush(self) -> object: ...


def _read_body_compat(handler: object) -> bytes:
    read_fn = cast(Callable[[], bytes], getattr(handler, "_read_body"))
    return read_fn()


def handle_aperture_cli_open(
    handler: object,
    *,
    home: Path,
    begin_receipted_mutation: Callable[..., Mapping[str, object] | None],
    finalize_receipted_mutation: Callable[..., object],
    status_payload_fn: Callable[..., Mapping[str, object]] | None,
    inject_rate_check: Callable[[str], tuple[bool, int]],
    start_terminal_session: Callable[[str, str], Mapping[str, object]],
    reply_error: Callable[..., None],
    time_now: Callable[[], float],
) -> None:
    receipt_context = begin_receipted_mutation(
        handler,
        receipt_scope="aperture:open",
        action_kind="aperture_cli_open",
        material={"operation": "open_aperture_cli"},
        action_label="Aperture CLI launch",
    )
    if receipt_context is None:
        return

    def fail_open(
        *,
        state: str,
        http_status: int,
        code: str,
        message: str,
        fields: Mapping[str, object] | None = None,
        extra: Mapping[str, object] | None = None,
        pty_written: object = _UNSET,
    ) -> None:
        fin_kwargs: dict[str, object] = {
            "state": state,
            "http_status": http_status,
            "backend": "terminal_app",
            "error_code": code,
            "error_message": message,
            "audit_action": {"type": "aperture_cli_open"},
        }
        if fields is not None:
            fin_kwargs["fields"] = fields
        if pty_written is not _UNSET:
            fin_kwargs["pty_written"] = pty_written
        receipt = finalize_receipted_mutation(receipt_context, **fin_kwargs)
        reply_extra: dict[str, object] = dict(extra or {})
        reply_extra["receipt"] = receipt
        reply_error(handler, http_status, code, message, extra=reply_extra)

    if status_payload_fn is None:
        fail_open(
            state="failed", http_status=503,
            code="aperture_cli_integration_unavailable",
            message="Aperture CLI integration is unavailable",
        )
        return

    allowed, retry = inject_rate_check("__aperture_cli_open__")
    if not allowed:
        fail_open(
            state="rejected", http_status=429, code="rate_limited",
            message=f"retry in {retry}s", fields={"retry_after": retry},
            extra={"retry_after": retry},
        )
        return

    status_payload = status_payload_fn(home=home, env=os.environ)
    if status_payload.get("binary_trusted") is not True:
        fail_open(
            state="rejected", http_status=503, code="aperture_cli_launch_untrusted",
            message=(
                "Aperture CLI launch is disabled because this build has no "
                "independently authenticated Aperture release artifact."
            ),
            fields={"trust_policy": status_payload.get("binary_trust_policy")},
        )
        return
    binary = _text(status_payload.get("binary_path"))
    if not binary or not os.path.exists(binary) or not os.access(binary, os.X_OK):
        fail_open(
            state="failed", http_status=503, code="aperture_cli_not_installed",
            message="Aperture CLI binary was not found on this Mac.",
        )
        return

    shell_cmd = f"cd {shlex.quote(str(home))} && exec {shlex.quote(binary)}"
    result = start_terminal_session(shell_cmd, "Aperture CLI")
    if not result.get("ok"):
        indeterminate = bool(result.get("outcome_indeterminate"))
        code = "aperture_cli_launch_outcome_unknown" if indeterminate else "terminal_open_failed"
        fail_open(
            state="indeterminate" if indeterminate else "failed",
            http_status=502,
            code=code,
            message=str(result.get("reason") or "Terminal could not open Aperture CLI."),
            fields={"outcome_indeterminate": indeterminate},
            extra={"outcome_indeterminate": indeterminate},
            pty_written=None if indeterminate else False,
        )
        return

    tty = _text(result.get("tty"))
    if _TTY_PATH_RE.fullmatch(tty) is None:
        fail_open(
            state="indeterminate", http_status=502,
            code="aperture_cli_launch_outcome_unknown",
            message="Terminal accepted the launch, but Pairling could not identify the new tab.",
            fields={"outcome_indeterminate": True},
            extra={"outcome_indeterminate": True},
            pty_written=None,
        )
        return

    raw_settings = status_payload.get("settings")
    settings_map: Mapping[str, object] = (
        cast(Mapping[str, object], raw_settings) if isinstance(raw_settings, Mapping) else {}
    )
    endpoint = settings_map.get("active_endpoint")
    with suppress(OSError):
        audit_path = home / ".claude" / "audit" / "aperture-cli-open.jsonl"
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("a", encoding="utf-8") as fh:
            _ = fh.write(json.dumps({
                "ts": time_now(),
                "action": "aperture_cli_open",
                "tty": tty or None,
                "version": status_payload.get("version"),
                "binary_path_source": status_payload.get("binary_path_source"),
                "endpoint": endpoint,
            }, ensure_ascii=False) + "\n")

    response: dict[str, object] = {
        "ok": True,
        "tty": tty or None,
        "version": status_payload.get("version"),
        "endpoint": endpoint,
        "message": "Aperture CLI opened on Mac.",
    }
    response["receipt"] = finalize_receipted_mutation(
        receipt_context, state="applied", http_status=200, backend="terminal_app",
        fields=response, audit_action={"type": "aperture_cli_open", "tty": tty},
    )
    send_json_compat(handler, response)


def _execute_llm_route(
    handler: object, *, model: str, run_remote_llm: Callable[..., str],
) -> str | None:
    try:
        raw_obj = cast(object, json.loads(_read_body_compat(handler) or b"{}"))
    except json.JSONDecodeError:
        send_error_compat(handler, 400, "body must be JSON")
        return None
    payload: Mapping[str, object] = (
        cast(Mapping[str, object], raw_obj) if isinstance(raw_obj, Mapping) else {}
    )
    prompt = _text(payload.get("prompt"))
    system = _text(payload.get("system"))
    raw_max = payload.get("max_chars")
    max_chars = int(str(raw_max)) if raw_max else 8000
    if not prompt:
        send_error_compat(handler, 400, "prompt required")
        return None
    if len(prompt) > max_chars:
        prompt = prompt[:max_chars]
    try:
        return run_remote_llm(model=model, prompt=prompt, system=system, timeout_seconds=120)
    except Exception as exc:  # noqa: BLE001 - upstream LLM HTTP error forwarded to client
        raw_st = cast(object, getattr(exc, "status", 502))
        status = raw_st if isinstance(raw_st, int) and raw_st else 502
        msg = str(cast(object, getattr(exc, "message", str(exc))) or str(exc))
        send_error_compat(handler, status, msg)
        return None


def handle_llm_route(
    handler: object,
    q: Mapping[str, list[str]],
    *,
    model_family: Callable[[str], object],
    run_remote_llm: Callable[..., str],
    write_json_bytes: Callable[[object, int, bytes], None],
) -> None:
    model = q.get("model", ["sonnet"])[0]
    if model_family(model) is None:
        send_error_compat(
            handler, 400,
            "model must be sonnet|haiku|opus|gpt-5.5|gpt-5.4|gpt-5.4-mini|gpt-5.3-codex",
        )
        return
    content = _execute_llm_route(handler, model=model, run_remote_llm=run_remote_llm)
    if content is None:
        return
    body = json.dumps({"ok": True, "model": model, "content": content}).encode()
    write_json_bytes(handler, 200, body)


def handle_llm_route_stream(
    handler: object,
    q: Mapping[str, list[str]],
    *,
    run_remote_llm: Callable[..., str],
) -> None:
    model = q.get("model", ["sonnet"])[0]
    if model not in ("sonnet", "haiku", "opus"):
        send_error_compat(handler, 400, "model must be sonnet|haiku|opus")
        return
    content = _execute_llm_route(handler, model=model, run_remote_llm=run_remote_llm)
    if content is None:
        return
    send_resp = cast(Callable[[int], None], getattr(handler, "send_response"))
    send_hdr = cast(Callable[[str, str], None], getattr(handler, "send_header"))
    end_hdrs = cast(Callable[[], None], getattr(handler, "end_headers"))
    wfile = cast(_WFileLike, getattr(handler, "wfile"))
    send_resp(200)
    send_hdr("Content-Type", "text/event-stream")
    send_hdr("Cache-Control", "no-store")
    send_hdr("X-Accel-Buffering", "no")
    end_hdrs()

    def write_sse(event: str, data: str) -> None:
        _ = wfile.write(f"event: {event}\n".encode())
        for line in data.split("\n"):
            _ = wfile.write(f"data: {line}\n".encode())
        _ = wfile.write(b"\n")
        _ = wfile.flush()

    try:
        if content:
            write_sse("chunk", content)
        write_sse("done", json.dumps({"model": model}))
    except (BrokenPipeError, ConnectionResetError):
        return
    except Exception as exc:  # noqa: BLE001 - best-effort SSE error frame on stream failure
        with suppress(Exception):
            write_sse("error", json.dumps({"message": f"{type(exc).__name__}: {exc}"}))


def handle_corpus(
    handler: object,
    q: Mapping[str, list[str]],
    *,
    home: Path,
    is_excluded_project_dir_name: Callable[[str], bool],
    codex_selected_rollout_entries: Callable[[], Sequence[tuple[Path, Mapping[str, object] | None]]],
    qualified_session_id: Callable[[str, str], str],
    write_json_bytes: Callable[[object, int, bytes], None],
) -> None:
    try:
        since = float(q.get("since", ["0"])[0])
    except ValueError:
        send_error_compat(handler, 400, "since must be unix timestamp")
        return
    try:
        limit = max(1, min(int(q.get("limit", ["500"])[0]), 2000))
    except ValueError:
        send_error_compat(handler, 400, "limit must be int")
        return
    after_mtime_raw = q.get("after_mtime", [""])[0] if "after_mtime" in q else None
    after_session_id = q.get("after_session_id", [""])[0] if "after_session_id" in q else None
    if (after_mtime_raw is None) != (after_session_id is None):
        send_error_compat(handler, 400, "after_mtime and after_session_id must be supplied together")
        return
    after_key: tuple[float, str] | None = None
    if after_mtime_raw is not None:
        try:
            after_key = (float(after_mtime_raw), str(after_session_id))
        except ValueError:
            send_error_compat(handler, 400, "after_mtime must be unix timestamp")
            return

    items: list[dict[str, object]] = []
    projects_root = home / ".claude" / "projects"
    if projects_root.is_dir():
        for project_dir in projects_root.iterdir():
            if not project_dir.is_dir() or is_excluded_project_dir_name(project_dir.name):
                continue
            for p in project_dir.glob("*.jsonl"):
                try:
                    st = p.stat()
                except OSError:
                    continue
                if st.st_mtime >= since:
                    items.append({
                        "session_id": p.stem,
                        "provider": "claude",
                        "project_dir": project_dir.name,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    })

    for p, meta in codex_selected_rollout_entries():
        native_id = str((meta or {}).get("id") or "")
        if not native_id:
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_mtime >= since:
            items.append({
                "session_id": qualified_session_id("codex", native_id),
                "provider": "codex",
                "project_dir": str((meta or {}).get("cwd") or ""),
                "size": st.st_size,
                "mtime": st.st_mtime,
            })

    items.sort(key=lambda x: (float(cast(float, x["mtime"])), str(x["session_id"])))
    if after_key is not None:
        items = [
            item for item in items
            if (float(cast(float, item["mtime"])), str(item["session_id"])) > after_key
        ]
    page = items[:limit]
    has_more = len(items) > len(page)
    next_cursor = (
        {"mtime": page[-1]["mtime"], "session_id": page[-1]["session_id"]}
        if has_more and page
        else None
    )
    body = json.dumps({
        "count": len(page), "items": page, "has_more": has_more, "next_cursor": next_cursor,
    }).encode()
    write_json_bytes(handler, 200, body)


def filesystem_directories_all(
    root: str,
    home: str,
    tmp: str,
    *,
    include_files: bool = False,
    authorized_user_path: Callable[..., _AuthorizedPathLike],
    open_directory_fd: Callable[..., int],
    canonical_user_directory: Callable[..., str],
) -> _DirRow:
    authorized = authorized_user_path(root, allow_tmp=True)
    directory_fd = open_directory_fd(authorized.path, root=authorized.root)
    try:
        items: list[dict[str, object]] = []
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                if entry.name in {".", ".."}:
                    continue
                try:
                    is_directory = entry.is_dir(follow_symlinks=False)
                    is_regular_file = (
                        include_files and not is_directory and entry.is_file(follow_symlinks=False)
                    )
                except OSError:
                    continue
                if not is_directory and not is_regular_file:
                    continue
                row: dict[str, object] = {"name": entry.name, "path": str(authorized.path / entry.name)}
                if include_files:
                    row["is_directory"] = is_directory
                    if is_regular_file:
                        with suppress(OSError):
                            row["byte_size"] = int(entry.stat(follow_symlinks=False).st_size)
                items.append(row)
    finally:
        os.close(directory_fd)

    if include_files:
        items.sort(
            key=lambda item: (
                str(item["name"]).startswith("."),
                not bool(item.get("is_directory", True)),
                str(item["name"]).lower(),
            )
        )
    else:
        items.sort(key=lambda item: (str(item["name"]).startswith("."), str(item["name"]).lower()))
    parent: str | None = None
    if root != home and root != tmp:
        try:
            parent = canonical_user_directory(os.path.dirname(root), allow_tmp=True)
        except (FileNotFoundError, NotADirectoryError, PermissionError, ValueError):
            parent = None
    return {"root": root, "parent": parent, "items": items}


def handle_filesystem_directories(
    handler: object,
    q: Mapping[str, Sequence[str]],
    *,
    home_path: Path,
    cache_seconds: float,
    canonical_user_directory: Callable[..., str],
    cached_runtime_snapshot: Callable[..., Mapping[str, object]],
    list_all_fn: Callable[..., Mapping[str, object]],
    time_fn: Callable[[], float],
) -> None:
    root_vals = q.get("root", [""])
    raw_root = (root_vals[0] if root_vals else "").strip()
    inc_vals = q.get("include_files", [""])
    include_files = (inc_vals[0] if inc_vals else "").strip().lower() in {"1", "true", "yes"}
    try:
        off_vals = q.get("offset", ["0"])
        offset = max(0, int(off_vals[0] if off_vals else "0"))
    except (TypeError, ValueError):
        offset = 0
    try:
        lim_vals = q.get("limit", ["100"])
        limit = max(1, min(int(lim_vals[0] if lim_vals else "100"), 250))
    except (TypeError, ValueError):
        limit = 100
    root_input = os.path.expanduser(raw_root) if raw_root else os.path.expanduser("~")
    try:
        root = canonical_user_directory(root_input, allow_tmp=True)
        home = canonical_user_directory(str(home_path), allow_tmp=False)
        tmp = str(Path("/tmp").resolve(strict=True))
        root_mtime_ns = os.stat(root).st_mtime_ns
    except PermissionError:
        send_error_compat(handler, 403, "directory root must resolve under the user's home directory or /tmp")
        return
    except (FileNotFoundError, NotADirectoryError):
        send_error_compat(handler, 404, f"directory not found: {os.path.abspath(root_input)}")
        return
    except ValueError as error:
        send_error_compat(handler, 400, str(error))
        return
    try:
        cached_listing = cached_runtime_snapshot(
            ("filesystem-directories-list", root, root_mtime_ns, include_files),
            cache_seconds,
            lambda: list_all_fn(root, home, tmp, include_files=include_files),
        )
    except PermissionError:
        send_error_compat(handler, 403, f"permission denied: {root}")
        return
    except OSError as exc:
        send_error_compat(handler, 500, f"could not list directory: {str(exc)[:160]}")
        return
    items = cast(Sequence[object], cached_listing["items"])
    page = list(items[offset : offset + limit])
    next_offset = offset + len(page)
    has_more = next_offset < len(items)
    send_json_compat(
        handler,
        {
            "root": cached_listing["root"],
            "parent": cached_listing["parent"],
            "count": len(items),
            "items": page,
            "has_more": has_more,
            "next_offset": next_offset if has_more else None,
            "ts": time_fn(),
        },
    )
