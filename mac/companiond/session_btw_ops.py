"""Session /btw storage, OMP mailbox IPC, and Claude side-question worker turns."""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import threading
from collections.abc import Callable, Iterable, Mapping, MutableMapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import cast

BTW_INJECT_TAG_RE = re.compile(r"<inject>([\s\S]*?)</inject>", re.IGNORECASE)
BTW_SAFE_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
BTW_SYSTEM_PROMPT = (
    "You are answering a side question (/btw) alongside an active coding session. "
    "Answer concisely, accurately, and directly using the conversation context. "
    "Do not attempt to invoke tools or modify files. "
    "If the user asks you to draft a prompt or instruction to send into the main coding session, "
    "wrap that exact prompt inside <inject>...</inject> tags at the end of your reply."
)

CLAUDE_BTW_LOCK = threading.Lock()
CLAUDE_BTW_PROCS: dict[tuple[str, str], subprocess.Popen[str]] = {}

_VALID_BTW_STATUSES = frozenset({"running", "complete", "cancelled", "error", "interrupted"})


def _text(value: object) -> str:
    return str(value or "").strip()


def _int_val(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        with suppress(ValueError):
            return int(raw)
    return default


def loads_json_dict(text: str) -> dict[str, object] | None:  # allow-wire-dict
    raw = cast(object, json.loads(text))
    return dict(cast(Mapping[str, object], raw)) if isinstance(raw, Mapping) else None


def _o_nofollow_flag() -> int:
    raw = cast(object, getattr(os, "O_NOFOLLOW", 0))
    return raw if isinstance(raw, int) else 0


def extract_btw_inject_prompt(text: str | None) -> str | None:
    if not text:
        return None
    matches = cast(list[str], BTW_INJECT_TAG_RE.findall(str(text)))
    if not matches:
        return None
    candidate = _text(matches[-1])
    return candidate or None


def normalize_btw_status(raw: object) -> str:
    value = _text(raw).lower()
    return value if value in _VALID_BTW_STATUSES else "complete"


def annotate_btw_record_for_client(
    raw: Mapping[str, object], *, provider: str, session_id: str,
) -> dict[str, object]:  # allow-wire-dict
    record_id = _text(raw.get("id"))
    answer = str(raw.get("answer") or "")
    raw_fu = raw.get("followUps")
    follow_ups_raw: list[object] = cast(list[object], raw_fu) if isinstance(raw_fu, list) else []
    follow_ups: list[dict[str, object]] = []
    latest_inject = extract_btw_inject_prompt(answer)
    for idx, item in enumerate(follow_ups_raw[:64]):
        if not isinstance(item, Mapping):
            continue
        imap = cast(Mapping[str, object], item)
        fu_answer = str(imap.get("answer") or "")
        fu_inject = extract_btw_inject_prompt(fu_answer)
        if fu_inject:
            latest_inject = fu_inject
        follow_ups.append({
            "index": idx,
            "question": str(imap.get("question") or ""),
            "answer": fu_answer,
            "status": normalize_btw_status(imap.get("status")),
            "created_at": _int_val(imap.get("createdAt")),
            "updated_at": _int_val(imap.get("updatedAt")),
            "error": str(imap.get("error") or "") or None,
            "inject_prompt": fu_inject,
        })
    any_fu_running = any(fu["status"] == "running" for fu in follow_ups)
    top_status = "running" if any_fu_running else normalize_btw_status(raw.get("status"))
    return {
        "id": record_id,
        "session_id": session_id,
        "provider": provider,
        "leaf_id": str(raw.get("leafId") or "") or None,
        "question": str(raw.get("question") or ""),
        "answer": answer,
        "status": top_status,
        "created_at": _int_val(raw.get("createdAt")),
        "updated_at": _int_val(raw.get("updatedAt")),
        "error": str(raw.get("error") or "") or None,
        "follow_ups": follow_ups,
        "inject_prompt": latest_inject,
    }


def atomic_write_btw_json(file_path: Path, payload: Mapping[str, object]) -> None:
    file_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = file_path.with_name(f".{file_path.name}.{secrets.token_hex(6)}.tmp")
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _o_nofollow_flag(), 0o600)
    try:
        _ = os.write(fd, body)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, file_path)


def append_btw_stream_event(
    stream_dir: Path,
    record_id: str,
    event: Mapping[str, object],
    *,
    time_now: Callable[[], float],
) -> None:
    with suppress(OSError):
        stream_dir.mkdir(parents=True, exist_ok=True)
        stream_file = stream_dir / f"stream-{record_id}.jsonl"
        line = (
            json.dumps({"ts": int(time_now() * 1000), **event}, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        fd = os.open(stream_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _o_nofollow_flag(), 0o600)
        try:
            _ = os.write(fd, line)
        finally:
            os.close(fd)


def omp_btw_mailbox_dir(home: Path, native_id: str) -> Path:
    return home / ".claude" / "companion" / "omp-btw" / native_id


def claude_btw_history_dir(home: Path, canonical_native_id: str) -> Path:
    return home / ".claude" / "companion" / "btw-history" / "claude" / canonical_native_id


def omp_btw_mailbox_ready(
    home: Path,
    native_id: str,
    *,
    safe_agent_native_id: Callable[[str], bool],
    process_alive: Callable[[int], bool],
) -> dict[str, object] | None:  # allow-wire-dict
    if not native_id or not safe_agent_native_id(native_id):
        return None
    ready_path = omp_btw_mailbox_dir(home, native_id) / "mailbox.ready"
    try:
        if not ready_path.is_file():
            return None
        payload = loads_json_dict(ready_path.read_text(encoding="utf-8", errors="replace"))
        if payload is None:
            return None
        pid = _int_val(payload.get("pid"))
        if pid > 0 and not process_alive(pid):
            return None
        return payload
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def omp_btw_mailbox_request(
    home: Path,
    native_id: str,
    request: Mapping[str, object],
    *,
    mailbox_ready: Callable[[str], Mapping[str, object] | None],
    time_now: Callable[[], float],
    sleep: Callable[[float], None],
    timeout: float = 3.5,
) -> dict[str, object] | None:  # allow-wire-dict
    mailbox_dir = omp_btw_mailbox_dir(home, native_id)
    if mailbox_ready(native_id) is None:
        return None
    req_id = f"{int(time_now() * 1000)}-{secrets.token_hex(4)}"
    req_file = mailbox_dir / f"req-{req_id}.json"
    res_file = mailbox_dir / f"res-{req_id}.json"
    payload = dict(request)
    payload["id"] = req_id
    try:
        atomic_write_btw_json(req_file, payload)
    except OSError:
        return None
    deadline = time_now() + max(0.2, timeout)
    while time_now() < deadline:
        if res_file.is_file():
            with suppress(OSError, json.JSONDecodeError):
                raw = loads_json_dict(res_file.read_text(encoding="utf-8", errors="replace"))
                with suppress(OSError):
                    res_file.unlink()
                return raw
        sleep(0.025)
    with suppress(OSError):
        req_file.unlink()
    return None


def read_btw_inject_prompt_from_dir(
    history_dir: Path | None,
    rec_id: str,
    *,
    provider: str,
    session_id: str,
) -> str:
    if history_dir is None or not BTW_SAFE_RECORD_ID_RE.match(rec_id):
        return ""
    entry_file = history_dir / f"entry-{rec_id}.json"
    if not entry_file.is_file():
        return ""
    with suppress(OSError, json.JSONDecodeError, ValueError):
        raw = loads_json_dict(entry_file.read_text(encoding="utf-8", errors="replace"))
        if raw is not None:
            ann = annotate_btw_record_for_client(raw, provider=provider, session_id=session_id)
            return str(ann.get("inject_prompt") or "")
    return ""


def load_btw_records_from_dir(
    history_dir: Path | None, *, provider: str, session_id: str,
) -> list[dict[str, object]]:  # allow-wire-dict
    if history_dir is None or not history_dir.is_dir():
        return []
    records: list[dict[str, object]] = []
    try:
        entries = sorted(history_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in entries[:128]:
        name = entry.name
        if not (name.startswith("entry-") and name.endswith(".json")):
            continue
        try:
            st = entry.stat()
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 2 * 1024 * 1024:
                continue
            raw = loads_json_dict(entry.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if raw is None or not raw.get("id"):
            continue
        records.append(annotate_btw_record_for_client(raw, provider=provider, session_id=session_id))
    records.sort(
        key=lambda item: (_int_val(item.get("updated_at")), _int_val(item.get("created_at"))),
        reverse=True,
    )
    return records


def resolve_claude_executable(
    home: Path, provider_resolve_executable: Callable[[str], object] | None,
) -> str | None:
    if provider_resolve_executable is not None:
        with suppress(Exception):
            found = provider_resolve_executable("claude")
            if found:
                return str(found)
    for candidate in (
        home / ".local" / "bin" / "claude",
        Path("/opt/homebrew/bin/claude"),
        Path("/usr/local/bin/claude"),
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


@dataclass(frozen=True, slots=True)
class ClaudeBtwTurnDeps:
    home: Path
    time_now: Callable[[], float]
    publish_btw_wakeup: Callable[[str, str | None], None]
    procs_lock: threading.Lock
    procs_map: dict[tuple[str, str], subprocess.Popen[str]]


def _extract_claude_stream_delta(
    event: Mapping[str, object], *, has_accumulated: bool,
) -> tuple[str, str | None]:
    etype = str(event.get("type") or "")
    if etype == "stream_event":
        inner = event.get("event")
        if isinstance(inner, Mapping):
            imap = cast(Mapping[str, object], inner)
            if imap.get("type") == "content_block_delta":
                delta = imap.get("delta")
                if isinstance(delta, Mapping):
                    dmap = cast(Mapping[str, object], delta)
                    if dmap.get("type") == "text_delta":
                        return str(dmap.get("text") or ""), None
    elif etype == "result":
        if bool(event.get("is_error")):
            return "", str(event.get("result") or "Claude side question failed")[:400]
        if not has_accumulated and event.get("result"):
            return str(event.get("result") or ""), None
    return "", None


def spawn_claude_btw_turn(
    deps: ClaudeBtwTurnDeps,
    *,
    claude_bin: str,
    storage_id: str,
    claude_uuid: str | None,
    project_cwd: str,
    session_id: str,
    canonical_session_id: str,
    record_id: str,
    prompt_text: str,
    follow_up_index: int | None = None,
) -> None:
    history_dir = claude_btw_history_dir(deps.home, storage_id)
    entry_file = history_dir / f"entry-{record_id}.json"

    def update_entry(mutator: Callable[[MutableMapping[str, object]], None]) -> None:
        try:
            raw = loads_json_dict(entry_file.read_text(encoding="utf-8", errors="replace"))
            if raw is None:
                return
            mutator(raw)
            raw["updatedAt"] = int(deps.time_now() * 1000)
            atomic_write_btw_json(entry_file, raw)
        except (OSError, json.JSONDecodeError):
            return

    def mutate_target(
        rec: MutableMapping[str, object],
        *,
        answer: str | None = None,
        status: str | None = None,
        error: str | None = None,
        now_ms: int | None = None,
    ) -> None:
        if follow_up_index is None:
            target = rec
        else:
            raw_fus = rec.get("followUps")
            if not isinstance(raw_fus, list) or follow_up_index >= len(cast(list[object], raw_fus)):
                return
            fu_obj = cast(list[object], raw_fus)[follow_up_index]
            if not isinstance(fu_obj, dict):
                return
            target = cast(dict[str, object], fu_obj)
            if now_ms is not None:
                target["updatedAt"] = now_ms
        if answer is not None:
            target["answer"] = answer
        if status is not None:
            target["status"] = status
        if error is not None:
            target["error"] = error

    def runner() -> None:
        argv = [
            claude_bin, "--print", "--no-session-persistence", "--tools", "",
            "--system-prompt", BTW_SYSTEM_PROMPT, "--output-format", "stream-json",
            "--verbose", "--include-partial-messages",
        ]
        if claude_uuid:
            argv.extend(["--resume", claude_uuid, "--fork-session"])
        argv.append(prompt_text)

        env = dict(os.environ)
        env["HOME"] = str(deps.home)
        proc: subprocess.Popen[str] | None = None
        proc_key = (storage_id, record_id)
        accumulated = ""
        last_disk_flush = 0.0
        error_text: str | None = None
        try:
            proc = subprocess.Popen(
                argv, cwd=project_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", env=env,
            )
            with deps.procs_lock:
                deps.procs_map[proc_key] = proc

            assert proc.stdout is not None
            for raw_line in cast(Iterable[str], proc.stdout):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    event = loads_json_dict(line)
                except json.JSONDecodeError:
                    continue
                if event is None:
                    continue
                delta_piece, err_piece = _extract_claude_stream_delta(
                    event, has_accumulated=bool(accumulated),
                )
                if err_piece is not None:
                    error_text = err_piece
                if delta_piece:
                    accumulated += delta_piece
                    append_btw_stream_event(
                        history_dir,
                        record_id,
                        {
                            "type": "delta",
                            "recordId": record_id,
                            "followUpIndex": follow_up_index,
                            "delta": delta_piece,
                            "answer": accumulated,
                        },
                        time_now=deps.time_now,
                    )
                    now = deps.time_now()
                    if now - last_disk_flush >= 0.12:
                        last_disk_flush = now
                        update_entry(
                            lambda rec, ans=accumulated, ms=int(now * 1000): mutate_target(
                                rec, answer=ans, now_ms=ms,
                            )
                        )
                    deps.publish_btw_wakeup(session_id, canonical_session_id)

            stderr_out = ""
            if proc.stderr is not None:
                with suppress(OSError, ValueError):
                    stderr_out = proc.stderr.read() or ""
            rc = proc.wait(timeout=5)
            with deps.procs_lock:
                was_cancelled = deps.procs_map.get(proc_key) is None
                _ = deps.procs_map.pop(proc_key, None)

            if was_cancelled:
                final_status = "cancelled"
            elif error_text or (rc != 0 and not accumulated):
                final_status = "error"
                if not error_text:
                    error_text = (stderr_out.strip() or f"Claude exited with status {rc}")[:400]
            else:
                final_status = "complete"

            err_final = error_text if (error_text and final_status == "error") else None
            update_entry(
                lambda rec: mutate_target(
                    rec,
                    answer=accumulated,
                    status=final_status,
                    error=err_final,
                    now_ms=int(deps.time_now() * 1000),
                )
            )
            append_btw_stream_event(
                history_dir,
                record_id,
                {
                    "type": final_status,
                    "recordId": record_id,
                    "followUpIndex": follow_up_index,
                    "answer": accumulated,
                    "error": error_text,
                },
                time_now=deps.time_now,
            )
            deps.publish_btw_wakeup(session_id, canonical_session_id)
        except Exception as exc:  # noqa: BLE001 - background thread must persist error status cleanly
            with deps.procs_lock:
                _ = deps.procs_map.pop(proc_key, None)
            err_msg = str(exc)[:300]
            update_entry(lambda rec: mutate_target(rec, status="error", error=err_msg))
            deps.publish_btw_wakeup(session_id, canonical_session_id)
        finally:
            if proc is not None:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        with suppress(OSError):
                            pipe.close()

    worker = threading.Thread(target=runner, name=f"claude-btw-{record_id[:12]}", daemon=True)
    worker.start()
