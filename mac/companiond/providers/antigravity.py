"""What Antigravity's CLI (`agy`) states about its own sessions.

Pairling lists an Antigravity session and nothing more. It reads these files
and never writes one. `agy` keeps its state under `~/.gemini/antigravity-cli`:

- `presence/<conversation id>.lock`, held open by the process that has that
  conversation in its terminal. The file outlives the process, and resuming a
  conversation does not touch it, so only an open handle says a conversation
  is in use. A conversation an agent started for a subagent has no lock, and
  an `agy` with nothing typed yet holds none.
- `conversation_summaries.db`, one row per conversation with its title and
  whether a turn is running.

Read at agy 1.5.20. No version is asked for: each reader answers "nothing"
for a layout it does not recognise, so a later `agy` can cost a title or a
state but not the session list.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import selectors
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from . import registry_data
from .base import (
    ProviderAdapter,
    ProviderAvailability,
    ProviderDescriptor,
    ProviderDiagnostics,
    ProviderProbeResult,
    TerminalLaunchContract,
    TerminalLaunchProfile,
    cli_version,
    resolve_executable,
)

_FALLBACK_DESCRIPTOR = ProviderDescriptor(
    provider_id="antigravity",
    display_name="Antigravity",
    kind="agent_platform",
    builtin=False,
    docs_url="https://antigravity.google/docs/cli/headless",
    adapter_depth="recognized",
    terminal_launch=TerminalLaunchContract(
        profile=TerminalLaunchProfile.ANTIGRAVITY_WORKSPACE,
        backends=("terminal_app", "broker"),
    ),
)
_ENTRY = registry_data.entry_or_none("antigravity")
_ANTIGRAVITY_VERSION_RE = re.compile(
    r"(?i)(?:\bagy\b|\bAntigravity(?:\s+CLI)?\b|^\s*v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\s*$)"
)
_ANTIGRAVITY_CAPABILITIES = (
    "detect",
    "status",
    "list_sessions",
    "read_transcript",
    "spawn",
    "live_state",
    "send_text",
    "upload",
    "commands",
    "resume",
    "interrupt",
    "terminate",
    "terminal_output",
    "terminal_surface",
    "terminal_control",
    "export",
)

_ACP_CACHE_LOCK = threading.Lock()
_ACP_PROBE_LOCK = threading.Lock()
_ACP_CACHE_SCHEMA_VERSION = 1
_ACP_FAILURE_COOLDOWN_SEC = 60.0
# (home_str, binary_path_str, mtime_ns, size) -> catalog_dict
_ACP_CATALOG_CACHE: dict[tuple[str, str, int, int], dict] = {}
# (home_str, binary_path_str, mtime_ns, size) -> failed_monotonic_ts
_ACP_FAILURE_CACHE: dict[tuple[str, str, int, int], float] = {}

_SUMMARIES_CACHE_LOCK = threading.Lock()
_SUMMARIES_CACHE_MAX_PATHS = 16
# path_str -> (stat_sig, {conversation_id: facts_dict})
_SUMMARIES_CACHE: dict[str, tuple[tuple, dict[str, dict]]] = {}

_CONVERSATION_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_NON_INTERACTIVE_SUBCOMMANDS = frozenset({
    "acp",
    "agent",
    "agents",
    "changelog",
    "conversations",
    "help",
    "install",
    "mcp",
    "mic-serve",
    "models",
    "plugin",
    "plugins",
    "remote-control",
    "update",
    "version",
})
_NON_INTERACTIVE_FLAGS = frozenset({
    "-p",
    "--print",
    "--prompt",
    "-h",
    "--help",
    "-v",
    "--version",
})
_VALUE_FLAGS = frozenset({
    "--add-dir",
    "--agent",
    "--conversation",
    "-r",
    "--resume",
    "--effort",
    "--input-format",
    "--json-schema",
    "--log-file",
    "--mode",
    "--model",
    "--output-format",
    "--print-timeout",
    "--project",
    "--prompt-interactive",
    "-i",
    "--settings",
})


def data_directory(*, home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "antigravity-cli"


def brain_directory(*, home: Path | None = None) -> Path:
    return data_directory(home=home) / "brain"


def summaries_path(*, home: Path | None = None) -> Path:
    return data_directory(home=home) / "conversation_summaries.db"


def transcript_path(conversation_id: str, *, home: Path | None = None) -> Path | None:
    """Path to a conversation's JSONL transcript under `brain/<id>/.system_generated/logs/`."""
    if not re.fullmatch(_CONVERSATION_ID, conversation_id or ""):
        return None
    try:
        brain_root = brain_directory(home=home).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    logs_dir = brain_root / conversation_id / ".system_generated" / "logs"
    for filename in ("transcript_full.jsonl", "transcript.jsonl"):
        candidate = logs_dir / filename
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if resolved.is_file() and resolved.is_relative_to(brain_root):
            return resolved
    return None


def is_interactive_cli_argv(argv: list[str] | tuple[str, ...]) -> bool:
    """True when `argv` invokes interactive `agy` rather than print/subcommand modes."""
    if not argv:
        return False
    exe = os.path.basename(str(argv[0] or "").strip()).lower()
    if exe not in {"agy", "antigravity"}:
        return False
    idx = 1
    first_positional: str | None = None
    while idx < len(argv):
        token = str(argv[idx] or "").strip()
        idx += 1
        if not token:
            continue
        if token == "--":
            if idx < len(argv) and first_positional is None:
                first_positional = str(argv[idx] or "").strip()
            break
        flag_name = token.split("=", 1)[0]
        if flag_name in _NON_INTERACTIVE_FLAGS:
            return False
        if flag_name in _VALUE_FLAGS:
            if "=" not in token and idx < len(argv):
                idx += 1
            continue
        if token.startswith("-"):
            continue
        if first_positional is None:
            first_positional = token.lower()
    if first_positional and first_positional in _NON_INTERACTIVE_SUBCOMMANDS:
        return False
    return True


def resumed_conversation_from_argv(argv: list[str] | tuple[str, ...]) -> str | None:
    """Extract `--conversation` / `--resume` / `-r` UUID when explicitly passed."""
    idx = 1
    while idx < len(argv):
        token = str(argv[idx] or "").strip()
        idx += 1
        if token in {"--conversation", "--resume", "-r"}:
            if idx < len(argv):
                candidate = str(argv[idx] or "").strip()
                if re.fullmatch(_CONVERSATION_ID, candidate):
                    return candidate
            return None
        for prefix in ("--conversation=", "--resume="):
            if token.startswith(prefix):
                candidate = token[len(prefix):].strip()
                return candidate if re.fullmatch(_CONVERSATION_ID, candidate) else None
    return None


def default_model(*, home: Path | None = None) -> str | None:
    """Configured default model in `~/.gemini/antigravity-cli/settings.json`, if any."""
    settings_file = data_directory(home=home) / "settings.json"
    try:
        payload = json.loads(settings_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    model = str(payload.get("model") or "").strip()
    return model[:200] if model else None


def resolve_antigravity_binary(*, home: Path | None = None) -> Path | None:
    """Resolve the installed `agy` executable without spawning a subprocess."""
    resolved_home = home or Path.home()
    env_var = _ENTRY.env_override if _ENTRY is not None else "PAIRLING_ANTIGRAVITY_BIN"
    if _ENTRY is not None and _ENTRY.binary_candidates:
        candidates = registry_data.candidate_paths(_ENTRY, home=resolved_home)
    else:
        candidates = [
            resolved_home / ".local" / "bin" / "agy",
            Path("/opt/homebrew/bin/agy"),
            Path("/usr/local/bin/agy"),
        ]
    resolved = resolve_executable("agy", candidates, env_var=env_var)
    return resolved.path if resolved is not None else None


def binary_signature(*, home: Path | None = None) -> tuple[str, int, int] | None:
    """Fast stat-only signature `(path, mtime_ns, size)` of the `agy` binary."""
    binary = resolve_antigravity_binary(home=home)
    if binary is None:
        return None
    try:
        info = os.stat(binary)
    except OSError:
        return None
    return (str(binary), int(info.st_mtime_ns), int(info.st_size))


def acp_cache_path(*, home: Path | None = None) -> Path:
    return (home or Path.home()) / ".claude" / "companion" / "cache" / "antigravity-acp-probe.json"


def reset_acp_cache_for_tests() -> None:
    with _ACP_CACHE_LOCK:
        _ACP_CATALOG_CACHE.clear()
        _ACP_FAILURE_CACHE.clear()


def _normalize_acp_commands(raw_commands) -> list[dict]:
    if not isinstance(raw_commands, list):
        return []
    seen: set[str] = set()
    out: list[dict] = []
    for item in raw_commands:
        if not isinstance(item, dict):
            continue
        raw_name = str(item.get("name") or "").strip().lstrip("/")
        if not raw_name:
            continue
        key = raw_name.lower()
        if key in seen:
            continue
        seen.add(key)
        description = str(item.get("description") or "").strip()
        args = None
        raw_input = item.get("input")
        if isinstance(raw_input, dict):
            hint = str(raw_input.get("hint") or "").strip()
            if hint:
                args = hint[:120]
        elif isinstance(item.get("args"), str) and item.get("args").strip():
            args = item["args"].strip()[:120]
        out.append({
            "name": f"/{raw_name}",
            "description": description[:400],
            "args": args,
        })
    return out


def _normalize_acp_models(raw_models) -> list[dict]:
    if not isinstance(raw_models, list):
        return []
    seen: set[str] = set()
    out: list[dict] = []
    for item in raw_models[:120]:
        if not isinstance(item, dict):
            continue
        mid = str(item.get("modelId") or item.get("id") or "").strip()
        if not mid or mid in seen:
            continue
        seen.add(mid)
        name = str(item.get("name") or mid).strip()
        description = str(item.get("description") or "").strip() or None
        lowered = f"{mid} {name}".lower()
        reasoning = any(
            token in lowered
            for token in ("high", "xhigh", "thinking", "pro", "opus", "sonnet", "gpt-5", "o3", "o4", "gemini-3", "gemini-4")
        )
        out.append({
            "id": mid,
            "name": name,
            "provider": "antigravity",
            "reasoning": reasoning,
            "description": description,
        })
    return out


def _write_acp_cache_file(cache_file: Path, payload: dict) -> None:
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_file.with_name(f".{cache_file.name}.{secrets.token_hex(6)}.tmp")
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        fd = os.open(
            tmp_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.write(fd, body)
        finally:
            os.close(fd)
        os.replace(tmp_path, cache_file)
    except OSError:
        pass


def _read_acp_cache_file(
    cache_file: Path,
    *,
    binary_path: str,
    mtime_ns: int,
    size: int,
) -> dict | None:
    try:
        raw = json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("schema_version") != _ACP_CACHE_SCHEMA_VERSION:
        return None
    if (
        str(raw.get("binary_path") or "") != binary_path
        or int(raw.get("binary_mtime_ns") or 0) != mtime_ns
        or int(raw.get("binary_size") or 0) != size
    ):
        return None
    if not isinstance(raw.get("commands"), list):
        return None
    return {
        "source": "live-acp",
        "binary_path": binary_path,
        "binary_mtime_ns": mtime_ns,
        "binary_size": size,
        "version": str(raw.get("version") or "").strip() or None,
        "commands": _normalize_acp_commands(raw.get("commands")),
        "models": _normalize_acp_models(raw.get("models")),
        "probed_at": float(raw.get("probed_at") or 0.0),
    }


def _probe_acp_live(
    binary_path: Path,
    *,
    home: Path,
    cwd: str,
    timeout: float = 6.0,
) -> dict | None:
    """Query `agy acp` once for live slash commands and models, then clean up its probe conversation."""
    env = dict(os.environ)
    env["HOME"] = str(home)
    proc: subprocess.Popen | None = None
    session_id: str | None = None
    version: str | None = None
    commands: list[dict] = []
    models: list[dict] = []
    saw_commands = False
    try:
        proc = subprocess.Popen(
            [str(binary_path), "acp", "--disable-telemetry"],
            cwd=cwd if cwd and os.path.isdir(cwd) else str(home),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientInfo": {"name": "pairling-catalog", "version": "1.0"},
            },
        }
        session_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": cwd if cwd and os.path.isdir(cwd) else str(home),
                "mcpServers": [],
            },
        }
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.write(json.dumps(session_req) + "\n")
        proc.stdin.flush()

        deadline = time.monotonic() + max(1.0, timeout)
        post_session_deadline: float | None = None
        stdout_fd = proc.stdout.fileno()
        with selectors.DefaultSelector() as sel:
            sel.register(stdout_fd, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if post_session_deadline is not None and time.monotonic() >= post_session_deadline:
                    break
                remaining = max(0.05, min(0.25, deadline - time.monotonic()))
                if post_session_deadline is not None:
                    remaining = min(remaining, max(0.02, post_session_deadline - time.monotonic()))
                ready = sel.select(remaining)
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                line = proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                msg_id = msg.get("id")
                if msg_id == 1 and isinstance(msg.get("result"), dict):
                    agent_info = msg["result"].get("agentInfo")
                    if isinstance(agent_info, dict):
                        raw_ver = str(agent_info.get("version") or "").strip()
                        if raw_ver:
                            version = raw_ver
                elif msg_id == 2 and isinstance(msg.get("result"), dict):
                    res = msg["result"]
                    raw_sid = str(res.get("sessionId") or "").strip()
                    if raw_sid:
                        session_id = raw_sid
                    models_block = res.get("models")
                    if isinstance(models_block, dict):
                        models = _normalize_acp_models(models_block.get("availableModels"))
                    if saw_commands:
                        break
                    post_session_deadline = time.monotonic() + 0.8
                elif msg.get("method") == "session/update":
                    params = msg.get("params")
                    update = params.get("update") if isinstance(params, dict) else None
                    if isinstance(update, dict) and update.get("sessionUpdate") == "available_commands_update":
                        commands = _normalize_acp_commands(update.get("availableCommands"))
                        saw_commands = True
                        if session_id:
                            break
        if session_id and proc.poll() is None and proc.stdin is not None:
            try:
                close_req = {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "session/close",
                    "params": {"sessionId": session_id},
                }
                proc.stdin.write(json.dumps(close_req) + "\n")
                proc.stdin.flush()
            except OSError:
                pass
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=1.0)
            except OSError:
                pass
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
        if session_id and re.fullmatch(_CONVERSATION_ID, session_id):
            try:
                subprocess.run(
                    [str(binary_path), "conversations", "clean", "--yes", session_id],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                pass

    if not saw_commands and not models:
        return None
    return {
        "version": version,
        "commands": commands,
        "models": models,
    }


def live_acp_catalog(
    *,
    home: Path | None = None,
    cwd: str | None = None,
    probe_fn=None,
) -> dict | None:
    """Return cached or freshly probed Antigravity ACP commands and models.

    Automatically invalidates and re-probes whenever the installed `agy` binary
    changes (path, mtime_ns, or size), with a disk cache so daemon restarts stay
    instant and a failure cooldown so unreachable binaries never spin.
    """
    resolved_home = home or Path.home()
    sig = binary_signature(home=resolved_home)
    if sig is None:
        return None
    binary_path_str, mtime_ns, size = sig
    cache_key = (str(resolved_home), binary_path_str, mtime_ns, size)
    now = time.monotonic()

    with _ACP_CACHE_LOCK:
        cached = _ACP_CATALOG_CACHE.get(cache_key)
        if cached is not None:
            return cached
        failed_at = _ACP_FAILURE_CACHE.get(cache_key)
        if failed_at is not None and (now - failed_at) < _ACP_FAILURE_COOLDOWN_SEC:
            return None

    cache_file = acp_cache_path(home=resolved_home)
    disk_cached = _read_acp_cache_file(
        cache_file,
        binary_path=binary_path_str,
        mtime_ns=mtime_ns,
        size=size,
    )
    if disk_cached is not None:
        with _ACP_CACHE_LOCK:
            _ACP_CATALOG_CACHE[cache_key] = disk_cached
            _ACP_FAILURE_CACHE.pop(cache_key, None)
        return disk_cached

    with _ACP_PROBE_LOCK:
        with _ACP_CACHE_LOCK:
            cached = _ACP_CATALOG_CACHE.get(cache_key)
            if cached is not None:
                return cached
            failed_at = _ACP_FAILURE_CACHE.get(cache_key)
            if failed_at is not None and (time.monotonic() - failed_at) < _ACP_FAILURE_COOLDOWN_SEC:
                return None
        disk_cached = _read_acp_cache_file(
            cache_file,
            binary_path=binary_path_str,
            mtime_ns=mtime_ns,
            size=size,
        )
        if disk_cached is not None:
            with _ACP_CACHE_LOCK:
                _ACP_CATALOG_CACHE[cache_key] = disk_cached
                _ACP_FAILURE_CACHE.pop(cache_key, None)
            return disk_cached

        probe_cwd = cwd if cwd and os.path.isdir(cwd) else str(resolved_home)
        raw_probe = (
            probe_fn(Path(binary_path_str), home=resolved_home, cwd=probe_cwd)
            if probe_fn is not None
            else _probe_acp_live(Path(binary_path_str), home=resolved_home, cwd=probe_cwd)
        )
        if not isinstance(raw_probe, dict):
            with _ACP_CACHE_LOCK:
                _ACP_FAILURE_CACHE[cache_key] = time.monotonic()
            return None
        result = {
            "schema_version": _ACP_CACHE_SCHEMA_VERSION,
            "source": "live-acp",
            "binary_path": binary_path_str,
            "binary_mtime_ns": mtime_ns,
            "binary_size": size,
            "version": str(raw_probe.get("version") or "").strip() or None,
            "commands": _normalize_acp_commands(raw_probe.get("commands")),
            "models": _normalize_acp_models(raw_probe.get("models")),
            "probed_at": time.time(),
        }
        _write_acp_cache_file(cache_file, result)
        with _ACP_CACHE_LOCK:
            if len(_ACP_CATALOG_CACHE) > 8:
                _ACP_CATALOG_CACHE.clear()
            _ACP_CATALOG_CACHE[cache_key] = result
            _ACP_FAILURE_CACHE.pop(cache_key, None)
        return result


def open_conversations(pids, *, home: Path | None = None, run=subprocess.run) -> dict[int, str] | None:
    """The conversation each of these processes has in its terminal, by the
    presence lock it holds open. None when the processes could not be read."""
    pids = sorted({int(pid) for pid in pids if int(pid) > 0})
    if not pids:
        return {}
    presence = os.path.realpath(data_directory(home=home) / "presence")
    lock = re.compile(re.escape(presence) + rf"/({_CONVERSATION_ID})\.lock")
    try:
        # -n -P: a provider's sockets must not be looked up by name.
        listed = run(
            ["/usr/sbin/lsof", "-n", "-P", "-a", "-p", ",".join(map(str, pids)), "-Fn"],
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    held: dict[int, str] = {}
    pid = 0
    for line in listed.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:]) if line[1:].isdigit() else 0
        elif line.startswith("n") and pid:
            match = lock.fullmatch(line[1:])
            if match:
                held[pid] = match.group(1)
    return held


def _first_workspace_path(raw_uris: str) -> str:
    text = str(raw_uris or "").strip()
    if not text:
        return ""
    try:
        items = json.loads(text)
    except ValueError:
        items = [text]
    if not isinstance(items, list):
        return ""
    for item in items:
        uri = str(item or "").strip()
        if uri.startswith("file://"):
            parsed = urlparse(uri)
            if parsed.path:
                return unquote(parsed.path)
        elif uri.startswith("/"):
            return uri
    return ""


def _stat_sig(path: Path) -> tuple[int, int, int, int, int] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_size),
        int(info.st_mtime_ns),
        int(info.st_ctime_ns),
    )


def _summaries_db_signature(path: Path) -> tuple | None:
    main_sig = _stat_sig(path)
    if main_sig is None:
        return None
    return (
        main_sig,
        _stat_sig(Path(f"{path}-wal")),
        _stat_sig(Path(f"{path}-journal")),
    )


def _parse_summary_row(title_val, status_val, workspace_val=None, *, has_workspace: bool = False) -> dict:
    title = str(title_val or "").strip()
    status = str(status_val or "").strip()
    workspace = _first_workspace_path(workspace_val) if has_workspace else ""
    facts: dict = {}
    if title:
        facts["title"] = title[:200]
    if workspace:
        facts["project"] = workspace
    if status.upper().endswith("RUNNING"):
        facts["state"] = "thinking"
    elif status.upper().endswith("IDLE"):
        facts["state"] = "idle"
    return facts


def _load_all_conversation_facts(path: Path) -> dict[str, dict]:
    sig = _summaries_db_signature(path)
    if sig is None:
        return {}
    cache_key = str(path)
    with _SUMMARIES_CACHE_LOCK:
        cached = _SUMMARIES_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    facts_by_id: dict[str, dict] = {}
    try:
        connection = sqlite3.connect(f"file:{quote(cache_key)}?mode=ro", uri=True, timeout=0.5)
        try:
            try:
                rows = connection.execute(
                    "SELECT conversation_id, title, status, workspace_uris FROM conversation_summaries"
                ).fetchall()
                has_workspace = True
            except sqlite3.OperationalError:
                rows = connection.execute(
                    "SELECT conversation_id, title, status FROM conversation_summaries"
                ).fetchall()
                has_workspace = False
        finally:
            connection.close()
    except sqlite3.Error:
        return {}
    for row in rows:
        cid = str(row[0] or "").strip()
        if not cid:
            continue
        facts = _parse_summary_row(
            row[1],
            row[2],
            row[3] if has_workspace and len(row) > 3 else None,
            has_workspace=has_workspace,
        )
        if facts:
            facts_by_id[cid] = facts
    post_sig = _summaries_db_signature(path)
    if post_sig == sig:
        with _SUMMARIES_CACHE_LOCK:
            if len(_SUMMARIES_CACHE) >= _SUMMARIES_CACHE_MAX_PATHS:
                _SUMMARIES_CACHE.clear()
            _SUMMARIES_CACHE[cache_key] = (sig, facts_by_id)
    return facts_by_id


def conversation_facts(conversation_id: str, *, home: Path | None = None) -> dict:
    """A conversation's title, workspace, and turn as `agy` last recorded them:
    `{"title": ..., "state": "thinking" or "idle", "project": ...}`, each only where stated."""
    path = summaries_path(home=home)
    if not re.fullmatch(_CONVERSATION_ID, conversation_id or "") or not path.is_file():
        return {}
    facts = _load_all_conversation_facts(path).get(conversation_id)
    return dict(facts) if facts else {}


def _parse_summary_timestamp(raw_val) -> float:
    text = str(raw_val or "").strip()
    if not text or text.startswith("0001-01-01"):
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, dt.timestamp())
    except ValueError:
        return 0.0


def list_saved_conversations(
    *,
    home: Path | None = None,
    project: str | None = None,
    limit: int = 80,
) -> list[dict]:
    """List top-level saved Antigravity conversations newest-first for `/pickers/resume`."""
    path = summaries_path(home=home)
    if not path.is_file():
        return []
    wanted_project = ""
    if project and str(project).strip().lower() != "all":
        try:
            wanted_project = os.path.realpath(str(project).strip())
        except OSError:
            wanted_project = str(project).strip()
    cap = max(1, min(int(limit), 200))
    rows: list[tuple] = []
    has_extended = False
    try:
        connection = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True, timeout=0.5)
        try:
            try:
                rows = connection.execute(
                    "SELECT conversation_id, title, preview, step_count, "
                    "last_modified_time, workspace_uris, parent_conversation_id, nesting_depth "
                    "FROM conversation_summaries "
                    "ORDER BY last_modified_time DESC LIMIT 500"
                ).fetchall()
                has_extended = True
            except sqlite3.OperationalError:
                rows = connection.execute(
                    "SELECT conversation_id, title, status, workspace_uris "
                    "FROM conversation_summaries LIMIT 500"
                ).fetchall()
                has_extended = False
        finally:
            connection.close()
    except sqlite3.Error:
        return []

    items: list[dict] = []
    for row in rows:
        cid = str(row[0] or "").strip()
        if not re.fullmatch(_CONVERSATION_ID, cid):
            continue
        if has_extended:
            title = str(row[1] or "").strip()[:200]
            preview = " ".join(str(row[2] or "").split())[:140]
            try:
                step_count = max(0, int(row[3] or 0))
            except (TypeError, ValueError):
                step_count = 0
            mtime = _parse_summary_timestamp(row[4])
            workspace = _first_workspace_path(row[5])
            parent_cid = str(row[6] or "").strip()
            try:
                nesting_depth = int(row[7] or 0)
            except (TypeError, ValueError):
                nesting_depth = 0
            if parent_cid or nesting_depth > 0:
                continue
        else:
            title = str(row[1] or "").strip()[:200]
            preview = ""
            step_count = 0
            mtime = 0.0
            workspace = _first_workspace_path(row[3])

        if wanted_project:
            if not workspace:
                continue
            try:
                if os.path.realpath(workspace) != wanted_project:
                    continue
            except OSError:
                if workspace != wanted_project:
                    continue

        tpath = transcript_path(cid, home=home)
        file_bytes = 0
        if tpath is not None:
            try:
                st = tpath.stat()
                file_bytes = int(st.st_size)
                if mtime <= 0.0:
                    mtime = float(st.st_mtime)
            except OSError:
                pass
        if not title and not preview and file_bytes <= 0:
            continue
        items.append({
            "id": cid,
            "provider": "antigravity",
            "project": workspace,
            "title": title or None,
            "preview": (title or preview or cid[:12])[:140],
            "turns": step_count,
            "mtime": mtime,
            "bytes": file_bytes,
        })
        if len(items) >= cap:
            break
    items.sort(key=lambda item: float(item.get("mtime") or 0.0), reverse=True)
    return items[:cap]


def _matches_antigravity_version(version: str | None) -> bool:
    if not version:
        return False
    pattern = _ENTRY.version_identity_pattern if _ENTRY is not None else None
    if pattern:
        return re.search(pattern, version) is not None
    return _ANTIGRAVITY_VERSION_RE.search(version) is not None


class AntigravityProviderAdapter(ProviderAdapter):
    descriptor = registry_data.descriptor_for(_ENTRY) if _ENTRY is not None else _FALLBACK_DESCRIPTOR

    def __init__(self, home: Path | None = None):
        self.home = home or Path.home()

    @property
    def candidates(self) -> list[Path]:
        if _ENTRY is not None and _ENTRY.binary_candidates:
            return registry_data.candidate_paths(_ENTRY, home=self.home)
        return [
            self.home / ".local" / "bin" / "agy",
            Path("/opt/homebrew/bin/agy"),
            Path("/usr/local/bin/agy"),
        ]

    def supports(self, capability: str) -> bool:
        return capability in _ANTIGRAVITY_CAPABILITIES

    def probe(self) -> ProviderProbeResult:
        env_var = _ENTRY.env_override if _ENTRY is not None else "PAIRLING_ANTIGRAVITY_BIN"
        version_command = (
            list(_ENTRY.version_command) if _ENTRY is not None else ["--version"]
        )
        resolved = resolve_executable("agy", self.candidates, env_var=env_var)
        version = cli_version(resolved.path, version_command) if resolved else None
        identity_matched = resolved is not None and _matches_antigravity_version(version)
        installed = resolved is not None and identity_matched
        config_path = data_directory(home=self.home) / "settings.json"
        oauth_path = data_directory(home=self.home) / "antigravity-oauth-token"
        config_exists = config_path.is_file()
        auth_ready = installed and oauth_path.is_file()
        launchable = bool(installed and self.descriptor.terminal_launch is not None)
        notes: list[str] = []
        setup_actions: list[str] = []
        if resolved is None:
            notes.append(
                "Antigravity CLI (agy) not found in configured, known, or daemon PATH locations"
            )
            setup_actions.append("install_cli")
        elif not identity_matched:
            notes.append(
                f"Executable at {resolved.path} did not identify as Antigravity."
            )
            setup_actions.append("install_cli")
        capabilities = _ANTIGRAVITY_CAPABILITIES if installed else ("detect", "status")
        availability = ProviderAvailability(
            provider_id=self.descriptor.provider_id,
            display_name=self.descriptor.display_name,
            kind=self.descriptor.kind,
            installed=installed,
            usable=installed,
            launchable=launchable,
            auth_state=(
                "ready"
                if auth_ready
                else ("unknown" if installed else "missing_cli")
            ),
            config_state=(
                "ready"
                if config_exists
                else ("missing" if installed else "unknown")
            ),
            readable_sessions=0,
            live_sessions=0,
            controllable_sessions=0,
            capabilities=capabilities,
            setup_actions=tuple(setup_actions),
            notes=tuple(notes),
        )
        diagnostics = ProviderDiagnostics(
            cli_path=str(resolved.path) if installed and resolved else None,
            cli_path_source=resolved.source if installed and resolved else None,
            version=version,
            config_path=str(config_path),
            config_exists=config_exists,
        )
        return ProviderProbeResult(
            descriptor=self.descriptor,
            availability=availability,
            diagnostics=diagnostics,
            observed_at=time.time(),
        )
