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
import sqlite3
import subprocess
import threading
import time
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
    "interrupt",
    "terminate",
    "terminal_output",
    "terminal_surface",
    "terminal_control",
    "export",
)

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
