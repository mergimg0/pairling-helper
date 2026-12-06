"""Incremental O(1) session loop & stall detector.

Tracks four bounded, provider-neutral signals per ``(session_key, generation)``
without rescanning transcript history:
1. ``repeated_error`` — sliding window of last 12 tool results plus episode
   counts and ``seq -> repeat_count`` badges (``same error ×N``).
2. ``file_thrash`` — sliding window of last 16 tool calls where the same real
   file is edited >= 4 times alongside >= 3 error results without an
   intervening clean test/build pass or user turn.
3. ``repeated_failing_command`` — sliding window of last 12 ``exec`` calls
   counting only failed commands.
4. ``silent_stall`` — external timer check with wall-vs-monotonic lid-sleep
   drift compensation, wait/subagent suspension, and command-aware thresholds.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPEATED_ERROR_WINDOW = 12
REPEATED_ERROR_THRESHOLD = 3
FILE_THRASH_WINDOW = 16
FILE_THRASH_MIN_EDITS = 4
FILE_THRASH_MIN_ERRORS = 3
FAILING_CMD_WINDOW = 12
FAILING_CMD_THRESHOLD = 3

SLEEP_DRIFT_THRESHOLD_SECONDS = 15.0
STALL_LONG_EXEC_SECONDS = 600.0
STALL_GENERIC_EXEC_SECONDS = 300.0
STALL_THINKING_SECONDS = 360.0
STALL_SUBAGENT_SECONDS = 900.0

DEFAULT_MAX_SESSIONS = 256
MAX_OPEN_CALLS_PER_SESSION = 128
MAX_EPISODE_SIGNATURES = 128
MAX_SEQ_REPEATS_PER_SESSION = 512
ERROR_INSPECT_LIMIT = 2_048
ERROR_SUMMARY_LIMIT = 120

EDIT_TOOL_NAMES = frozenset({
    "edit",
    "write",
    "multiedit",
    "multi_edit",
    "apply_patch",
    "edit_file",
    "write_file",
    "replace_string_in_file",
    "create_file",
    "delete_file",
    "str_replace_editor",
    "notebookedit",
})
EXEC_TOOL_NAMES = frozenset({
    "bash",
    "exec",
    "exec_command",
    "run_command",
    "shell",
    "terminal",
})
READ_TOOL_NAMES = frozenset({
    "read",
    "grep",
    "glob",
    "ls",
    "read_file",
    "grep_search",
    "find_by_name",
    "list_dir",
    "view_file",
    "search_web",
    "websearch",
    "webfetch",
    "toolsearch",
    "search",
    "rg",
    "ast_grep",
})
SUBAGENT_TOOL_NAMES = frozenset({
    "agent",
    "task",
    "invoke_subagent",
    "run_workflow",
    "subagent",
    "dispatch_agent",
})
WAIT_TOOL_NAMES = frozenset({
    "ask",
    "askuserquestion",
    "request_user_input",
    "ask_question",
})

IDLE_LIFECYCLE_SUBTYPES = frozenset({
    "idle",
    "turn_end",
    "turn_complete",
    "turn_completed",
    "turn_idle",
    "completed",
    "complete",
    "closed",
    "session_end",
    "stopped",
    "done",
    "end_turn",
    "result",
})
IDLE_FACT_STATES = frozenset({
    "idle",
    "closed",
    "completed",
    "complete",
    "done",
    "ended",
    "stopped",
    "inactive",
    "archived",
})
WAITING_FACT_STATES = frozenset({
    "waiting",
    "needs_input",
    "awaiting_input",
    "awaiting_approval",
    "blocked_on_user",
})

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
SYSLOG_TIMESTAMP_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\b",
    re.IGNORECASE,
)
WALL_CLOCK_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
DURATION_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:ns|us|µs|ms|s|sec|secs|m|min|mins)\b",
    re.IGNORECASE,
)
VAR_FOLDERS_RE = re.compile(r"(?:/private)?/var/folders/[^\s:'\",)\]]+")
TMP_PATH_RE = re.compile(r"(?:/private)?/tmp/[^\s:'\",)\]]+")
USER_PREFIX_RE = re.compile(r"/(?:Users|home)/[^/\s:'\",)\]]+/?")
PID_PORT_LABEL_RE = re.compile(
    r"\b(?:pid|process|port)\s*(?:id|number)?\s*[=:#]?\s*\d+\b",
    re.IGNORECASE,
)
BRACKET_PID_RE = re.compile(r"([A-Za-z0-9_.-])\[\d+\]")
LOCAL_PORT_RE = re.compile(
    r"(\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0):|\[::1\]:)\d+\b",
    re.IGNORECASE,
)
LINE_COL_SUFFIX_RE = re.compile(r":\d+(?::\d+)?(?=[:\s'\",)\]]|$)")
LINE_COL_WORD_RE = re.compile(r"\b(?:line|col|column)\s+\d+\b", re.IGNORECASE)
HIGH_SIGNAL_ERROR_LINE_RE = re.compile(
    r"(?:^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Fault)\b"
    r"|^(?:E\s+|error\s*[:\[]|fatal\s*:|FAILED\b|AssertionError\b|panic\b))",
    re.IGNORECASE,
)

PATCH_HEADER_RE = re.compile(
    r"^\*\*\* (?:Update|Add|Delete) File:\s*(.+)$",
    re.MULTILINE,
)
UNIFIED_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+(?:b/)?([^\t\r\n]+)$", re.MULTILINE)
TRAILING_PIPE_FILTER_RE = re.compile(
    r"\s*\|\s*(?:tail|head|cat)(?:\s+[^|;&]*)?$"
)
REDIRECT_NOISE_RE = re.compile(
    r"(?:\b2>&1\b|\b1>&2\b|&>\s*/dev/null\b|\b[12]?>>?\s*/dev/null\b)"
)
LEADING_TIMEOUT_CMD_RE = re.compile(
    r"^(?:(?:env\s+)?(?:g?timeout)\s+"
    r"(?:(?:-[kKsSt]|--signal|--kill-after)(?:=|\s+)\S+\s+|--[A-Za-z0-9_-]+(?:=\S+)?\s+|-[A-Za-z]+\s+)*"
    r"\d+(?:\.\d+)?[smhd]?\s+)+"
)
INLINE_TIMEOUT_FLAG_RE = re.compile(
    r"(?:^|\s)(?:--timeout|--max-time)(?:=|\s+)\d+(?:\.\d+)?[smhd]?\b"
)
SHELL_WRAPPER_RE = re.compile(
    r"^(?:/bin/|/usr/bin/)?(?:bash|zsh|sh)\s+-(?:l?c|cl)\s+(.+)$",
    re.DOTALL,
)
ENV_ASSIGNMENT_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

LONG_BUILD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[\s/])xcodebuild(?:\s|$)"),
    re.compile(r"(?:^|[\s/])cargo(?:\s|$)"),
    re.compile(r"(?:^|[\s/])swift\s+(?:build|test)(?:\s|$)"),
    re.compile(r"(?:^|[\s/])(?:npm|pnpm|yarn)(?:\s|$)"),
    re.compile(r"(?:^|[\s/])docker(?:\s|$)"),
    re.compile(r"(?:^|[\s/])pytest(?:\s|$)"),
    re.compile(r"(?:^|[\s/])go\s+test(?:\s|$)"),
    re.compile(r"(?:^|[\s/])notarytool(?:\s|$)"),
    re.compile(r"build-npm-packages"),
)

TEST_OR_BUILD_SUBCOMMANDS = frozenset({
    "test",
    "tests",
    "build",
    "check",
    "clippy",
    "lint",
    "typecheck",
    "verify",
    "compile",
})
DIRECT_TEST_OR_BUILD_TOOLS = frozenset({
    "pytest",
    "unittest",
    "xcodebuild",
    "jest",
    "vitest",
    "mocha",
    "rspec",
    "ctest",
    "mypy",
    "pyright",
    "ruff",
    "flake8",
    "eslint",
    "tsc",
    "gradle",
    "mvn",
})


def _truncate_line(text: str, limit: int) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: max(0, limit - 3)] + "..."


def _canonical_tool_key(tool_name: str) -> str:
    return (tool_name or "").strip().lower().replace("-", "_").replace(" ", "_")


def _canonical_tool_family(tool_name: str) -> str:
    key = _canonical_tool_key(tool_name)
    if not key:
        return ""
    if key in EDIT_TOOL_NAMES:
        return "edit"
    if key in EXEC_TOOL_NAMES:
        return "exec"
    if key in READ_TOOL_NAMES:
        return "read"
    if key in SUBAGENT_TOOL_NAMES:
        return "subagent"
    if key in WAIT_TOOL_NAMES:
        return "wait"
    return key


def _extract_summary_line(ansi_clean_head: str, tool_name: str = "") -> str:
    lines: list[str] = []
    for raw_line in ansi_clean_head.splitlines():
        redacted = USER_PREFIX_RE.sub("~/", raw_line).strip()
        if redacted:
            lines.append(redacted)
    if not lines:
        label = (tool_name or "").strip()
        return _truncate_line(f"{label} error" if label else "Tool error", ERROR_SUMMARY_LIMIT)
    if lines[0].lower().startswith("traceback (most recent call last)"):
        for candidate in reversed(lines[1:]):
            if HIGH_SIGNAL_ERROR_LINE_RE.search(candidate):
                return _truncate_line(candidate, ERROR_SUMMARY_LIMIT)
    for candidate in lines:
        if HIGH_SIGNAL_ERROR_LINE_RE.search(candidate):
            return _truncate_line(candidate, ERROR_SUMMARY_LIMIT)
    return _truncate_line(lines[0], ERROR_SUMMARY_LIMIT)


def normalize_error_signature(text: str, tool_name: str = "") -> tuple[str, str]:
    """Normalize an error string (inspecting at most 2048 chars) into ``(sig16, summary)``."""
    head = str(text or "")[:ERROR_INSPECT_LIMIT]
    clean = ANSI_ESCAPE_RE.sub("", head)
    summary = _extract_summary_line(clean, tool_name=tool_name)

    norm = clean
    norm = ISO_TIMESTAMP_RE.sub(" ", norm)
    norm = SYSLOG_TIMESTAMP_RE.sub(" ", norm)
    norm = UUID_RE.sub(" ", norm)
    norm = HEX_ADDR_RE.sub(" ", norm)
    norm = WALL_CLOCK_RE.sub(" ", norm)
    norm = VAR_FOLDERS_RE.sub("/tmp", norm)
    norm = TMP_PATH_RE.sub("/tmp", norm)
    norm = USER_PREFIX_RE.sub("", norm)
    norm = DURATION_RE.sub(" ", norm)
    norm = PID_PORT_LABEL_RE.sub(" ", norm)
    norm = BRACKET_PID_RE.sub(r"\1", norm)
    norm = LOCAL_PORT_RE.sub(r"\1", norm)
    norm = LINE_COL_SUFFIX_RE.sub("", norm)
    norm = LINE_COL_WORD_RE.sub(" ", norm)
    norm = " ".join(norm.split()).lower()

    material = norm if norm else f"empty:{_canonical_tool_family(tool_name)}"
    sig = hashlib.blake2b(material.encode("utf-8", errors="replace"), digest_size=8).hexdigest()
    return sig, summary


def _canonicalize_target_path(raw_path: str) -> tuple[bool, str]:
    """Return ``(is_virtual_ignore, canonical_rel_path)``."""
    cleaned = raw_path.strip().strip("'\"")
    if not cleaned:
        return False, ""
    if cleaned.lower().startswith("out://"):
        return True, ""
    if cleaned.lower().startswith("file://"):
        cleaned = cleaned[7:]
    cleaned = cleaned.replace("\\", "/")
    cleaned = USER_PREFIX_RE.sub("", cleaned)
    if cleaned.startswith("~/"):
        cleaned = cleaned[2:]
    normalized = posixpath.normpath(cleaned)
    if normalized in {".", "/"}:
        return False, ""
    normalized = normalized.lstrip("/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    return False, normalized


def _maybe_parse_json_dict(input_obj: Any) -> Any:
    if isinstance(input_obj, str):
        stripped = input_obj.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, TypeError):
                pass
    return input_obj


def _extract_edit_target(input_obj: Any) -> tuple[bool, str]:
    obj = _maybe_parse_json_dict(input_obj)
    raw_candidates: list[str] = []
    if isinstance(obj, dict):
        for key in (
            "file_path",
            "path",
            "target",
            "target_file",
            "TargetFile",
            "Path",
            "notebook_path",
            "uri",
        ):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                raw_candidates.append(val)
                break
        if not raw_candidates:
            edits = obj.get("edits") or obj.get("Edits")
            if isinstance(edits, list):
                for entry in edits[:8]:
                    if isinstance(entry, dict):
                        for key in ("file_path", "path", "target", "TargetFile", "Path", "uri"):
                            val = entry.get(key)
                            if isinstance(val, str) and val.strip():
                                raw_candidates.append(val)
                                break
                    if raw_candidates:
                        break
        if not raw_candidates:
            for patch_key in ("patch", "diff", "input"):
                patch_text = obj.get(patch_key)
                if isinstance(patch_text, str) and patch_text:
                    matches = PATCH_HEADER_RE.findall(patch_text) or UNIFIED_DIFF_FILE_RE.findall(patch_text)
                    raw_candidates.extend(m for m in matches if m != "/dev/null")
                    if raw_candidates:
                        break
    elif isinstance(obj, str) and obj.strip():
        matches = PATCH_HEADER_RE.findall(obj) or UNIFIED_DIFF_FILE_RE.findall(obj)
        if matches:
            raw_candidates.extend(m for m in matches if m != "/dev/null")
        elif "\n" not in obj and len(obj) <= 512:
            raw_candidates.append(obj)

    if not raw_candidates:
        return False, ""

    saw_virtual = False
    for raw in raw_candidates:
        is_virtual, canonical = _canonicalize_target_path(raw)
        if is_virtual:
            saw_virtual = True
            continue
        if canonical:
            return False, canonical
    if saw_virtual:
        return True, ""
    return False, ""


def _unwrap_shell_command(cmd: str) -> str:
    stripped = cmd.strip()
    match = SHELL_WRAPPER_RE.match(stripped)
    if not match:
        return stripped
    inner = match.group(1).strip()
    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in {"'", '"'}:
        return inner[1:-1].strip()
    try:
        tokens = shlex.split(inner)
        if len(tokens) == 1:
            return tokens[0].strip()
    except ValueError:
        pass
    return inner


def _normalize_exec_command(input_obj: Any) -> str:
    obj = _maybe_parse_json_dict(input_obj)
    raw_cmd = ""
    if isinstance(obj, dict):
        for key in ("command", "cmd", "CommandLine", "script"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                raw_cmd = val
                break
            if isinstance(val, list) and val:
                joined = " ".join(str(part) for part in val if part is not None)
                if len(val) >= 3 and Path(str(val[0])).name in {"bash", "zsh", "sh"} and str(val[1]) in {"-c", "-lc", "-cl"}:
                    raw_cmd = str(val[2])
                else:
                    raw_cmd = joined
                break
        if not raw_cmd and isinstance(obj.get("args"), list):
            raw_cmd = " ".join(str(x) for x in obj["args"] if x is not None)
    elif isinstance(obj, list) and obj:
        if len(obj) >= 3 and Path(str(obj[0])).name in {"bash", "zsh", "sh"} and str(obj[1]) in {"-c", "-lc", "-cl"}:
            raw_cmd = str(obj[2])
        else:
            raw_cmd = " ".join(str(x) for x in obj if x is not None)
    elif isinstance(obj, str):
        raw_cmd = obj

    cmd = _unwrap_shell_command(raw_cmd)
    if not cmd:
        return ""

    # Iteratively strip redirections and trailing head/tail/cat pipes in any order.
    prev = None
    while prev != cmd:
        prev = cmd
        cmd = REDIRECT_NOISE_RE.sub(" ", cmd).strip()
        cmd = TRAILING_PIPE_FILTER_RE.sub("", cmd).strip()
        cmd = REDIRECT_NOISE_RE.sub(" ", cmd).strip()

    cmd = LEADING_TIMEOUT_CMD_RE.sub("", cmd).strip()
    cmd = INLINE_TIMEOUT_FLAG_RE.sub(" ", cmd).strip()
    cmd = cmd.rstrip(";").strip()
    return " ".join(cmd.split())


def _extract_read_target(input_obj: Any) -> str:
    obj = _maybe_parse_json_dict(input_obj)
    if isinstance(obj, dict):
        for key in (
            "file_path",
            "path",
            "Path",
            "DirectoryPath",
            "SearchPath",
            "pattern",
            "Query",
            "query",
            "url",
        ):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                _virt, norm_path = _canonicalize_target_path(val)
                return norm_path or " ".join(val.split())[:120]
    elif isinstance(obj, str) and obj.strip():
        return " ".join(obj.split())[:120]
    return ""


def normalize_tool_action(tool_name: str, input_obj: Any) -> tuple[str, str]:
    """Normalize a provider tool call into ``(action_kind, normalized_target)``."""
    raw_name = str(tool_name or "").strip()
    key = _canonical_tool_key(raw_name)
    if key in EDIT_TOOL_NAMES:
        is_virtual, rel_path = _extract_edit_target(input_obj)
        if is_virtual:
            return ("ignore", "")
        return ("edit", rel_path)
    if key in EXEC_TOOL_NAMES:
        return ("exec", _normalize_exec_command(input_obj))
    if key in READ_TOOL_NAMES:
        return ("read", _extract_read_target(input_obj))
    if key in SUBAGENT_TOOL_NAMES:
        return ("subagent", raw_name)
    if key in WAIT_TOOL_NAMES:
        return ("wait", raw_name)
    return ("other", raw_name.lower())


def _extract_command_family(normalized_cmd: str) -> str:
    """Map a normalized shell command to a stable family key (e.g. ``pytest``, ``cargo:test``)."""
    if not normalized_cmd:
        return ""
    segment = normalized_cmd
    while segment.startswith("cd ") and "&&" in segment:
        segment = segment.split("&&", 1)[1].strip()
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    while tokens and (ENV_ASSIGNMENT_TOKEN_RE.match(tokens[0]) or tokens[0] in {"env", "sudo", "nohup", "nice", "time"}):
        tokens.pop(0)
    if not tokens:
        return ""

    prog = Path(tokens[0]).name.lower()
    if prog.startswith("python"):
        prog = "python"
    if prog == "uv" and len(tokens) >= 3 and tokens[1] == "run":
        tokens = tokens[2:]
        prog = Path(tokens[0]).name.lower()
        if prog.startswith("python"):
            prog = "python"
    elif prog in {"npx", "bunx"} and len(tokens) >= 2:
        tokens = tokens[1:]
        prog = Path(tokens[0]).name.lower()

    if prog == "python":
        for idx, tok in enumerate(tokens[1:], start=1):
            if tok == "-m" and idx + 1 < len(tokens):
                mod = tokens[idx + 1].split(".")[0].lower()
                return mod
        for tok in tokens[1:]:
            if not tok.startswith("-"):
                return f"python:{Path(tok).name.lower()}"
        return "python"

    if prog in {"cargo", "swift", "go", "npm", "pnpm", "yarn", "git", "docker", "make"}:
        sub_tokens = [t for t in tokens[1:] if not t.startswith("-")]
        if sub_tokens:
            sub = sub_tokens[0].lower()
            if prog in {"npm", "pnpm", "yarn"} and sub == "run" and len(sub_tokens) >= 2:
                sub = sub_tokens[1].lower()
            return f"{prog}:{sub}"
    return prog


def _is_long_build_command(normalized_cmd: str) -> bool:
    if not normalized_cmd:
        return False
    lowered = normalized_cmd.lower()
    return any(pattern.search(lowered) for pattern in LONG_BUILD_PATTERNS)


def _is_test_or_build_command(normalized_cmd: str) -> bool:
    if not normalized_cmd:
        return False
    family = _extract_command_family(normalized_cmd)
    if not family:
        return False
    base, _, sub = family.partition(":")
    if base in DIRECT_TEST_OR_BUILD_TOOLS:
        return True
    if sub in TEST_OR_BUILD_SUBCOMMANDS:
        return True
    lowered = normalized_cmd.lower()
    return bool(
        re.search(r"\b(?:pytest|unittest|xcodebuild|swift\s+(?:test|build)|cargo\s+(?:test|build|check|clippy)|go\s+(?:test|build))\b", lowered)
    )


def _extract_event_payload(event: dict[str, Any]) -> dict[str, Any]:
    payload = event.get("payload")
    if isinstance(payload, dict):
        return payload
    return {
        k: v
        for k, v in event.items()
        if k not in {"seq", "kind", "ingested_at", "raw"}
    }


def _extract_result_text(payload: dict[str, Any]) -> str:
    for key in ("content", "error", "stderr", "output", "text"):
        val = payload.get(key)
        if isinstance(val, str) and val:
            return val
        if isinstance(val, list) and val:
            parts: list[str] = []
            for item in val[:16]:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    txt = item.get("text") or item.get("content") or ""
                    if txt:
                        parts.append(str(txt))
            if parts:
                return "\n".join(parts)
    return ""


def _is_failed_tool_result(payload: dict[str, Any]) -> bool:
    if bool(payload.get("is_error")):
        return True
    status = str(payload.get("status") or "").strip().lower()
    if status in {"error", "failed", "failure"}:
        return True
    for key in ("exit_code", "returncode", "exitCode"):
        code = payload.get(key)
        if code is not None and code != "":
            try:
                if int(code) != 0:
                    return True
            except (ValueError, TypeError):
                pass
    meta = payload.get("metadata")
    if isinstance(meta, dict):
        for key in ("exit_code", "returncode", "exitCode"):
            code = meta.get(key)
            if code is not None and code != "":
                try:
                    if int(code) != 0:
                        return True
                except (ValueError, TypeError):
                    pass
    return False


@dataclass
class _OpenCall:
    call_id: str
    seq: int
    kind: str
    target: str
    tool_name: str
    started_monotonic: float
    thrash_entry: dict[str, Any] | None = None


@dataclass
class _SessionState:
    session_key: str
    generation: int
    last_seq: int = 0
    turn_active: bool = False
    lifecycle_state: str = "idle"
    last_activity_monotonic: float = 0.0
    stall_alerted_in_episode: bool = False

    open_calls: OrderedDict[str, _OpenCall] = field(default_factory=OrderedDict)
    open_wait_call_ids: set[str] = field(default_factory=set)

    # Signal 1: sliding window of last 12 tool results + episode error counts.
    recent_results: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=REPEATED_ERROR_WINDOW)
    )
    window_error_counts: Counter[str] = field(default_factory=Counter)
    episode_error_counts: OrderedDict[str, int] = field(default_factory=OrderedDict)
    episode_error_summaries: dict[str, str] = field(default_factory=dict)
    family_to_error_sigs: dict[str, set[str]] = field(default_factory=dict)
    error_repeats_by_seq: OrderedDict[int, int] = field(default_factory=OrderedDict)

    # Signal 2: sliding window of last 16 tool calls.
    thrash_window: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=FILE_THRASH_WINDOW)
    )
    thrash_alerted_counts: dict[str, int] = field(default_factory=dict)

    # Signal 3: sliding window of last 12 exec results.
    exec_window: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=FAILING_CMD_WINDOW)
    )
    episode_cmd_fail_counts: OrderedDict[str, int] = field(default_factory=OrderedDict)

    # Active advisories keyed by collapse_id.
    active_advisories: OrderedDict[str, dict[str, Any]] = field(default_factory=OrderedDict)


class SessionLoopDetector:
    """Thread-safe O(1) incremental detector for agent loops and silent stalls."""

    def __init__(self, *, max_sessions: int = DEFAULT_MAX_SESSIONS) -> None:
        self._max_sessions = max(16, int(max_sessions))
        self._lock = threading.RLock()
        self._sessions: OrderedDict[str, _SessionState] = OrderedDict()
        self._prev_ClockSample: tuple[float, float] | None = None

    def _get_or_create_session_locked(
        self,
        session_key: str,
        generation: int,
        mono_now: float,
    ) -> _SessionState:
        gen = max(1, int(generation))
        existing = self._sessions.get(session_key)
        if existing is not None and existing.generation == gen:
            self._sessions.move_to_end(session_key)
            return existing
        state = _SessionState(
            session_key=session_key,
            generation=gen,
            last_activity_monotonic=mono_now,
        )
        self._sessions[session_key] = state
        self._sessions.move_to_end(session_key)
        while len(self._sessions) > self._max_sessions:
            self._sessions.popitem(last=False)
        return state

    def remove_session(self, session_key: str) -> None:
        with self._lock:
            self._sessions.pop(session_key, None)

    @staticmethod
    def _clear_stall_advisory_locked(state: _SessionState) -> None:
        stall_id = f"stall:silent:{state.session_key}:{state.generation}"
        state.active_advisories.pop(stall_id, None)
        state.stall_alerted_in_episode = False

    @classmethod
    def _reset_episode_on_user_turn_locked(cls, state: _SessionState) -> None:
        state.recent_results.clear()
        state.window_error_counts.clear()
        state.episode_error_counts.clear()
        state.episode_error_summaries.clear()
        state.family_to_error_sigs.clear()
        state.thrash_window.clear()
        state.thrash_alerted_counts.clear()
        state.exec_window.clear()
        state.episode_cmd_fail_counts.clear()
        state.open_calls.clear()
        state.open_wait_call_ids.clear()
        state.active_advisories.clear()
        state.stall_alerted_in_episode = False

    @staticmethod
    def _clear_command_family_errors_locked(state: _SessionState, family_key: str) -> None:
        if not family_key:
            return
        sigs = state.family_to_error_sigs.pop(family_key, None)
        if not sigs:
            return
        for sig in sigs:
            state.episode_error_counts.pop(sig, None)
            state.episode_error_summaries.pop(sig, None)
            state.window_error_counts.pop(sig, None)
            state.active_advisories.pop(f"loop:error:{state.session_key}:{sig}", None)
        for item in state.recent_results:
            if item.get("error_sig") in sigs:
                item["cleared"] = True

    @staticmethod
    def _clear_thrash_locked(state: _SessionState) -> None:
        state.thrash_window.clear()
        state.thrash_alerted_counts.clear()
        stale_keys = [
            cid for cid, adv in state.active_advisories.items()
            if adv.get("signal") == "file_thrash"
        ]
        for cid in stale_keys:
            state.active_advisories.pop(cid, None)

    @staticmethod
    def _clear_failing_command_locked(state: _SessionState, norm_cmd: str, family_key: str) -> None:
        if not norm_cmd:
            return
        cmd_sig = hashlib.blake2b(norm_cmd.encode("utf-8", errors="replace"), digest_size=8).hexdigest()
        state.episode_cmd_fail_counts.pop(norm_cmd, None)
        state.active_advisories.pop(f"loop:cmd:{state.session_key}:{cmd_sig}", None)
        for entry in state.exec_window:
            if entry.get("cmd") == norm_cmd or (family_key and entry.get("family") == family_key):
                if entry.get("cmd") == norm_cmd:
                    entry["failed"] = False
        if family_key:
            to_drop = [
                cid for cid, adv in list(state.active_advisories.items())
                if adv.get("signal") == "repeated_failing_command"
                and _extract_command_family(str(adv.get("target") or "")) == family_key
            ]
            for cid in to_drop:
                target_cmd = str(state.active_advisories[cid].get("target") or "")
                state.episode_cmd_fail_counts.pop(target_cmd, None)
                state.active_advisories.pop(cid, None)
            for entry in state.exec_window:
                if entry.get("family") == family_key:
                    entry["failed"] = False

    @staticmethod
    def _push_recent_result_locked(state: _SessionState, entry: dict[str, Any]) -> None:
        if len(state.recent_results) == REPEATED_ERROR_WINDOW:
            evicted = state.recent_results[0]
            old_sig = evicted.get("error_sig")
            if old_sig and not evicted.get("cleared"):
                remaining = state.window_error_counts.get(old_sig, 0) - 1
                if remaining <= 0:
                    state.window_error_counts.pop(old_sig, None)
                else:
                    state.window_error_counts[old_sig] = remaining
        state.recent_results.append(entry)
        sig = entry.get("error_sig")
        if sig and not entry.get("cleared"):
            state.window_error_counts[sig] += 1

    @staticmethod
    def _store_advisory_locked(state: _SessionState, advisory: dict[str, Any]) -> dict[str, Any]:
        cid = str(advisory["collapse_id"])
        state.active_advisories[cid] = advisory
        state.active_advisories.move_to_end(cid)
        while len(state.active_advisories) > 64:
            state.active_advisories.popitem(last=False)
        return dict(advisory)

    def _check_file_thrash_locked(
        self,
        state: _SessionState,
        seq: int,
        wall_now: float,
        emitted: OrderedDict[str, dict[str, Any]],
    ) -> None:
        error_count = sum(1 for item in state.thrash_window if item.get("is_error"))
        if error_count < FILE_THRASH_MIN_ERRORS:
            return
        edit_counts: Counter[str] = Counter()
        for item in state.thrash_window:
            if item.get("kind") == "edit" and item.get("target"):
                edit_counts[str(item["target"])] += 1
        for target_file, edit_count in edit_counts.items():
            if edit_count < FILE_THRASH_MIN_EDITS:
                continue
            prev_alerted = state.thrash_alerted_counts.get(target_file, 0)
            collapse_id = f"loop:thrash:{state.session_key}:{target_file}"
            if edit_count <= prev_alerted and collapse_id in state.active_advisories:
                continue
            state.thrash_alerted_counts[target_file] = edit_count
            short_name = Path(target_file).name or target_file
            advisory = self._store_advisory_locked(
                state,
                {
                    "signal": "file_thrash",
                    "collapse_id": collapse_id,
                    "session_key": state.session_key,
                    "generation": state.generation,
                    "occurrence_count": edit_count,
                    "error_count": error_count,
                    "seq": seq,
                    "target": target_file,
                    "signature": target_file,
                    "title": f"Thrashing on {short_name} ({edit_count} edits, {error_count} errors)",
                    "summary": (
                        f"Edited {target_file} {edit_count} times across {error_count} recent errors "
                        "without a clean test or build pass."
                    ),
                    "detected_at": wall_now,
                },
            )
            emitted[collapse_id] = advisory

    def on_events_appended(
        self,
        session_key: str,
        generation: int,
        events: list[dict[str, Any]],
        *,
        now_monotonic: float | None = None,
        now_wall: float | None = None,
    ) -> list[dict[str, Any]]:
        """Process newly appended neutral session events in O(1) per event."""
        mono_now = float(now_monotonic) if now_monotonic is not None else time.monotonic()
        wall_now = float(now_wall) if now_wall is not None else time.time()
        emitted: OrderedDict[str, dict[str, Any]] = OrderedDict()

        with self._lock:
            if (now_monotonic is None and now_wall is None) or (
                now_monotonic is not None and now_wall is not None
            ):
                self._prev_ClockSample = (mono_now, wall_now)
            elif now_monotonic is not None and self._prev_ClockSample is not None:
                mp, wp = self._prev_ClockSample
                self._prev_ClockSample = (mono_now, wp + (mono_now - mp))
            elif self._prev_ClockSample is None:
                self._prev_ClockSample = (mono_now, wall_now)
            state = self._get_or_create_session_locked(session_key, generation, mono_now)
            if not events:
                return []

            for event in events:
                if not isinstance(event, dict):
                    continue
                seq = max(0, int(event.get("seq") or 0))
                if seq > 0 and seq <= state.last_seq:
                    continue
                if seq > state.last_seq:
                    state.last_seq = seq

                kind = str(event.get("kind") or "").strip().lower()
                payload = _extract_event_payload(event)

                state.last_activity_monotonic = mono_now
                self._clear_stall_advisory_locked(state)

                if kind == "block_text":
                    role = str(payload.get("role") or "").strip().lower()
                    if role == "user":
                        self._reset_episode_on_user_turn_locked(state)
                        state.turn_active = True
                        state.lifecycle_state = "running"
                    elif role == "assistant":
                        state.turn_active = True
                        if state.lifecycle_state in IDLE_LIFECYCLE_SUBTYPES:
                            state.lifecycle_state = "running"

                elif kind in {"thinking", "block_thinking"}:
                    state.turn_active = True
                    state.lifecycle_state = "running"

                elif kind == "tool_call":
                    state.turn_active = True
                    state.lifecycle_state = "running"
                    tool_name = str(payload.get("name") or payload.get("tool_name") or "Tool")
                    call_id = str(payload.get("call_id") or f"seq-{seq}")
                    input_obj = payload.get("questions") if "questions" in payload and payload.get("input") is None else payload.get("input")
                    action_kind, action_target = normalize_tool_action(tool_name, input_obj)
                    if action_kind == "ignore":
                        continue

                    thrash_entry: dict[str, Any] | None = None
                    if action_kind != "wait":
                        thrash_entry = {
                            "seq": seq,
                            "call_id": call_id,
                            "kind": action_kind,
                            "target": action_target,
                            "is_error": False,
                        }
                        state.thrash_window.append(thrash_entry)

                    open_call = _OpenCall(
                        call_id=call_id,
                        seq=seq,
                        kind=action_kind,
                        target=action_target,
                        tool_name=tool_name,
                        started_monotonic=mono_now,
                        thrash_entry=thrash_entry,
                    )
                    state.open_calls[call_id] = open_call
                    state.open_calls.move_to_end(call_id)
                    if action_kind == "wait":
                        state.open_wait_call_ids.add(call_id)
                    while len(state.open_calls) > MAX_OPEN_CALLS_PER_SESSION:
                        dropped_id, _ = state.open_calls.popitem(last=False)
                        state.open_wait_call_ids.discard(dropped_id)

                    if action_kind == "edit" and action_target:
                        self._check_file_thrash_locked(state, seq, wall_now, emitted)

                elif kind == "tool_result":
                    call_id = str(payload.get("call_id") or "")
                    matched_call = state.open_calls.pop(call_id, None) if call_id else None
                    if call_id:
                        # Only remove this specific call_id; never clear sibling wait calls.
                        state.open_wait_call_ids.discard(call_id)

                    tool_name = (
                        matched_call.tool_name
                        if matched_call is not None
                        else str(payload.get("name") or payload.get("tool_name") or "")
                    )
                    if matched_call is not None:
                        action_kind = matched_call.kind
                        action_target = matched_call.target
                    elif tool_name:
                        action_kind, action_target = normalize_tool_action(tool_name, payload.get("input"))
                    else:
                        action_kind, action_target = ("other", "")

                    if action_kind == "ignore":
                        continue

                    failed = _is_failed_tool_result(payload)
                    family_key = ""
                    if action_kind == "exec":
                        family_key = _extract_command_family(action_target)
                    elif action_kind == "edit" and action_target:
                        family_key = f"edit:{action_target}"

                    if failed:
                        err_text = _extract_result_text(payload)
                        error_sig, error_summary = normalize_error_signature(err_text, tool_name=tool_name)
                        self._push_recent_result_locked(
                            state,
                            {
                                "seq": seq,
                                "is_error": True,
                                "error_sig": error_sig,
                                "family": family_key,
                                "cleared": False,
                            },
                        )
                        prev_count = state.episode_error_counts.get(error_sig, 0)
                        next_count = prev_count + 1
                        state.episode_error_counts[error_sig] = next_count
                        state.episode_error_counts.move_to_end(error_sig)
                        state.episode_error_summaries[error_sig] = error_summary
                        while len(state.episode_error_counts) > MAX_EPISODE_SIGNATURES:
                            evicted_sig, _ = state.episode_error_counts.popitem(last=False)
                            state.episode_error_summaries.pop(evicted_sig, None)

                        if family_key:
                            state.family_to_error_sigs.setdefault(family_key, set()).add(error_sig)

                        if next_count >= 2 and seq > 0:
                            state.error_repeats_by_seq[seq] = next_count
                            state.error_repeats_by_seq.move_to_end(seq)
                            while len(state.error_repeats_by_seq) > MAX_SEQ_REPEATS_PER_SESSION:
                                state.error_repeats_by_seq.popitem(last=False)

                        collapse_id = f"loop:error:{state.session_key}:{error_sig}"
                        window_hits = state.window_error_counts.get(error_sig, 0)
                        if window_hits >= REPEATED_ERROR_THRESHOLD or collapse_id in state.active_advisories:
                            advisory = self._store_advisory_locked(
                                state,
                                {
                                    "signal": "repeated_error",
                                    "collapse_id": collapse_id,
                                    "session_key": state.session_key,
                                    "generation": state.generation,
                                    "occurrence_count": next_count,
                                    "seq": seq,
                                    "signature": error_sig,
                                    "error_sig": error_sig,
                                    "target": action_target or None,
                                    "title": f"Same error repeated ×{next_count}",
                                    "summary": error_summary,
                                    "detected_at": wall_now,
                                },
                            )
                            emitted[collapse_id] = advisory

                        if matched_call is not None and matched_call.thrash_entry is not None:
                            matched_call.thrash_entry["is_error"] = True
                        else:
                            state.thrash_window.append(
                                {
                                    "seq": seq,
                                    "call_id": call_id,
                                    "kind": action_kind,
                                    "target": action_target,
                                    "is_error": True,
                                }
                            )
                        self._check_file_thrash_locked(state, seq, wall_now, emitted)

                        if action_kind == "exec" and action_target:
                            state.exec_window.append(
                                {
                                    "seq": seq,
                                    "cmd": action_target,
                                    "family": family_key,
                                    "failed": True,
                                }
                            )
                            cmd_ep_count = state.episode_cmd_fail_counts.get(action_target, 0) + 1
                            state.episode_cmd_fail_counts[action_target] = cmd_ep_count
                            state.episode_cmd_fail_counts.move_to_end(action_target)
                            while len(state.episode_cmd_fail_counts) > MAX_EPISODE_SIGNATURES:
                                state.episode_cmd_fail_counts.popitem(last=False)

                            window_cmd_fails = sum(
                                1
                                for item in state.exec_window
                                if item.get("failed") and item.get("cmd") == action_target
                            )
                            cmd_sig = hashlib.blake2b(
                                action_target.encode("utf-8", errors="replace"),
                                digest_size=8,
                            ).hexdigest()
                            cmd_collapse_id = f"loop:cmd:{state.session_key}:{cmd_sig}"
                            if window_cmd_fails >= FAILING_CMD_THRESHOLD or cmd_collapse_id in state.active_advisories:
                                count_val = max(window_cmd_fails, cmd_ep_count)
                                short_cmd = _truncate_line(action_target, 64)
                                cmd_adv = self._store_advisory_locked(
                                    state,
                                    {
                                        "signal": "repeated_failing_command",
                                        "collapse_id": cmd_collapse_id,
                                        "session_key": state.session_key,
                                        "generation": state.generation,
                                        "occurrence_count": count_val,
                                        "seq": seq,
                                        "signature": cmd_sig,
                                        "target": action_target,
                                        "title": f"Command failed ×{count_val}: {short_cmd}",
                                        "summary": f"{short_cmd} — {error_summary}",
                                        "detected_at": wall_now,
                                    },
                                )
                                emitted[cmd_collapse_id] = cmd_adv
                    else:
                        # Clean success: does NOT reset repeated_error on file edits,
                        # only clears errors belonging to the SAME command family!
                        self._push_recent_result_locked(
                            state,
                            {
                                "seq": seq,
                                "is_error": False,
                                "error_sig": None,
                                "family": family_key,
                                "cleared": False,
                            },
                        )
                        if family_key:
                            self._clear_command_family_errors_locked(state, family_key)

                        if action_kind == "exec" and action_target:
                            state.exec_window.append(
                                {
                                    "seq": seq,
                                    "cmd": action_target,
                                    "family": family_key,
                                    "failed": False,
                                }
                            )
                            self._clear_failing_command_locked(state, action_target, family_key)
                            if _is_test_or_build_command(action_target):
                                self._clear_thrash_locked(state)

                elif kind == "lifecycle":
                    subtype = str(payload.get("subtype") or payload.get("status") or "").strip().lower()
                    if subtype in IDLE_LIFECYCLE_SUBTYPES:
                        state.turn_active = False
                        state.lifecycle_state = subtype
                        state.open_calls.clear()
                        state.open_wait_call_ids.clear()
                        self._clear_stall_advisory_locked(state)
                    elif subtype in {"turn_start", "running", "started", "busy", "working"}:
                        state.turn_active = True
                        state.lifecycle_state = "running"

        return list(emitted.values())

    @staticmethod
    def _stall_threshold_for_state(state: _SessionState) -> tuple[float, str | None]:
        has_subagent = False
        has_long_exec = False
        has_generic_exec = False
        open_target: str | None = None

        for call in state.open_calls.values():
            if call.kind == "subagent":
                has_subagent = True
                open_target = call.tool_name
            elif call.kind == "exec":
                if _is_long_build_command(call.target):
                    has_long_exec = True
                    open_target = call.target or call.tool_name
                else:
                    has_generic_exec = True
                    if open_target is None:
                        open_target = call.target or call.tool_name
            elif open_target is None:
                open_target = call.target or call.tool_name

        if has_subagent:
            return STALL_SUBAGENT_SECONDS, open_target
        if has_long_exec:
            return STALL_LONG_EXEC_SECONDS, open_target
        if has_generic_exec:
            return STALL_GENERIC_EXEC_SECONDS, open_target
        return STALL_THINKING_SECONDS, open_target

    def evaluate_stalls(
        self,
        *,
        now_monotonic: float | None = None,
        now_wall: float | None = None,
        session_facts: dict[str, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate silent stall timers across tracked sessions with lid-sleep protection."""
        mono_now = float(now_monotonic) if now_monotonic is not None else time.monotonic()
        facts_map = session_facts or {}
        fired: list[dict[str, Any]] = []

        with self._lock:
            if self._prev_ClockSample is not None:
                mono_prev, wall_prev = self._prev_ClockSample
                if now_wall is not None:
                    wall_now = float(now_wall)
                elif now_monotonic is not None:
                    # Synthetic monotonic clock without synthetic wall clock: advance linearly.
                    wall_now = wall_prev + (mono_now - mono_prev)
                else:
                    wall_now = time.time()

                drift = abs((wall_now - wall_prev) - (mono_now - mono_prev))
                self._prev_ClockSample = (mono_now, wall_now)
                if drift > SLEEP_DRIFT_THRESHOLD_SECONDS:
                    for state in self._sessions.values():
                        state.last_activity_monotonic = mono_now
                        self._clear_stall_advisory_locked(state)
                    return []
            else:
                wall_now = float(now_wall) if now_wall is not None else time.time()
                self._prev_ClockSample = (mono_now, wall_now)

            for session_key, state in self._sessions.items():
                facts = facts_map.get(session_key) or {}
                fact_gen = facts.get("generation")
                if fact_gen is not None and int(fact_gen) != state.generation:
                    continue

                fact_status = str(
                    facts.get("status")
                    or facts.get("state")
                    or facts.get("activity_state")
                    or ""
                ).strip().lower()

                is_idle_or_closed = (
                    fact_status in IDLE_FACT_STATES
                    or facts.get("is_idle") is True
                    or facts.get("is_closed") is True
                    or facts.get("active") is False
                    or (not state.turn_active and fact_status not in {"running", "working", "busy", "thinking", "active"})
                )
                if is_idle_or_closed:
                    self._clear_stall_advisory_locked(state)
                    continue

                is_waiting = (
                    bool(state.open_wait_call_ids)
                    or bool(facts.get("needs_input"))
                    or bool(facts.get("waiting"))
                    or bool(facts.get("awaiting_input"))
                    or bool(facts.get("awaiting_approval"))
                    or fact_status in WAITING_FACT_STATES
                )
                if is_waiting:
                    self._clear_stall_advisory_locked(state)
                    continue

                threshold_s, open_target = self._stall_threshold_for_state(state)
                idle_s = max(0.0, mono_now - state.last_activity_monotonic)
                if idle_s < threshold_s:
                    continue

                collapse_id = f"stall:silent:{state.session_key}:{state.generation}"
                idle_int = int(idle_s)
                context_desc = f"while running {_truncate_line(open_target, 60)}" if open_target else "with no open tool"
                advisory = self._store_advisory_locked(
                    state,
                    {
                        "signal": "silent_stall",
                        "collapse_id": collapse_id,
                        "session_key": state.session_key,
                        "generation": state.generation,
                        "occurrence_count": 1,
                        "seq": state.last_seq or None,
                        "signature": f"gen-{state.generation}",
                        "target": open_target,
                        "idle_seconds": round(idle_s, 3),
                        "threshold_seconds": threshold_s,
                        "title": f"Silent stall ({idle_int}s without events)",
                        "summary": f"No session events for {idle_int}s {context_desc} (threshold {int(threshold_s)}s).",
                        "detected_at": wall_now,
                    },
                )
                if not state.stall_alerted_in_episode:
                    state.stall_alerted_in_episode = True
                    fired.append(advisory)

        return fired

    def session_status(self, session_key: str, *, generation: int | None = None) -> dict[str, Any]:
        """Return active advisories and repeat error telemetry for ``session_key``."""
        with self._lock:
            state = self._sessions.get(session_key)
            if state is None or (generation is not None and state.generation != int(generation)):
                return {
                    "active_advisories": [],
                    "max_error_repeat": 0,
                    "error_repeats_by_seq": {},
                }
            max_repeat = max(
                (count for count in state.episode_error_counts.values() if count >= 2),
                default=0,
            )
            return {
                "active_advisories": [dict(adv) for adv in state.active_advisories.values()],
                "max_error_repeat": max_repeat,
                "error_repeats_by_seq": dict(state.error_repeats_by_seq),
            }

    def annotate_events_with_error_repeats(
        self,
        session_key: str,
        generation: int,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return events with ``error_repeat_count: N`` (``N >= 2``) attached to matching ``tool_result`` rows."""
        if not events:
            return []
        gen = max(1, int(generation))
        with self._lock:
            state = self._sessions.get(session_key)
            if state is None or state.generation != gen or not state.error_repeats_by_seq:
                return list(events)
            repeats_map = dict(state.error_repeats_by_seq)

        annotated: list[dict[str, Any]] = []
        for event in events:
            if not isinstance(event, dict):
                annotated.append(event)
                continue
            seq = int(event.get("seq") or 0)
            repeat_count = repeats_map.get(seq, 0)
            kind = str(event.get("kind") or "").strip().lower()
            if repeat_count >= 2 and kind == "tool_result":
                copied = dict(event)
                copied["error_repeat_count"] = repeat_count
                if isinstance(copied.get("payload"), dict):
                    payload_copy = dict(copied["payload"])
                    payload_copy["error_repeat_count"] = repeat_count
                    copied["payload"] = payload_copy
                if isinstance(copied.get("metadata"), dict):
                    meta_copy = dict(copied["metadata"])
                    meta_copy["error_repeat_count"] = repeat_count
                    copied["metadata"] = meta_copy
                annotated.append(copied)
            else:
                annotated.append(event)
        return annotated
