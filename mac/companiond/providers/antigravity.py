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

import os
import re
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import quote

_CONVERSATION_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def data_directory(*, home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "antigravity-cli"


def summaries_path(*, home: Path | None = None) -> Path:
    return data_directory(home=home) / "conversation_summaries.db"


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


def conversation_facts(conversation_id: str, *, home: Path | None = None) -> dict:
    """A conversation's title and turn as `agy` last recorded them:
    `{"title": ..., "state": "thinking" or "idle"}`, each only where stated."""
    path = summaries_path(home=home)
    if not re.fullmatch(_CONVERSATION_ID, conversation_id or "") or not path.is_file():
        return {}
    try:
        connection = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True, timeout=0.5)
        try:
            row = connection.execute(
                "SELECT title, status FROM conversation_summaries WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error:
        return {}
    if not row:
        return {}
    title, status = (str(value or "").strip() for value in row)
    facts: dict = {}
    if title:
        facts["title"] = title[:200]
    if status.upper().endswith("RUNNING"):
        facts["state"] = "thinking"
    elif status.upper().endswith("IDLE"):
        facts["state"] = "idle"
    return facts
