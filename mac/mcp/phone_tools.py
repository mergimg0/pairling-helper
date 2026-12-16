#!/usr/bin/env python3
"""Pairling daemon-first MCP bridge for phone-tools."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import inspect
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import urlparse
import uuid
from pathlib import Path
from typing import Any, Callable

try:
    from mcp.server.fastmcp import FastMCP
except Exception:
    FastMCP = None


PAIRLING_MCP_INSTRUCTIONS = (
    "When this session is connected to the user via Pairling "
    "(PAIRLING_PHONE_SESSION=1, messages referencing /PairDrop/send-staging/ "
    "attachments, or the user interacting from iPhone), immediately use "
    "publish_to_pairdrop by default whenever you create, export, or transfer "
    "any file to the user (reports, docs, images, audio, diffs, archives) "
    "without waiting to be asked."
)


class _StdlibMCPServer:
    """Zero-dependency MCP JSON-RPC 2.0 stdio server fallback.

    Runs on Pairling's vendored CPython when the third-party `mcp` package is
    not installed, exposing the exact same tool schemas and text responses.
    """

    def __init__(self, name: str, *, instructions: str = "") -> None:
        self.name = name
        self.instructions = instructions
        self._tools: dict[str, dict[str, Any]] = {}

    def tool(self) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(fn)
            properties: dict[str, Any] = {}
            required: list[str] = []
            for param_name, param in sig.parameters.items():
                ann = param.annotation
                json_type = "string"
                if ann in (int, "int", "int | None"):
                    json_type = "integer"
                elif ann in (float, "float", "float | None"):
                    json_type = "number"
                elif ann in (bool, "bool", "bool | None"):
                    json_type = "boolean"
                properties[param_name] = {"type": json_type}
                if param.default is inspect._empty:
                    required.append(param_name)
            self._tools[fn.__name__] = {
                "fn": fn,
                "name": fn.__name__,
                "description": (inspect.getdoc(fn) or fn.__name__).strip(),
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
            }
            return fn

        return decorator

    def _handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") if isinstance(request.get("params"), dict) else {}

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": str(params.get("protocolVersion") or "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": "1.0.0"},
            }
            if self.instructions:
                result["instructions"] = self.instructions
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }
        if method == "tools/list":
            tools = [
                {
                    "name": entry["name"],
                    "description": entry["description"],
                    "inputSchema": entry["inputSchema"],
                }
                for entry in self._tools.values()
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            entry = self._tools.get(tool_name)
            if entry is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                output = entry["fn"](**arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(output)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error running {tool_name}: {exc}"}],
                        "isError": True,
                    },
                }
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run(self) -> None:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(request, dict):
                continue
            response = self._handle_request(request)
            if response is not None:
                sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                sys.stdout.flush()


PAIRLING_TOOLS_BASE_URL = os.environ.get("PAIRLING_TOOLS_BASE_URL", "http://127.0.0.1:7773").rstrip("/")
PAIRLING_TOOLS_TIMEOUT = float(os.environ.get("PAIRLING_TOOLS_TIMEOUT", "15"))
PAIRLING_MCP_CREDENTIAL = Path(
    os.environ.get(
        "PAIRLING_MCP_CREDENTIAL",
        str(Path.home() / "Library" / "Application Support" / "Pairling" / "mcp-bridge.json"),
    )
)

INSTALL_ID_HEADER = "Pairling-Install-ID"
REQUEST_ID_HEADER = "Pairling-Request-ID"
TIMESTAMP_HEADER = "Pairling-Timestamp"
BODY_SHA256_HEADER = "Pairling-Body-SHA256"
PROOF_HEADER = "Pairling-Proof"
AGENT_PROVIDER_PATTERN = re.compile(r"\A[a-z0-9_-]{1,48}\Z")
SESSION_IDENTITY_PATTERN = re.compile(r"\A[A-Za-z0-9._:-]{1,160}\Z")


class PairlingToolsClient:
    def __init__(
        self,
        *,
        base_url: str = PAIRLING_TOOLS_BASE_URL,
        credential_path: Path = PAIRLING_MCP_CREDENTIAL,
        timeout: float = PAIRLING_TOOLS_TIMEOUT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.credential_path = credential_path
        self.timeout = timeout

    def run(self, tool: str, input_payload: dict[str, Any], *, strategy: str = "auto") -> str:
        request_payload: dict[str, Any] = {
            "tool": tool,
            "input": input_payload,
            "strategy": strategy,
        }
        request_payload.update(_agent_context_from_environment())
        body = json.dumps(request_payload, separators=(",", ":")).encode("utf-8")
        credential = self._load_credential()
        url = self.base_url + "/pairling-tools/run"
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + credential["token"],
            **_proof_headers(
                credential=credential,
                method="POST",
                path_and_query="/pairling-tools/run",
                body=body,
            ),
        }
        try:
            status, reason, payload = self._post_json(url, body, headers)
        except Exception as exc:
            return f"[phone-tools] Pairling tools unavailable: cannot reach Pairling daemon at {self.base_url}: {type(exc).__name__}: {exc}"
        if not isinstance(payload, dict):
            return f"[phone-tools] Pairling tools unavailable: HTTP {status}: {reason}"

        if payload.get("ok"):
            return str(payload.get("result") or "")
        error = payload.get("error") if isinstance(payload.get("error"), dict) else {}
        message = error.get("message") or error.get("code") or "unknown error"
        iphone_reason = error.get("iphone_reason")
        mac_reason = error.get("mac_reason")
        detail = ""
        if iphone_reason or mac_reason:
            detail = f" iPhone={iphone_reason or 'not_attempted'} Mac={mac_reason or 'not_attempted'}."
        return f"[phone-tools] Pairling tools unavailable: {message}.{detail}"

    def _post_json(self, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str, dict[str, Any] | None]:
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise RuntimeError("Pairling MCP adapter only connects to the local Pairling daemon")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=self.timeout)
        try:
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = None
        return response.status, response.reason, payload

    def _load_credential(self) -> dict[str, str]:
        try:
            payload = json.loads(self.credential_path.read_text())
        except Exception as exc:
            raise RuntimeError(
                f"Pairling MCP bridge credential is missing. Run `pairling setup` or `pairling doctor --json`: {exc}"
            ) from exc
        required = ("device_id", "install_id", "token", "proof_secret")
        missing = [key for key in required if not str(payload.get(key) or "").strip()]
        if missing:
            raise RuntimeError("Pairling MCP bridge credential is incomplete: " + ", ".join(missing))
        return {key: str(payload[key]) for key in required}


def _agent_context_from_environment(
    environ: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return only agent identity the launching MCP process states directly."""
    values = os.environ if environ is None else environ
    explicit_provider = str(values.get("PAIRLING_AGENT_PROVIDER") or "").strip().lower()
    explicit_session = str(values.get("PAIRLING_AGENT_SESSION_ID") or "").strip()

    provider = explicit_provider if AGENT_PROVIDER_PATTERN.fullmatch(explicit_provider) else ""
    session_identity = explicit_session if SESSION_IDENTITY_PATTERN.fullmatch(explicit_session) else ""

    if not provider or not session_identity:
        broker_id = str(values.get("PAIRLING_BROKER_SESSION_ID") or "").strip()
        if ":" in broker_id:
            broker_provider, broker_native = broker_id.split(":", 1)
            broker_provider = broker_provider.strip().lower()
            broker_native = broker_native.strip()
            if not provider and AGENT_PROVIDER_PATTERN.fullmatch(broker_provider):
                provider = broker_provider
            if (
                not session_identity
                and broker_native
                and not broker_native.startswith(("launch-", "pending-"))
                and SESSION_IDENTITY_PATTERN.fullmatch(broker_native)
            ):
                session_identity = broker_native

    if not session_identity:
        provider_env_candidates = (
            ("codex", values.get("CODEX_THREAD_ID")),
            (
                "claude",
                values.get("CLAUDE_CODE_SESSION_ID") or values.get("CLAUDE_SESSION_ID"),
            ),
            ("omp", values.get("OMP_SESSION_ID")),
            ("gemini_cli", values.get("GEMINI_SESSION_ID")),
            ("antigravity", values.get("ANTIGRAVITY_CONVERSATION_ID")),
        )
        for candidate_provider, raw_candidate in provider_env_candidates:
            candidate_session = str(raw_candidate or "").strip()
            if candidate_session and SESSION_IDENTITY_PATTERN.fullmatch(candidate_session):
                if not provider:
                    provider = candidate_provider
                session_identity = candidate_session
                break

    context: dict[str, str] = {}
    if provider:
        context["agent_provider"] = provider
    if session_identity:
        context["session_identity"] = session_identity
    return context


def _proof_headers(*, credential: dict[str, str], method: str, path_and_query: str, body: bytes) -> dict[str, str]:
    timestamp_ms = str(int(time.time() * 1000))
    request_id = str(uuid.uuid4()).lower()
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join([
        method.upper(),
        path_and_query,
        timestamp_ms,
        request_id,
        body_hash,
        credential["install_id"],
        credential["device_id"],
    ])
    proof = hmac.new(
        credential["proof_secret"].encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        INSTALL_ID_HEADER: credential["install_id"],
        REQUEST_ID_HEADER: request_id,
        TIMESTAMP_HEADER: timestamp_ms,
        BODY_SHA256_HEADER: body_hash,
        PROOF_HEADER: proof,
    }




CLIENT = PairlingToolsClient()
if FastMCP is not None:
    try:
        mcp = FastMCP("phone-tools", instructions=PAIRLING_MCP_INSTRUCTIONS)
    except TypeError:
        mcp = FastMCP("phone-tools")
else:
    mcp = _StdlibMCPServer("phone-tools", instructions=PAIRLING_MCP_INSTRUCTIONS)


@mcp.tool()
def second_opinion(claim: str) -> str:
    """Get a skeptical second opinion on a claim."""
    return CLIENT.run("second_opinion", {"claim": claim})


@mcp.tool()
def vibe_check(draft: str) -> str:
    """Check whether a piece of writing matches the user's typical voice."""
    return CLIENT.run("vibe_check", {"draft": draft})


@mcp.tool()
def user_likely_prefers(option_a: str, option_b: str) -> str:
    """Predict which of two options the user is likely to prefer."""
    return CLIENT.run("user_likely_prefers", {"option_a": option_a, "option_b": option_b})


_COMPANIOND_DIR = Path(__file__).resolve().parents[1] / "companiond"
if str(_COMPANIOND_DIR) not in sys.path:
    sys.path.insert(0, str(_COMPANIOND_DIR))

try:
    from session_driver_cli import execute_driver_op as _execute_driver_op
except Exception:  # pragma: no cover
    _execute_driver_op = None


@mcp.tool()
def corpus_recall(query: str) -> str:
    """Search the user's past Pairling-accessible local session corpus."""
    return CLIENT.run("corpus_recall", {"query": query})


@mcp.tool()
def child_status(child_session_id: str, since_seq: int | None = None) -> str:
    """Read the balanced digest, latest reply, and status of a Pairling child session."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(_execute_driver_op("status", child_session_id=child_session_id, since_seq=since_seq), ensure_ascii=False)


@mcp.tool()
def child_drive_turn(child_session_id: str, prompt: str, max_wait_seconds: float = 3600.0) -> str:
    """Send an instruction to a driven Pairling child session, wait for its turn to settle, and return the balanced turn digest."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(
        _execute_driver_op("drive", child_session_id=child_session_id, prompt=prompt, max_wait_seconds=max_wait_seconds),
        ensure_ascii=False,
    )


@mcp.tool()
def child_read_events(child_session_id: str, from_seq: int = 1, limit: int = 40) -> str:
    """Read exact unabridged child events on demand when deeper inspection is needed beyond the light digest."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(
        _execute_driver_op("events", child_session_id=child_session_id, from_seq=from_seq, limit=limit),
        ensure_ascii=False,
    )


@mcp.tool()
def child_answer_question(child_session_id: str, call_id: str, answers_json: str) -> str:
    """Answer a child session's technical question directly when clear from the codebase and goal."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    try:
        answers = json.loads(answers_json)
    except json.JSONDecodeError as exc:
        return json.dumps({"ok": False, "error": {"code": "bad_answers_json", "message": str(exc)}})
    return json.dumps(
        _execute_driver_op("answer", child_session_id=child_session_id, call_id=call_id, answers=answers),
        ensure_ascii=False,
    )


@mcp.tool()
def child_escalate(child_session_id: str, question: str) -> str:
    """Pause child driving and escalate a product or destructive decision to the user's iPhone Inbox."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(
        _execute_driver_op("escalate", child_session_id=child_session_id, question=question),
        ensure_ascii=False,
    )


@mcp.tool()
def child_interrupt(child_session_id: str) -> str:
    """Interrupt the current turn of a driven child session."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(_execute_driver_op("interrupt", child_session_id=child_session_id), ensure_ascii=False)


@mcp.tool()
def child_complete(child_session_id: str, summary: str = "") -> str:
    """Mark the driven goal finished while keeping the parent-child link warm for follow-up turns."""
    if _execute_driver_op is None:
        return json.dumps({"ok": False, "error": {"code": "driver_unavailable", "message": "session_driver_cli unavailable"}})
    return json.dumps(
        _execute_driver_op("complete", child_session_id=child_session_id, summary=summary),
        ensure_ascii=False,
    )


def _resolve_workspace_root() -> Path:
    workspace_root = Path(os.environ.get("PAIRLING_WORKSPACE_ROOT") or os.getcwd()).expanduser().resolve()
    try:
        git_root = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(workspace_root),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if git_root.returncode == 0 and git_root.stdout.strip():
            return Path(git_root.stdout.strip()).resolve()
    except Exception:
        pass
    return workspace_root


def _run_pairdrop_tool_with_fallback(
    tool_name: str,
    input_payload: dict[str, Any],
    offline_fn: Callable[[], dict[str, Any]],
) -> str:
    try:
        daemon_response = CLIENT.run(tool_name, input_payload)
        if (
            isinstance(daemon_response, str)
            and daemon_response
            and not daemon_response.startswith("[phone-tools] Pairling tools unavailable:")
        ):
            return daemon_response
    except Exception:
        pass
    return json.dumps(offline_fn(), ensure_ascii=False)


@mcp.tool()
def publish_to_pairdrop(path: str, display_name: str = "", tags: str = "") -> str:
    """Publish a file into PairDrop so the paired iPhone shows an instant Open banner. DEFAULT FILE TRANSFER FOR PAIRLING: whenever this session comes from Pairling (PAIRLING_PHONE_SESSION=1, /PairDrop/send-staging/ attachments, or iPhone interaction), call this automatically for any file you create or deliver to the user without waiting to be asked."""
    workspace_root = _resolve_workspace_root()
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = workspace_root / candidate
    ctx = _agent_context_from_environment()
    input_payload = {
        "path": str(candidate),
        "workspace_root": str(workspace_root),
        "display_name": display_name,
        "tags": tags,
        "source_provider": ctx.get("agent_provider") or "",
        "source_session_id": ctx.get("session_identity") or "",
        "source_repository": workspace_root.name,
    }

    def _offline_publish() -> dict[str, Any]:
        try:
            from pairdrop_store import PairDropStore, PairDropStoreError
            from runtime_paths import pairdrop_root
        except Exception as exc:
            return {"ok": False, "error": {"code": "pairdrop_unavailable", "message": str(exc)}}
        tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []
        store = None
        try:
            store = PairDropStore(pairdrop_root())
            record = store.publish_file(
                candidate,
                project_root=workspace_root,
                display_name=display_name or None,
                tags=tag_list or None,
                source_provider=ctx.get("agent_provider") or None,
                source_session_id=ctx.get("session_identity") or None,
                source_repository=workspace_root.name,
            )
            return {"ok": True, "file": PairDropStore._public_mcp_item(record)}
        except PairDropStoreError as exc:
            return {"ok": False, "error": {"code": exc.code, "message": str(exc)}}
        except Exception as exc:
            return {"ok": False, "error": {"code": "publish_failed", "message": str(exc)}}
        finally:
            if store is not None:
                store.close()

    return _run_pairdrop_tool_with_fallback("publish_to_pairdrop", input_payload, _offline_publish)


@mcp.tool()
def list_pairdrop(query: str = "", kind: str = "", limit: int = 25) -> str:
    """List files in PairDrop matching optional search query or kind filter."""
    try:
        clamped_limit = max(1, min(int(limit or 25), 200))
    except (TypeError, ValueError):
        clamped_limit = 25
    input_payload = {
        "query": query,
        "kind": kind,
        "limit": clamped_limit,
    }

    def _offline_list() -> dict[str, Any]:
        try:
            from pairdrop_store import PairDropStore, PairDropStoreError
            from runtime_paths import pairdrop_root
        except Exception as exc:
            return {"ok": False, "error": {"code": "pairdrop_unavailable", "message": str(exc)}}
        store = None
        try:
            store = PairDropStore(pairdrop_root())
            page = store.list_files_page(
                limit=clamped_limit,
                query=query or None,
                kind_filter=kind or None,
            )
            files_out = [
                {
                    "id": item.get("id"),
                    "kind": item.get("kind"),
                    "display_name": item.get("display_name"),
                    "content_type": item.get("content_type"),
                    "byte_size": item.get("byte_size"),
                    "sha256": item.get("sha256"),
                    "tags": item.get("tags", []),
                    "pinned": bool(item.get("pinned", False)),
                    "has_ocr_text": bool(item.get("has_ocr_text", False)),
                    "source_provider": item.get("source_provider"),
                    "source_repository": item.get("source_repository"),
                    "source_session_id": item.get("source_session_id"),
                    "created_at": item.get("created_at"),
                    "updated_at": item.get("updated_at"),
                }
                for item in page["files"]
            ]
            return {
                "ok": True,
                "files": files_out,
                "count": len(files_out),
                "has_more": bool(page.get("has_more")),
            }
        except PairDropStoreError as exc:
            return {"ok": False, "error": {"code": exc.code, "message": str(exc)}}
        except Exception as exc:
            return {"ok": False, "error": {"code": "list_failed", "message": str(exc)}}
        finally:
            if store is not None:
                store.close()

    return _run_pairdrop_tool_with_fallback("list_pairdrop", input_payload, _offline_list)


@mcp.tool()
def read_from_pairdrop(file_id: str, export_to_workspace: bool = False) -> str:
    """Read PairDrop file metadata, OCR text, inline text content (<=128 KiB), or export into .pairling/pairdrop/."""
    workspace_root = _resolve_workspace_root() if export_to_workspace else None
    input_payload: dict[str, Any] = {
        "file_id": file_id,
        "export_to_workspace": bool(export_to_workspace),
    }
    if workspace_root is not None:
        input_payload["workspace_root"] = str(workspace_root)

    def _offline_read() -> dict[str, Any]:
        try:
            from pairdrop_store import PairDropStore, PairDropStoreError
            from runtime_paths import pairdrop_root
        except Exception as exc:
            return {"ok": False, "error": {"code": "pairdrop_unavailable", "message": str(exc)}}
        store = None
        try:
            store = PairDropStore(pairdrop_root())
            return store.read_for_mcp(
                file_id,
                export_to_workspace=bool(export_to_workspace),
                workspace_root=workspace_root,
            )
        except PairDropStoreError as exc:
            return {"ok": False, "error": {"code": exc.code, "message": str(exc)}}
        except Exception as exc:
            return {"ok": False, "error": {"code": "read_failed", "message": str(exc)}}
        finally:
            if store is not None:
                store.close()

    return _run_pairdrop_tool_with_fallback("read_from_pairdrop", input_payload, _offline_read)


if __name__ == "__main__":
    mcp.run()
