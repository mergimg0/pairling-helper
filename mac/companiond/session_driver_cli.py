#!/usr/bin/env python3
"""Local CLI and MCP helper for Antigravity parent-driven child sessions."""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from typing import Any

from local_control_client import LocalControlClientError, request_json


DEFAULT_CALL_TIMEOUT_SECONDS = 25.0
DEFAULT_DRIVE_MAX_WAIT_SECONDS = 3600.0
WAIT_SLICE_SECONDS = 15.0


def _local_driver_rpc(
    payload: dict[str, Any],
    *,
    timeout_seconds: float = DEFAULT_CALL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    bounded_timeout = max(1.0, min(float(timeout_seconds), 29.0))
    _status, response = request_json(
        "/session-driver/local",
        method="POST",
        payload=payload,
        timeout_seconds=bounded_timeout,
        max_response_bytes=1024 * 1024,
    )
    if not isinstance(response, dict):
        raise LocalControlClientError("control_response_invalid", "Malformed response from Pairling daemon.")
    return response


def execute_driver_op(op: str, **kwargs: Any) -> dict[str, Any]:
    """Execute a local session-driver operation, looping safely across long child turns."""
    if op != "drive":
        return _local_driver_rpc({"op": op, **kwargs})

    child_session_id = str(kwargs.get("child_session_id") or "").strip()
    prompt = str(kwargs.get("prompt") or "")
    max_wait = max(5.0, float(kwargs.get("max_wait_seconds") or DEFAULT_DRIVE_MAX_WAIT_SECONDS))
    lease_id = f"lease-{uuid.uuid4().hex}"
    deadline = time.monotonic() + max_wait

    while True:
        send_resp = _local_driver_rpc(
            {
                "op": "send_turn",
                "child_session_id": child_session_id,
                "prompt": prompt,
                "lease_id": lease_id,
            },
            timeout_seconds=28.0,
        )
        if send_resp.get("ok"):
            break
        err = send_resp.get("error") if isinstance(send_resp.get("error"), dict) else {}
        if err.get("code") == "workspace_writer_busy" and time.monotonic() < deadline:
            time.sleep(1.5)
            continue
        return send_resp

    baseline_gen = int(send_resp.get("baseline_generation") or 0)
    baseline_seq = int(send_resp.get("baseline_seq") or 0)
    sent_at = float(send_resp.get("sent_at") or time.time())

    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _local_driver_rpc(
                    {
                        "op": "status",
                        "child_session_id": child_session_id,
                        "since_seq": baseline_seq,
                        "release_lease_id": lease_id,
                    }
                )
            wait_s = min(WAIT_SLICE_SECONDS, max(1.0, remaining))
            wait_resp = _local_driver_rpc(
                {
                    "op": "wait_turn",
                    "child_session_id": child_session_id,
                    "baseline_generation": baseline_gen,
                    "baseline_seq": baseline_seq,
                    "sent_at": sent_at,
                    "lease_id": lease_id,
                    "wait_seconds": wait_s,
                },
                timeout_seconds=min(28.0, wait_s + 8.0),
            )
            if not wait_resp.get("ok"):
                return wait_resp
            if bool(wait_resp.get("settled")):
                return wait_resp.get("brief") if isinstance(wait_resp.get("brief"), dict) else wait_resp
    finally:
        try:
            _local_driver_rpc(
                {
                    "op": "release_lease",
                    "child_session_id": child_session_id,
                    "lease_id": lease_id,
                },
                timeout_seconds=5.0,
            )
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pairling child",
        description="Drive and inspect Pairling child sessions from an Antigravity parent.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    status_p = sub.add_parser("status", help="Read balanced child turn digest and status.")
    status_p.add_argument("child_session_id")
    status_p.add_argument("--since-seq", type=int, default=None)

    drive_p = sub.add_parser("drive", help="Send a prompt to the child and wait for turn settlement.")
    drive_p.add_argument("child_session_id")
    drive_p.add_argument("--prompt", required=True)
    drive_p.add_argument("--max-wait", type=float, default=DEFAULT_DRIVE_MAX_WAIT_SECONDS)

    events_p = sub.add_parser("events", help="Read exact raw child events on demand.")
    events_p.add_argument("child_session_id")
    events_p.add_argument("--from-seq", type=int, default=1)
    events_p.add_argument("--limit", type=int, default=40)

    answer_p = sub.add_parser("answer", help="Answer an open child question directly.")
    answer_p.add_argument("child_session_id")
    answer_p.add_argument("--call-id", required=True)
    answer_p.add_argument("--answers", required=True, help="JSON object mapping question name to answer")

    escalate_p = sub.add_parser("escalate", help="Pause driving and escalate a decision to the user's phone Inbox.")
    escalate_p.add_argument("child_session_id")
    escalate_p.add_argument("--question", required=True)

    interrupt_p = sub.add_parser("interrupt", help="Interrupt the child session's running turn.")
    interrupt_p.add_argument("child_session_id")

    complete_p = sub.add_parser("complete", help="Mark the driven goal finished while keeping the link warm.")
    complete_p.add_argument("child_session_id")
    complete_p.add_argument("--summary", default="")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.subcommand == "status":
            result = execute_driver_op(
                "status",
                child_session_id=args.child_session_id,
                since_seq=args.since_seq,
            )
        elif args.subcommand == "drive":
            result = execute_driver_op(
                "drive",
                child_session_id=args.child_session_id,
                prompt=args.prompt,
                max_wait_seconds=args.max_wait,
            )
        elif args.subcommand == "events":
            result = execute_driver_op(
                "events",
                child_session_id=args.child_session_id,
                from_seq=args.from_seq,
                limit=args.limit,
            )
        elif args.subcommand == "answer":
            try:
                decoded_answers = json.loads(args.answers)
            except json.JSONDecodeError as exc:
                print(json.dumps({"ok": False, "error": {"code": "bad_answers_json", "message": str(exc)}}))
                return 2
            result = execute_driver_op(
                "answer",
                child_session_id=args.child_session_id,
                call_id=args.call_id,
                answers=decoded_answers,
            )
        elif args.subcommand == "escalate":
            result = execute_driver_op(
                "escalate",
                child_session_id=args.child_session_id,
                question=args.question,
            )
        elif args.subcommand == "interrupt":
            result = execute_driver_op(
                "interrupt",
                child_session_id=args.child_session_id,
            )
        elif args.subcommand == "complete":
            result = execute_driver_op(
                "complete",
                child_session_id=args.child_session_id,
                summary=args.summary,
            )
        else:
            parser.error(f"Unknown subcommand {args.subcommand}")
            return 2
    except LocalControlClientError as exc:
        print(json.dumps({"ok": False, "error": {"code": exc.code, "message": exc.message}}))
        return 1

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
