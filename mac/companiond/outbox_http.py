#!/usr/bin/env python3
"""HTTP route implementations for Compose / Outbox endpoints in companiond."""

from __future__ import annotations

import json
import secrets
import threading
import traceback
from pathlib import Path
from typing import Any


def _wants_event_stream(handler: Any) -> bool:
    headers = getattr(handler, "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return False
    accept = str(headers.get("Accept") or "").lower()
    return "text/event-stream" in accept


class _OutboxSSEWriter:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self.opened = False

    def open(self) -> None:
        with self._lock:
            if self.opened:
                return
            self._handler.send_response(200)
            self._handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self._handler.send_header("Cache-Control", "no-cache")
            self._handler.send_header("Connection", "keep-alive")
            self._handler.send_header("X-Accel-Buffering", "no")
            self._handler.end_headers()
            self.opened = True

    def _write_event(self, event: str, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        frame = f"event: {event}\ndata: {raw}\n\n".encode("utf-8")
        with self._lock:
            if not self.opened:
                return
            try:
                self._handler.wfile.write(frame)
                self._handler.wfile.flush()
            except OSError:
                pass

    def send_progress(self, payload: dict[str, Any]) -> None:
        self._write_event("progress", payload)

    def send_result(self, payload: dict[str, Any]) -> None:
        self._write_event("result", payload)
        self._write_event("done", {})

    def send_error(self, error: Any, *, status: int | None = None) -> None:
        code = str(getattr(error, "code", None) or "outbox_error")
        message = str(getattr(error, "message", None) or str(error) or code.replace("_", " "))
        resolved_status = int(status or getattr(error, "status", 400) or 400)
        self._write_event(
            "error",
            {
                "ok": False,
                "status": resolved_status,
                "error": {"code": code, "message": message},
            },
        )
        self._write_event("done", {})


def send_outbox_error(handler: Any, error: Any, *, status: int | None = None) -> None:
    code = str(getattr(error, "code", None) or "outbox_error")
    message = str(getattr(error, "message", None) or str(error) or code.replace("_", " "))
    resolved_status = int(status or getattr(error, "status", 400) or 400)
    handler._send_json(
        {
            "ok": False,
            "error": {
                "code": code,
                "message": message,
            },
        },
        status=resolved_status,
    )


def resolve_outbox_pairdrop_local_path(handler: Any, file_id: str) -> Path | None:
    try:
        descriptor = handler._pairdrop_store().verified_read_descriptor(file_id)
        raw_path = descriptor.get("path") or descriptor.get("object_path")
        if raw_path is None:
            return None
        resolved = Path(str(raw_path))
        return resolved if resolved.is_file() else None
    except Exception:
        return None


def cleanup_inventory(handler: Any, daemon: Any) -> list[dict[str, Any]]:
    outbox_cleanup = daemon._outbox_cleanup
    if outbox_cleanup is None:
        return []
    base_providers = outbox_cleanup.list_cleanup_providers(home=Path(daemon.HOME))
    enriched: list[dict[str, Any]] = []
    for row in base_providers:
        pid = row["id"]
        default_model = row.get("default_model")
        discovered = daemon._discover_provider_available_models(
            pid,
            default_model=default_model,
        )
        merged: list[str] = []
        seen: set[str] = set()
        candidates = (
            ([default_model] if default_model else [])
            + list(discovered or [])
            + list(row.get("available_models") or [])
        )
        for candidate in candidates:
            if isinstance(candidate, str) and candidate.strip() and candidate.strip() not in seen:
                seen.add(candidate.strip())
                merged.append(candidate.strip())
        if not default_model and merged and pid != "omp":
            default_model = merged[0]
        enriched.append(
            {
                "id": pid,
                "display_name": row["display_name"],
                "default_model": default_model,
                "available_models": merged,
            }
        )
    return enriched


def handle_outbox_settings(handler: Any, daemon: Any) -> None:
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    if outbox_store_cls is None or outbox_cleanup is None:
        handler._send_outbox_error(RuntimeError("Outbox store unavailable"), status=503)
        return
    store = handler._outbox_store()
    if handler.command == "GET":
        try:
            settings = store.read_settings()
            available = handler._outbox_cleanup_inventory()
            resolved_provider = None
            resolved_model = None
            if available:
                try:
                    resolved_provider, resolved_model = outbox_cleanup.resolve_cleanup_target(
                        requested_provider=None,
                        requested_model=None,
                        saved_provider=settings.get("default_cleanup_provider"),
                        saved_model=settings.get("default_cleanup_model"),
                        available_providers=available,
                    )
                except outbox_cleanup.OutboxCleanupError:
                    resolved_provider, resolved_model = None, None
            handler._send_json(
                {
                    "ok": True,
                    "default_cleanup_provider": settings.get("default_cleanup_provider"),
                    "default_cleanup_model": settings.get("default_cleanup_model"),
                    "resolved_provider": resolved_provider,
                    "resolved_model": resolved_model,
                    "updated_at": settings.get("updated_at"),
                    "available_providers": available,
                }
            )
        except outbox_store_err as error:
            handler._send_outbox_error(error)
        except Exception:
            traceback.print_exc()
            handler._send_outbox_error(RuntimeError("outbox_settings_read_failed"), status=500)
        return

    if handler.command != "POST":
        handler.send_error(405, "GET or POST required")
        return

    try:
        payload = json.loads(handler._read_body() or b"{}")
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return
    if not isinstance(payload, dict):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return

    requested_provider = payload.get("default_cleanup_provider")
    requested_model = payload.get("default_cleanup_model")
    try:
        if isinstance(requested_provider, str) and requested_provider.strip():
            normalized = requested_provider.strip().lower()
            if normalized not in outbox_cleanup.SUPPORTED_CLEANUP_PROVIDERS:
                handler._send_outbox_error(
                    outbox_cleanup.OutboxCleanupError(
                        "unsupported_cleanup_provider",
                        f"Provider '{normalized}' does not support transcript cleanup.",
                        status=400,
                    )
                )
                return
        saved = store.write_settings(
            default_cleanup_provider=requested_provider,
            default_cleanup_model=requested_model,
        )
        available = handler._outbox_cleanup_inventory()
        resolved_provider = None
        resolved_model = None
        if available:
            try:
                resolved_provider, resolved_model = outbox_cleanup.resolve_cleanup_target(
                    requested_provider=None,
                    requested_model=None,
                    saved_provider=saved.get("default_cleanup_provider"),
                    saved_model=saved.get("default_cleanup_model"),
                    available_providers=available,
                )
            except outbox_cleanup.OutboxCleanupError:
                resolved_provider, resolved_model = None, None
        handler._send_json(
            {
                "ok": True,
                "default_cleanup_provider": saved.get("default_cleanup_provider"),
                "default_cleanup_model": saved.get("default_cleanup_model"),
                "resolved_provider": resolved_provider,
                "resolved_model": resolved_model,
                "updated_at": saved.get("updated_at"),
                "available_providers": available,
            }
        )
    except outbox_store_err as error:
        handler._send_outbox_error(error)
    except Exception:
        traceback.print_exc()
        handler._send_outbox_error(RuntimeError("outbox_settings_write_failed"), status=500)


def handle_outbox_draft_sync(handler: Any, daemon: Any) -> None:
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    pairdrop_store_err = daemon.PairDropStoreError
    if outbox_store_cls is None:
        handler._send_outbox_error(RuntimeError("Outbox store unavailable"), status=503)
        return
    try:
        payload = json.loads(handler._read_body() or b"{}")
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return
    if not isinstance(payload, dict):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return

    source_device_id, source_install_id = handler._pairdrop_source()
    gateway_ok = daemon._pairdrop_gateway_provenance_ok(handler.headers, handler.client_address)

    def _resolve_pairdrop(file_id: str) -> dict[str, Any]:
        return handler._pairdrop_store().verified_read_descriptor(
            file_id,
            source_device_id=source_device_id,
            source_install_id=source_install_id,
            required_source_route="pairling-connectd" if gateway_ok else None,
        )

    def _resolve_vault_pairdrop(file_id: str) -> dict[str, Any]:
        return handler._pairdrop_store().verified_read_descriptor(file_id)

    try:
        receipt = handler._outbox_store().sync_draft(
            payload=payload,
            resolve_pairdrop_descriptor=_resolve_pairdrop,
            resolve_vault_pairdrop_descriptor=_resolve_vault_pairdrop,
        )
    except pairdrop_store_err as error:
        code = str(getattr(error, "code", ""))
        if code in {"not_found", "deleted", "missing_object"}:
            status = 404
        elif code in {
            "byte_size_mismatch",
            "sha256_mismatch",
            "object_escape",
            "missing_sha256",
            "wrong_source",
            "wrong_source_route",
        }:
            status = 409
        else:
            status = 400
        handler._send_outbox_error(error, status=status)
        return
    except outbox_store_err as error:
        handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        handler._send_outbox_error(RuntimeError("outbox_sync_failed"), status=500)
        return
    handler._send_json(receipt)


def handle_outbox_transcript_clean(handler: Any, daemon: Any) -> None:
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    if outbox_store_cls is None or outbox_cleanup is None:
        handler._send_outbox_error(RuntimeError("Outbox cleanup unavailable"), status=503)
        return
    try:
        payload = json.loads(handler._read_body() or b"{}")
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return
    if not isinstance(payload, dict):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return

    raw_transcript = payload.get("raw_transcript")
    if not isinstance(raw_transcript, str) or not raw_transcript.strip():
        handler._send_outbox_error(
            outbox_cleanup.OutboxCleanupError(
                "empty_transcript",
                "Transcript is empty.",
                status=400,
            )
        )
        return

    draft_id = payload.get("draft_id")
    voice_note_id = payload.get("voice_note_id")
    requested_provider = payload.get("provider")
    requested_model = payload.get("model")

    store = handler._outbox_store()
    try:
        if draft_id is not None:
            outbox_store_cls.validate_id(draft_id, field="draft_id")
        if voice_note_id is not None:
            outbox_store_cls.validate_id(voice_note_id, field="voice_note_id")
        validated_req_provider = outbox_store_cls.validate_optional_provider(requested_provider)
        validated_req_model = outbox_store_cls.validate_optional_model(requested_model)

        settings = store.read_settings()
        available = handler._outbox_cleanup_inventory()
        provider_id, model = outbox_cleanup.resolve_cleanup_target(
            requested_provider=validated_req_provider,
            requested_model=validated_req_model,
            saved_provider=settings.get("default_cleanup_provider"),
            saved_model=settings.get("default_cleanup_model"),
            available_providers=available,
        )
        cleaned = outbox_cleanup.run_transcript_cleanup(
            provider_id=provider_id,
            model=model,
            raw_transcript=raw_transcript,
        )
        cleaned_at = outbox_store_cls._now_iso()
        library_path = None
        if isinstance(draft_id, str) and isinstance(voice_note_id, str):
            persisted = store.record_cleaned_transcript(
                draft_id=draft_id,
                voice_note_id=voice_note_id,
                raw_transcript=raw_transcript,
                cleaned_transcript=cleaned,
                provider=provider_id,
                model=model,
            )
            cleaned_at = persisted["cleaned_at"]
            library_path = persisted["library_path"]
    except outbox_store_err as error:
        handler._send_outbox_error(error)
        return
    except outbox_cleanup.OutboxCleanupError as error:
        handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        handler._send_outbox_error(RuntimeError("outbox_cleanup_failed"), status=500)
        return

    handler._send_json(
        {
            "ok": True,
            "draft_id": draft_id,
            "voice_note_id": voice_note_id,
            "cleaned_transcript": cleaned,
            "provider": provider_id,
            "model": model,
            "cleaned_at": cleaned_at,
            "library_path": library_path,
        }
    )


def read_outbox_think_payload(handler: Any, daemon: Any) -> dict[str, Any] | None:
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    if outbox_store_cls is None or daemon._outbox_cleanup is None or daemon._outbox_ideation is None:
        handler._send_outbox_error(RuntimeError("Outbox Think engine unavailable"), status=503)
        return None
    try:
        payload = json.loads(handler._read_body() or b"{}")
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return None
    if not isinstance(payload, dict):
        handler._send_outbox_error(outbox_store_err("bad_json"), status=400)
        return None
    return payload


def handle_outbox_think_turn(handler: Any, daemon: Any) -> None:
    payload = handler._read_outbox_think_payload()
    if payload is None:
        return
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    outbox_ideation = daemon._outbox_ideation
    store = handler._outbox_store()
    sse = _OutboxSSEWriter(handler) if _wants_event_stream(handler) else None
    try:
        draft_id = outbox_store_cls.validate_id(payload.get("draft_id"), field="draft_id")
        req_provider = outbox_store_cls.validate_optional_provider(payload.get("provider"))
        req_model = outbox_store_cls.validate_optional_model(payload.get("model"))
        prompt = payload.get("prompt") if isinstance(payload.get("prompt"), str) else None
        move = payload.get("move") if isinstance(payload.get("move"), str) else None
        history = payload.get("history") if isinstance(payload.get("history"), list) else []
        materials = (
            payload.get("materials_snapshot")
            if isinstance(payload.get("materials_snapshot"), dict)
            else None
        )

        settings = store.read_settings()
        available = handler._outbox_cleanup_inventory()
        provider_id, model = outbox_cleanup.resolve_cleanup_target(
            requested_provider=req_provider,
            requested_model=req_model,
            saved_provider=settings.get("default_cleanup_provider"),
            saved_model=settings.get("default_cleanup_model"),
            available_providers=available,
        )
        draft_dir = store.draft_directory(draft_id)
        if sse is not None:
            sse.open()
            sse.send_progress({"phase": "starting", "step": 1, "provider": provider_id, "model": model, "message": "Preparing notebook context…"})
        display_label, reply = outbox_ideation.run_think_turn(
            provider_id=provider_id,
            model=model,
            prompt=prompt,
            move=move,
            materials=materials,
            history=history,
            draft_dir=draft_dir,
            progress_callback=sse.send_progress if sse is not None else None,
            pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
        )
        now = outbox_store_cls._now_iso()
        turn_id = f"turn_{secrets.token_hex(8)}"
        persisted = store.append_think_entries(
            draft_id=draft_id,
            entries=[
                {
                    "id": f"user_{secrets.token_hex(6)}",
                    "role": "user",
                    "move": move,
                    "content": display_label,
                    "created_at": now,
                },
                {
                    "id": turn_id,
                    "role": "assistant",
                    "provider": provider_id,
                    "model": model,
                    "content": reply,
                    "created_at": now,
                },
            ],
        )
    except (outbox_store_err, outbox_cleanup.OutboxCleanupError, outbox_ideation.OutboxIdeationError) as error:
        if sse is not None and sse.opened:
            sse.send_error(error)
        else:
            handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        err = RuntimeError("outbox_think_turn_failed")
        if sse is not None and sse.opened:
            sse.send_error(err, status=500)
        else:
            handler._send_outbox_error(err, status=500)
        return

    response_payload = {
        "ok": True,
        "draft_id": draft_id,
        "turn_id": turn_id,
        "user_label": display_label,
        "provider": provider_id,
        "model": model,
        "content": reply,
        "created_at": now,
        "think_path": persisted["think_path"],
    }
    if sse is not None and sse.opened:
        sse.send_result(response_payload)
    else:
        handler._send_json(response_payload)


def handle_outbox_think_compare(handler: Any, daemon: Any) -> None:
    payload = handler._read_outbox_think_payload()
    if payload is None:
        return
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    outbox_ideation = daemon._outbox_ideation
    store = handler._outbox_store()
    sse = _OutboxSSEWriter(handler) if _wants_event_stream(handler) else None
    try:
        draft_id = outbox_store_cls.validate_id(payload.get("draft_id"), field="draft_id")
        req_provider_a = outbox_store_cls.validate_optional_provider(payload.get("provider_a"))
        req_model_a = outbox_store_cls.validate_optional_model(payload.get("model_a"))
        req_provider_b = outbox_store_cls.validate_optional_provider(payload.get("provider_b"))
        req_model_b = outbox_store_cls.validate_optional_model(payload.get("model_b"))
        prompt = payload.get("prompt") if isinstance(payload.get("prompt"), str) else None
        move = payload.get("move") if isinstance(payload.get("move"), str) else None
        history = payload.get("history") if isinstance(payload.get("history"), list) else []
        materials = (
            payload.get("materials_snapshot")
            if isinstance(payload.get("materials_snapshot"), dict)
            else None
        )

        settings = store.read_settings()
        available = handler._outbox_cleanup_inventory()
        provider_a, model_a = outbox_cleanup.resolve_cleanup_target(
            requested_provider=req_provider_a,
            requested_model=req_model_a,
            saved_provider=settings.get("default_cleanup_provider"),
            saved_model=settings.get("default_cleanup_model"),
            available_providers=available,
        )
        if req_provider_b is not None:
            provider_b, model_b = outbox_cleanup.resolve_cleanup_target(
                requested_provider=req_provider_b,
                requested_model=req_model_b,
                saved_provider=None,
                saved_model=None,
                available_providers=available,
            )
        else:
            other = next((row for row in available if row["id"] != provider_a), None)
            if other is not None:
                provider_b = str(other["id"])
                model_b = other.get("default_model")
            else:
                provider_b, model_b = provider_a, model_a

        draft_dir = store.draft_directory(draft_id)
        if sse is not None:
            sse.open()
            sse.send_progress({"phase": "starting", "step": 1, "provider": provider_a, "message": "Comparing both models…"})
        display_label, side_a, side_b = outbox_ideation.run_think_compare(
            provider_a=provider_a,
            model_a=model_a,
            provider_b=provider_b,
            model_b=model_b,
            prompt=prompt,
            move=move,
            materials=materials,
            history=history,
            draft_dir=draft_dir,
            progress_callback=sse.send_progress if sse is not None else None,
            pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
        )
        now = outbox_store_cls._now_iso()
        comparison_id = f"cmp_{secrets.token_hex(8)}"
        persisted = store.append_think_entries(
            draft_id=draft_id,
            entries=[
                {
                    "id": comparison_id,
                    "kind": "comparison",
                    "prompt": display_label,
                    "move": move,
                    "side_a": side_a,
                    "side_b": side_b,
                    "created_at": now,
                }
            ],
        )
    except (outbox_store_err, outbox_cleanup.OutboxCleanupError, outbox_ideation.OutboxIdeationError) as error:
        if sse is not None and sse.opened:
            sse.send_error(error)
        else:
            handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        err = RuntimeError("outbox_think_compare_failed")
        if sse is not None and sse.opened:
            sse.send_error(err, status=500)
        else:
            handler._send_outbox_error(err, status=500)
        return

    response_payload = {
        "ok": True,
        "draft_id": draft_id,
        "comparison_id": comparison_id,
        "user_label": display_label,
        "side_a": side_a,
        "side_b": side_b,
        "created_at": now,
        "think_path": persisted["think_path"],
    }
    if sse is not None and sse.opened:
        sse.send_result(response_payload)
    else:
        handler._send_json(response_payload)


def handle_outbox_think_merge(handler: Any, daemon: Any) -> None:
    payload = handler._read_outbox_think_payload()
    if payload is None:
        return
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    outbox_ideation = daemon._outbox_ideation
    store = handler._outbox_store()
    sse = _OutboxSSEWriter(handler) if _wants_event_stream(handler) else None
    try:
        draft_id = outbox_store_cls.validate_id(payload.get("draft_id"), field="draft_id")
        prompt = outbox_store_cls.validate_text(
            payload.get("prompt"),
            field="prompt",
            max_bytes=64_000,
            allow_none=False,
        )
        side_a_provider = outbox_store_cls.validate_optional_provider(payload.get("side_a_provider")) or "side_a"
        side_a_model = outbox_store_cls.validate_optional_model(payload.get("side_a_model"))
        side_a_content = outbox_store_cls.validate_text(
            payload.get("side_a_content"),
            field="side_a_content",
            max_bytes=250_000,
            allow_none=False,
        )
        side_b_provider = outbox_store_cls.validate_optional_provider(payload.get("side_b_provider")) or "side_b"
        side_b_model = outbox_store_cls.validate_optional_model(payload.get("side_b_model"))
        side_b_content = outbox_store_cls.validate_text(
            payload.get("side_b_content"),
            field="side_b_content",
            max_bytes=250_000,
            allow_none=False,
        )
        req_merge_provider = outbox_store_cls.validate_optional_provider(payload.get("merge_provider"))
        req_merge_model = outbox_store_cls.validate_optional_model(payload.get("merge_model"))
        history = payload.get("history") if isinstance(payload.get("history"), list) else []
        materials = (
            payload.get("materials_snapshot")
            if isinstance(payload.get("materials_snapshot"), dict)
            else None
        )

        settings = store.read_settings()
        available = handler._outbox_cleanup_inventory()
        merge_provider, merge_model = outbox_cleanup.resolve_cleanup_target(
            requested_provider=req_merge_provider,
            requested_model=req_merge_model,
            saved_provider=settings.get("default_cleanup_provider"),
            saved_model=settings.get("default_cleanup_model"),
            available_providers=available,
        )
        draft_dir = store.draft_directory(draft_id)
        if sse is not None:
            sse.open()
            sse.send_progress({"phase": "starting", "step": 1, "provider": merge_provider, "model": merge_model, "message": "Synthesizing both perspectives…"})
        merged = outbox_ideation.run_think_merge(
            merge_provider=merge_provider,
            merge_model=merge_model,
            prompt=prompt,
            side_a_provider=side_a_provider,
            side_a_model=side_a_model,
            side_a_content=side_a_content,
            side_b_provider=side_b_provider,
            side_b_model=side_b_model,
            side_b_content=side_b_content,
            materials=materials,
            history=history,
            draft_dir=draft_dir,
            progress_callback=sse.send_progress if sse is not None else None,
            pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
        )
        now = outbox_store_cls._now_iso()
        turn_id = f"merge_{secrets.token_hex(8)}"
        persisted = store.append_think_entries(
            draft_id=draft_id,
            entries=[
                {
                    "id": turn_id,
                    "role": "assistant",
                    "provider": merge_provider,
                    "model": merge_model,
                    "content": merged,
                    "created_at": now,
                }
            ],
        )
    except (outbox_store_err, outbox_cleanup.OutboxCleanupError, outbox_ideation.OutboxIdeationError) as error:
        if sse is not None and sse.opened:
            sse.send_error(error)
        else:
            handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        err = RuntimeError("outbox_think_merge_failed")
        if sse is not None and sse.opened:
            sse.send_error(err, status=500)
        else:
            handler._send_outbox_error(err, status=500)
        return

    response_payload = {
        "ok": True,
        "draft_id": draft_id,
        "turn_id": turn_id,
        "provider": merge_provider,
        "model": merge_model,
        "content": merged,
        "created_at": now,
        "think_path": persisted["think_path"],
    }
    if sse is not None and sse.opened:
        sse.send_result(response_payload)
    else:
        handler._send_json(response_payload)


def handle_outbox_think_distill(handler: Any, daemon: Any) -> None:
    payload = handler._read_outbox_think_payload()
    if payload is None:
        return
    outbox_store_cls = daemon.OutboxStore
    outbox_store_err = daemon.OutboxStoreError
    outbox_cleanup = daemon._outbox_cleanup
    outbox_ideation = daemon._outbox_ideation
    outbox_audio = daemon._outbox_audio_overview
    store = handler._outbox_store()
    sse = _OutboxSSEWriter(handler) if _wants_event_stream(handler) else None
    try:
        draft_id = outbox_store_cls.validate_id(payload.get("draft_id"), field="draft_id")
        req_provider = outbox_store_cls.validate_optional_provider(payload.get("provider"))
        req_model = outbox_store_cls.validate_optional_model(payload.get("model"))
        artifact_kind = str(payload.get("artifact_kind") or "brief").strip().lower()
        focus_instruction = (
            payload.get("focus_instruction")
            if isinstance(payload.get("focus_instruction"), str)
            else None
        )
        history = payload.get("history") if isinstance(payload.get("history"), list) else []
        materials = (
            payload.get("materials_snapshot")
            if isinstance(payload.get("materials_snapshot"), dict)
            else None
        )

        settings = store.read_settings()
        available = handler._outbox_cleanup_inventory()
        provider_id, model = outbox_cleanup.resolve_cleanup_target(
            requested_provider=req_provider,
            requested_model=req_model,
            saved_provider=settings.get("default_cleanup_provider"),
            saved_model=settings.get("default_cleanup_model"),
            available_providers=available,
        )
        draft_dir = store.draft_directory(draft_id)
        if artifact_kind == "notebook_overview":
            if sse is not None:
                sse.open()
                sse.send_progress({"phase": "starting", "step": 1, "provider": provider_id, "model": model, "message": "Summarizing notebook sources…"})
            overview = outbox_ideation.run_notebook_overview(
                provider_id=provider_id,
                model=model,
                materials=materials,
                draft_dir=draft_dir,
                home_dir=daemon.HOME,
                progress_callback=sse.send_progress if sse is not None else None,
                pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
            )
            persisted = store.record_notebook_overview(
                draft_id=draft_id,
                title=overview["title"],
                overview_summary=overview["overview_summary"],
                suggested_prompts=overview["suggested_prompts"],
                source_summaries=overview["source_summaries"],
                provider=provider_id,
                model=model,
            )
            overview_payload = {
                "ok": True,
                "draft_id": draft_id,
                "artifact_kind": "notebook_overview",
                "brief_text": persisted["overview_summary"],
                "title": persisted["title"],
                "overview_summary": persisted["overview_summary"],
                "suggested_prompts": persisted["suggested_prompts"],
                "source_summaries": persisted["source_summaries"],
                "provider": provider_id,
                "model": model,
                "distilled_at": persisted["distilled_at"],
                "library_path": persisted["library_path"],
            }
            if sse is not None and sse.opened:
                sse.send_result(overview_payload)
            else:
                handler._send_json(overview_payload)
            return

        if artifact_kind == "audio_overview":
            if outbox_audio is None:
                raise RuntimeError("outbox_audio_overview_unavailable")
            if sse is not None:
                sse.open()
                sse.send_progress({"phase": "starting", "step": 1, "provider": provider_id, "model": model, "message": "Writing spoken Audio Overview script…"})
            audio_result = outbox_audio.run_audio_overview(
                provider_id=provider_id,
                model=model,
                materials=materials,
                history=history,
                draft_dir=draft_dir,
                home_dir=daemon.HOME,
                focus_instruction=focus_instruction,
                pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
            )
            if sse is not None and sse.opened:
                sse.send_progress({"phase": "packaging", "step": 3, "provider": provider_id, "model": model, "message": "Staging Audio Overview for iPhone…"})
            pairdrop_file_id: str | None = None
            try:
                pd_store = handler._pairdrop_store()
                src_device, src_install = handler._pairdrop_source()
                imported = pd_store.import_local_file(
                    audio_result["audio_path"],
                    filename=f"{draft_id}-{audio_result['audio_file_name']}",
                    content_type="audio/mp4",
                    source_device_id=src_device or "mac-local",
                    source_install_id=src_install or "mac-local",
                    source_route=handler._pairdrop_source_route() or "pairling-companiond",
                )
                if isinstance(imported, dict) and isinstance(imported.get("file"), dict):
                    pairdrop_file_id = str(imported["file"].get("id") or "") or None
            except Exception:
                traceback.print_exc()
                pairdrop_file_id = None

            distilled_at = outbox_store_cls._now_iso()
            audio_payload = {
                "ok": True,
                "draft_id": draft_id,
                "artifact_kind": "audio_overview",
                "title": audio_result["title"],
                "brief_text": audio_result["script_markdown"],
                "pairdrop_file_id": pairdrop_file_id,
                "audio_duration_seconds": audio_result["duration_seconds"],
                "tts_engine": audio_result["tts_engine"],
                "provider": provider_id,
                "model": model,
                "distilled_at": distilled_at,
                "library_path": f"{store.display_root}/{draft_id}",
            }
            if sse is not None and sse.opened:
                sse.send_result(audio_payload)
            else:
                handler._send_json(audio_payload)
            return

        if sse is not None:
            sse.open()
            sse.send_progress({"phase": "starting", "step": 1, "provider": provider_id, "model": model, "message": f"Preparing {artifact_kind.replace('_', ' ')}…"})
        output_text = outbox_ideation.run_think_distill_brief(
            provider_id=provider_id,
            model=model,
            materials=materials,
            history=history,
            draft_dir=draft_dir,
            artifact_kind=artifact_kind,
            focus_instruction=focus_instruction,
            progress_callback=sse.send_progress if sse is not None else None,
            pairdrop_path_resolver=handler._resolve_outbox_pairdrop_local_path,
        )
        if artifact_kind == "brief":
            persisted = store.record_distilled_brief(
                draft_id=draft_id,
                brief_text=output_text,
                provider=provider_id,
                model=model,
            )
            library_path = persisted["library_path"]
            distilled_at = persisted["distilled_at"]
        else:
            library_path = f"{store.display_root}/{draft_id}"
            distilled_at = outbox_store_cls._now_iso()
    except (outbox_store_err, outbox_cleanup.OutboxCleanupError, outbox_ideation.OutboxIdeationError) as error:
        if sse is not None and sse.opened:
            sse.send_error(error)
        else:
            handler._send_outbox_error(error)
        return
    except Exception:
        traceback.print_exc()
        err = RuntimeError("outbox_think_distill_failed")
        if sse is not None and sse.opened:
            sse.send_error(err, status=500)
        else:
            handler._send_outbox_error(err, status=500)
        return

    final_payload = {
        "ok": True,
        "draft_id": draft_id,
        "artifact_kind": artifact_kind,
        "brief_text": output_text,
        "provider": provider_id,
        "model": model,
        "distilled_at": distilled_at,
        "library_path": library_path,
    }
    if sse is not None and sse.opened:
        sse.send_result(final_payload)
    else:
        handler._send_json(final_payload)
