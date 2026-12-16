#!/usr/bin/env python3
"""Mac-local Outbox Draft store and cleanup settings."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator


_CLONEFILE_INIT_LOCK = threading.Lock()
_CLONEFILE_FN: Any = None
_CLONEFILE_INITIALIZED = False
_CLONEFILE_NOFOLLOW = 0x0001
_CLONEFILE_MIN_BYTES = 64 * 1024

_FILE_IDENTITY_CACHE_LOCK = threading.Lock()
_FILE_IDENTITY_CACHE: "OrderedDict[tuple[int, int, int, int, int], tuple[int, str]]" = OrderedDict()
_FILE_IDENTITY_CACHE_MAX = 256
_STAGE_CLEANUP_INTERVAL_SECONDS = 60.0


def _get_clonefile():
    global _CLONEFILE_FN, _CLONEFILE_INITIALIZED
    if _CLONEFILE_INITIALIZED:
        return _CLONEFILE_FN
    with _CLONEFILE_INIT_LOCK:
        if _CLONEFILE_INITIALIZED:
            return _CLONEFILE_FN
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            fn = getattr(libc, "clonefile", None)
            if fn is not None:
                fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
                fn.restype = ctypes.c_int
            _CLONEFILE_FN = fn
        except Exception:
            _CLONEFILE_FN = None
        _CLONEFILE_INITIALIZED = True
        return _CLONEFILE_FN


def _file_identity_cache_key(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns), int(st.st_ctime_ns))


def _cached_file_identity(st: os.stat_result) -> tuple[int, str] | None:
    if st.st_size <= _CLONEFILE_MIN_BYTES:
        return None
    key = _file_identity_cache_key(st)
    with _FILE_IDENTITY_CACHE_LOCK:
        entry = _FILE_IDENTITY_CACHE.get(key)
        if entry is not None:
            _FILE_IDENTITY_CACHE.move_to_end(key)
        return entry


def _record_file_identity(st: os.stat_result, byte_count: int, digest_hex: str) -> None:
    if byte_count <= _CLONEFILE_MIN_BYTES:
        return
    key = _file_identity_cache_key(st)
    with _FILE_IDENTITY_CACHE_LOCK:
        _FILE_IDENTITY_CACHE[key] = (byte_count, digest_hex)
        _FILE_IDENTITY_CACHE.move_to_end(key)
        while len(_FILE_IDENTITY_CACHE) > _FILE_IDENTITY_CACHE_MAX:
            _FILE_IDENTITY_CACHE.popitem(last=False)


class OutboxStoreError(ValueError):
    def __init__(self, code: str, message: str | None = None, *, status: int = 400):
        super().__init__(message or code)
        self.code = code
        self.status = status


class OutboxStore:
    schema_version = 1
    settings_schema_version = 1

    title_max_bytes = 512
    notes_max_bytes = 500_000
    brief_max_bytes = 250_000
    transcript_max_bytes = 750_000
    link_url_max_bytes = 4096
    link_title_max_bytes = 512
    max_voice_notes = 64
    max_attachments = 64
    max_links = 64
    max_session_sources = 64
    max_repo_sources = 64
    max_studio_items = 64
    max_ship_records = 64

    _id_re = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
    _provider_re = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
    _model_re = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}")
    _file_id_re = re.compile(r"pd_[a-f0-9]{32}")
    _sha256_re = re.compile(r"[a-f0-9]{64}")
    _valid_statuses = frozenset({"draft", "ready_to_ship", "sent"})
    _audio_exts = frozenset({"aac", "aif", "aiff", "caf", "flac", "m4a", "mp3", "ogg", "opus", "wav"})
    _safe_filename_re = re.compile(r"[^A-Za-z0-9._-]+")

    def __init__(self, home: Path, *, now: Callable[[], str] | None = None) -> None:
        self.home = Path(home).expanduser()
        self.root = self.home / "Pairling" / "Outbox" / "Drafts"
        self.display_root = "~/Pairling/Outbox/Drafts"
        self.settings_path = self.home / ".pairling" / "outbox-settings.json"
        self._now = now or self._now_iso
        self._last_stage_cleanup_monotonic: float | None = None
        self._cleanup_lock = threading.Lock()
        self._settings_lock = threading.Lock()

    @staticmethod
    def _now_iso() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # ----- Validation helpers -----

    @classmethod
    def validate_id(cls, value: Any, *, field: str) -> str:
        if not isinstance(value, str) or not cls._id_re.fullmatch(value):
            raise OutboxStoreError(f"bad_{field}")
        return value

    @classmethod
    def validate_optional_provider(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise OutboxStoreError("bad_provider")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if not cls._provider_re.fullmatch(cleaned):
            raise OutboxStoreError("bad_provider")
        return cleaned

    @classmethod
    def validate_optional_model(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise OutboxStoreError("bad_model")
        cleaned = value.strip()
        if not cleaned:
            return None
        if not cls._model_re.fullmatch(cleaned):
            raise OutboxStoreError("bad_model")
        return cleaned

    @classmethod
    def validate_text(
        cls,
        value: Any,
        *,
        field: str,
        max_bytes: int,
        allow_none: bool = True,
    ) -> str:
        if value is None:
            if allow_none:
                return ""
            raise OutboxStoreError(f"missing_{field}")
        if not isinstance(value, str):
            raise OutboxStoreError(f"bad_{field}")
        if "\x00" in value:
            raise OutboxStoreError(f"bad_{field}")
        if len(value.encode("utf-8")) > max_bytes:
            raise OutboxStoreError(f"{field}_too_large", status=413)
        return value

    @classmethod
    def sanitize_filename(cls, raw: str, *, fallback: str = "attachment.bin") -> str:
        base = Path(raw).name if raw else ""
        cleaned = cls._safe_filename_re.sub("_", base).strip("._")
        if not cleaned or cleaned in {".", ".."}:
            return fallback
        if len(cleaned) > 120:
            stem, dot, ext = cleaned.rpartition(".")
            if dot and len(ext) <= 16:
                cleaned = f"{stem[:100]}.{ext}"
            else:
                cleaned = cleaned[:120]
        return cleaned

    # ----- Directory & atomic write helpers -----

    def _ensure_safe_dir(self, path: Path, *, mode: int = 0o700) -> Path:
        parts = path.relative_to(self.home).parts
        cursor = self.home
        if cursor.is_symlink():
            raise OutboxStoreError("unsafe_outbox_path", status=409)
        cursor.mkdir(parents=True, exist_ok=True)
        for part in parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise OutboxStoreError("unsafe_outbox_path", status=409)
            if cursor.exists():
                if not cursor.is_dir():
                    raise OutboxStoreError("unsafe_outbox_path", status=409)
            else:
                cursor.mkdir(mode=mode)
                try:
                    os.chmod(cursor, mode)
                except OSError:
                    pass
        return cursor

    @contextmanager
    def _draft_lock(self, draft_id: str) -> Iterator[None]:
        locks_dir = self._ensure_safe_dir(self.root / ".locks")
        lock_path = locks_dir / f"{draft_id}.lock"
        if lock_path.is_symlink():
            raise OutboxStoreError("unsafe_outbox_path", status=409)
        fd = os.open(
            str(lock_path),
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _atomic_write_bytes(self, target: Path, data: bytes, *, mode: int = 0o600) -> None:
        if target.is_symlink():
            raise OutboxStoreError("unsafe_outbox_path", status=409)
        parent = target.parent
        tmp = parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        fd = os.open(
            str(tmp),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
            mode,
        )
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.close(fd)
        os.replace(tmp, target)
        dir_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _atomic_write_json(self, target: Path, payload: dict[str, Any]) -> None:
        raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        self._atomic_write_bytes(target, raw)

    def _stage_verified_pairdrop_object(
        self,
        descriptor: dict[str, Any],
        destination: Path,
    ) -> dict[str, Any]:
        """Stage a verified PairDrop object into the draft directory."""
        item = descriptor.get("item") if isinstance(descriptor.get("item"), dict) else descriptor
        raw_source = descriptor.get("object_path") or descriptor.get("path") or ""
        source_path = Path(str(raw_source)) if str(raw_source) else Path("")
        expected_sha = str(descriptor.get("sha256") or item.get("sha256") or "").lower()
        expected_size = int(descriptor.get("byte_size") or item.get("byte_size") or 0)
        file_id = str(descriptor.get("file_id") or item.get("id") or "")
        if not self._file_id_re.fullmatch(file_id):
            raise OutboxStoreError("bad_pairdrop_file_id")
        if not self._sha256_re.fullmatch(expected_sha) or expected_size <= 0:
            raise OutboxStoreError("bad_pairdrop_descriptor", status=409)
        if not source_path.is_file() or source_path.is_symlink():
            raise OutboxStoreError("missing_pairdrop_object", status=404)

        # Fast-path: destination already holds the exact verified bytes.
        if destination.is_file() and not destination.is_symlink():
            dest_st = destination.stat()
            if dest_st.st_size == expected_size:
                cached = _cached_file_identity(dest_st)
                if cached is not None and cached == (expected_size, expected_sha):
                    return {
                        "pairdrop_file_id": file_id,
                        "sha256": expected_sha,
                        "byte_size": expected_size,
                        "relative_path": destination.name,
                    }
                actual_size, actual_sha = self._hash_file(destination)
                if actual_size == expected_size and actual_sha == expected_sha:
                    _record_file_identity(dest_st, actual_size, actual_sha)
                    return {
                        "pairdrop_file_id": file_id,
                        "sha256": expected_sha,
                        "byte_size": expected_size,
                        "relative_path": destination.name,
                    }

        parent = destination.parent
        tmp = parent / f".{destination.name}.{os.getpid()}.{secrets.token_hex(6)}.stage"
        cloned = False
        clonefile_fn = _get_clonefile()
        if clonefile_fn is not None and expected_size >= _CLONEFILE_MIN_BYTES:
            rc = clonefile_fn(
                os.fsencode(str(source_path)),
                os.fsencode(str(tmp)),
                _CLONEFILE_NOFOLLOW,
            )
            if rc == 0:
                cloned = True
        try:
            if cloned:
                actual_size, actual_sha = self._hash_file(tmp)
            else:
                actual_size, actual_sha = self._copy_and_hash(source_path, tmp)
            if actual_size != expected_size or actual_sha != expected_sha:
                raise OutboxStoreError("pairdrop_integrity_mismatch", status=409)
            os.chmod(tmp, 0o600)
            os.replace(tmp, destination)
            _record_file_identity(destination.stat(), actual_size, actual_sha)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

        self._cleanup_stale_stages_if_due(parent)
        return {
            "pairdrop_file_id": file_id,
            "sha256": expected_sha,
            "byte_size": expected_size,
            "relative_path": destination.name,
        }

    @staticmethod
    def _hash_file(path: Path) -> tuple[int, str]:
        h = hashlib.sha256()
        total = 0
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                h.update(chunk)
        return total, h.hexdigest()

    @staticmethod
    def _copy_and_hash(source: Path, destination: Path) -> tuple[int, str]:
        h = hashlib.sha256()
        total = 0
        fd = os.open(
            str(destination),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            with open(source, "rb") as src:
                dst = os.fdopen(fd, "wb")
                fd = -1
                with dst:
                    while True:
                        chunk = src.read(256 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        h.update(chunk)
                        dst.write(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return total, h.hexdigest()

    def _cleanup_stale_stages_if_due(self, directory: Path) -> None:
        now = time.monotonic()
        with self._cleanup_lock:
            if (
                self._last_stage_cleanup_monotonic is not None
                and (now - self._last_stage_cleanup_monotonic) < _STAGE_CLEANUP_INTERVAL_SECONDS
            ):
                return
            self._last_stage_cleanup_monotonic = now
        cutoff = time.time() - 900.0
        try:
            for entry in directory.iterdir():
                if not entry.name.endswith(".stage"):
                    continue
                try:
                    st = entry.lstat()
                    if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                        entry.unlink()
                except OSError:
                    continue
        except OSError:
            pass

    # ----- Cleanup settings -----

    def read_settings(self) -> dict[str, Any]:
        with self._settings_lock:
            if not self.settings_path.exists():
                return {
                    "schema_version": self.settings_schema_version,
                    "default_cleanup_provider": None,
                    "default_cleanup_model": None,
                    "updated_at": None,
                }
            if self.settings_path.is_symlink() or not self.settings_path.is_file():
                raise OutboxStoreError("unsafe_settings_path", status=409)
            try:
                raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {
                    "schema_version": self.settings_schema_version,
                    "default_cleanup_provider": None,
                    "default_cleanup_model": None,
                    "updated_at": None,
                }
            if not isinstance(raw, dict):
                raw = {}
            provider = None
            model = None
            try:
                provider = self.validate_optional_provider(raw.get("default_cleanup_provider"))
            except OutboxStoreError:
                provider = None
            try:
                model = self.validate_optional_model(raw.get("default_cleanup_model"))
            except OutboxStoreError:
                model = None
            return {
                "schema_version": self.settings_schema_version,
                "default_cleanup_provider": provider,
                "default_cleanup_model": model,
                "updated_at": raw.get("updated_at") if isinstance(raw.get("updated_at"), str) else None,
            }

    def write_settings(
        self,
        *,
        default_cleanup_provider: Any,
        default_cleanup_model: Any,
    ) -> dict[str, Any]:
        provider = self.validate_optional_provider(default_cleanup_provider)
        model = self.validate_optional_model(default_cleanup_model)
        if model is not None and provider is None:
            raise OutboxStoreError("model_requires_provider")
        now = self._now()
        payload = {
            "schema_version": self.settings_schema_version,
            "default_cleanup_provider": provider,
            "default_cleanup_model": model,
            "updated_at": now,
        }
        with self._settings_lock:
            self._ensure_safe_dir(self.settings_path.parent)
            self._atomic_write_json(self.settings_path, payload)
        return payload

    # ----- Draft sync & cleaned transcript persistence -----

    def sync_draft(
        self,
        *,
        payload: dict[str, Any],
        resolve_pairdrop_descriptor: Callable[[str], dict[str, Any]] | None = None,
        resolve_vault_pairdrop_descriptor: Callable[[str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise OutboxStoreError("bad_payload")
        draft_id = self.validate_id(payload.get("draft_id"), field="draft_id")
        status = str(payload.get("status") or "draft").strip().lower()
        if status not in self._valid_statuses:
            raise OutboxStoreError("bad_status")

        title = self.validate_text(payload.get("title"), field="title", max_bytes=self.title_max_bytes)
        notes = self.validate_text(payload.get("notes_text"), field="notes_text", max_bytes=self.notes_max_bytes)
        brief = self.validate_text(payload.get("brief_text"), field="brief_text", max_bytes=self.brief_max_bytes)
        target_project = self.validate_text(
            payload.get("target_project_path"),
            field="target_project_path",
            max_bytes=2048,
        ).strip() or None
        target_provider = self.validate_optional_provider(payload.get("target_provider_id"))
        target_model = self.validate_optional_model(payload.get("target_model"))

        raw_voice_notes = payload.get("voice_notes") or []
        if not isinstance(raw_voice_notes, list) or len(raw_voice_notes) > self.max_voice_notes:
            raise OutboxStoreError("bad_voice_notes")

        raw_attachments = payload.get("attachments") or []
        if not isinstance(raw_attachments, list) or len(raw_attachments) > self.max_attachments:
            raise OutboxStoreError("bad_attachments")

        raw_links = payload.get("links") or []
        if not isinstance(raw_links, list) or len(raw_links) > self.max_links:
            raise OutboxStoreError("bad_links")

        raw_session_sources = payload.get("session_sources") or []
        if not isinstance(raw_session_sources, list) or len(raw_session_sources) > self.max_session_sources:
            raise OutboxStoreError("bad_session_sources")

        raw_repo_sources = payload.get("repo_sources") or []
        if not isinstance(raw_repo_sources, list) or len(raw_repo_sources) > self.max_repo_sources:
            raise OutboxStoreError("bad_repo_sources")

        raw_studio_items = payload.get("studio_items") or []
        if not isinstance(raw_studio_items, list) or len(raw_studio_items) > self.max_studio_items:
            raise OutboxStoreError("bad_studio_items")

        overview_summary = self.validate_text(
            payload.get("overview_summary"),
            field="overview_summary",
            max_bytes=32_000,
        ).strip() or None

        raw_suggested = payload.get("suggested_prompts") or []
        if not isinstance(raw_suggested, list) or len(raw_suggested) > 12:
            raise OutboxStoreError("bad_suggested_prompts")
        suggested_prompts = [
            self.validate_text(item, field="suggested_prompt", max_bytes=1024).strip()
            for item in raw_suggested
            if isinstance(item, str) and item.strip()
        ]

        raw_source_summaries = payload.get("source_summaries") or {}
        if not isinstance(raw_source_summaries, dict) or len(raw_source_summaries) > 128:
            raise OutboxStoreError("bad_source_summaries")
        source_summaries: dict[str, str] = {}
        for key, val in raw_source_summaries.items():
            if isinstance(key, str) and isinstance(val, str) and key.strip() and val.strip():
                source_summaries[key.strip()[:128]] = self.validate_text(
                    val,
                    field="source_summary",
                    max_bytes=2048,
                ).strip()

        notes_included = payload.get("notes_included")
        if notes_included is None:
            notes_included_bool = True
        elif isinstance(notes_included, bool):
            notes_included_bool = notes_included
        else:
            raise OutboxStoreError("bad_notes_included")

        raw_ships = payload.get("ship_records") or []
        if not isinstance(raw_ships, list) or len(raw_ships) > self.max_ship_records:
            raise OutboxStoreError("bad_ship_records")

        now = self._now()
        with self._draft_lock(draft_id):
            draft_dir = self._ensure_safe_dir(self.root / draft_id)
            voice_dir = self._ensure_safe_dir(draft_dir / "voice")
            attachments_dir = self._ensure_safe_dir(draft_dir / "attachments")

            existing_manifest = self._read_draft_json_unlocked(draft_dir)
            existing_voice_by_id: dict[str, dict[str, Any]] = {}
            for existing_vn in existing_manifest.get("voice_notes") or []:
                if isinstance(existing_vn, dict) and isinstance(existing_vn.get("id"), str):
                    existing_voice_by_id[existing_vn["id"]] = existing_vn

            stored_voice_notes: list[dict[str, Any]] = []
            for entry in raw_voice_notes:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_voice_note")
                vn_id = self.validate_id(entry.get("id"), field="voice_note_id")
                raw_transcript = self.validate_text(
                    entry.get("raw_transcript"),
                    field="raw_transcript",
                    max_bytes=self.transcript_max_bytes,
                )
                incoming_cleaned = self.validate_text(
                    entry.get("cleaned_transcript"),
                    field="cleaned_transcript",
                    max_bytes=self.transcript_max_bytes,
                )
                prev = existing_voice_by_id.get(vn_id, {})
                cleaned_transcript = incoming_cleaned or str(prev.get("cleaned_transcript") or "")
                cleanup_provider = (
                    self.validate_optional_provider(entry.get("cleanup_provider"))
                    or prev.get("cleanup_provider")
                )
                cleanup_model = (
                    self.validate_optional_model(entry.get("cleanup_model"))
                    or prev.get("cleanup_model")
                )
                cleaned_at = (
                    entry.get("cleaned_at")
                    if isinstance(entry.get("cleaned_at"), str) and entry.get("cleaned_at")
                    else prev.get("cleaned_at")
                )
                ext = str(entry.get("audio_file_extension") or "m4a").strip().lower().lstrip(".")
                if ext not in self._audio_exts:
                    ext = "m4a"
                duration = entry.get("duration_seconds")
                if duration is not None and (not isinstance(duration, (int, float)) or duration < 0 or duration > 86400):
                    raise OutboxStoreError("bad_duration_seconds")

                audio_info: dict[str, Any] | None = prev.get("audio")
                pairdrop_file_id = entry.get("pairdrop_file_id")
                if isinstance(pairdrop_file_id, str) and pairdrop_file_id.strip():
                    pd_id = pairdrop_file_id.strip()
                    if resolve_pairdrop_descriptor is None:
                        raise OutboxStoreError("pairdrop_resolver_unavailable", status=503)
                    descriptor = resolve_pairdrop_descriptor(pd_id)
                    dest = voice_dir / f"{vn_id}.{ext}"
                    audio_info = self._stage_verified_pairdrop_object(descriptor, dest)

                if raw_transcript:
                    self._atomic_write_bytes(voice_dir / f"{vn_id}.raw.txt", raw_transcript.encode("utf-8"))
                if cleaned_transcript:
                    self._atomic_write_bytes(voice_dir / f"{vn_id}.cleaned.txt", cleaned_transcript.encode("utf-8"))

                stored_voice_notes.append({
                    "id": vn_id,
                    "created_at": entry.get("created_at") if isinstance(entry.get("created_at"), str) else now,
                    "duration_seconds": float(duration) if duration is not None else None,
                    "audio_file_extension": ext,
                    "audio": audio_info,
                    "raw_transcript": raw_transcript,
                    "cleaned_transcript": cleaned_transcript or None,
                    "cleanup_provider": cleanup_provider,
                    "cleanup_model": cleanup_model,
                    "cleaned_at": cleaned_at,
                    "is_included": bool(entry.get("is_included", True)),
                })

            stored_attachments: list[dict[str, Any]] = []
            for entry in raw_attachments:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_attachment")
                att_id = self.validate_id(entry.get("id"), field="attachment_id")
                kind = str(entry.get("kind") or "file").strip().lower()
                if kind not in {"photo", "file", "pairdrop"}:
                    raise OutboxStoreError("bad_attachment_kind")
                display_name = self.validate_text(
                    entry.get("display_name") or "attachment",
                    field="attachment_display_name",
                    max_bytes=512,
                ).strip() or "attachment"
                content_type = self.validate_text(
                    entry.get("content_type"),
                    field="attachment_content_type",
                    max_bytes=128,
                ).strip() or "application/octet-stream"
                pairdrop_file_id = entry.get("pairdrop_file_id")
                staged_info: dict[str, Any] | None = None
                if isinstance(pairdrop_file_id, str) and pairdrop_file_id.strip():
                    pd_id = pairdrop_file_id.strip()
                    if kind in {"photo", "file"} and resolve_pairdrop_descriptor is not None:
                        descriptor = resolve_pairdrop_descriptor(pd_id)
                        safe_name = self.sanitize_filename(display_name, fallback=f"{att_id}.bin")
                        dest = attachments_dir / f"{att_id}_{safe_name}"
                        staged_info = self._stage_verified_pairdrop_object(descriptor, dest)
                    else:
                        if not self._file_id_re.fullmatch(pd_id):
                            raise OutboxStoreError("bad_pairdrop_file_id")
                        staged_info = {"pairdrop_file_id": pd_id}
                        vault_resolver = resolve_vault_pairdrop_descriptor or resolve_pairdrop_descriptor
                        if vault_resolver is not None:
                            try:
                                descriptor = vault_resolver(pd_id)
                                safe_name = self.sanitize_filename(display_name, fallback=f"{att_id}.bin")
                                dest = attachments_dir / f"{att_id}_{safe_name}"
                                staged_info = self._stage_verified_pairdrop_object(descriptor, dest)
                            except Exception:
                                staged_info = {"pairdrop_file_id": pd_id}
                stored_attachments.append({
                    "id": att_id,
                    "kind": kind,
                    "display_name": display_name,
                    "content_type": content_type,
                    "byte_size": int(entry["byte_size"]) if isinstance(entry.get("byte_size"), int) and entry["byte_size"] >= 0 else None,
                    "pairdrop_file_id": pairdrop_file_id.strip() if isinstance(pairdrop_file_id, str) and pairdrop_file_id.strip() else None,
                    "staged": staged_info,
                    "is_included": bool(entry.get("is_included", True)),
                })

            stored_links: list[dict[str, Any]] = []
            for entry in raw_links:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_link")
                link_id = self.validate_id(entry.get("id"), field="link_id")
                url_str = self.validate_text(
                    entry.get("url"),
                    field="link_url",
                    max_bytes=self.link_url_max_bytes,
                    allow_none=False,
                ).strip()
                if not url_str:
                    raise OutboxStoreError("bad_link_url")
                link_title = self.validate_text(
                    entry.get("title"),
                    field="link_title",
                    max_bytes=self.link_title_max_bytes,
                ).strip() or None
                stored_links.append({
                    "id": link_id,
                    "url": url_str,
                    "title": link_title,
                    "added_at": entry.get("added_at") if isinstance(entry.get("added_at"), str) else now,
                    "is_included": bool(entry.get("is_included", True)),
                })

            stored_session_sources: list[dict[str, Any]] = []
            for entry in raw_session_sources:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_session_source")
                src_id = self.validate_id(entry.get("id"), field="session_source_id")
                sess_id = self.validate_text(
                    entry.get("session_id"),
                    field="session_id",
                    max_bytes=256,
                    allow_none=False,
                ).strip()
                if not sess_id:
                    raise OutboxStoreError("bad_session_id")
                prov_id = self.validate_optional_provider(entry.get("provider_id")) or "unknown"
                sess_title = self.validate_text(
                    entry.get("title") or sess_id,
                    field="session_source_title",
                    max_bytes=512,
                ).strip() or sess_id
                proj_path = self.validate_text(
                    entry.get("project_path"),
                    field="session_project_path",
                    max_bytes=2048,
                ).strip() or None
                excerpt = self.validate_text(
                    entry.get("summary_excerpt"),
                    field="session_summary_excerpt",
                    max_bytes=64_000,
                ).strip() or None
                stored_session_sources.append({
                    "id": src_id,
                    "session_id": sess_id,
                    "provider_id": prov_id,
                    "title": sess_title,
                    "project_path": proj_path,
                    "summary_excerpt": excerpt,
                    "added_at": entry.get("added_at") if isinstance(entry.get("added_at"), str) else now,
                    "is_included": bool(entry.get("is_included", True)),
                })

            stored_repo_sources: list[dict[str, Any]] = []
            for entry in raw_repo_sources:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_repo_source")
                src_id = self.validate_id(entry.get("id"), field="repo_source_id")
                repo_path = self.validate_text(
                    entry.get("path"),
                    field="repo_source_path",
                    max_bytes=2048,
                    allow_none=False,
                ).strip()
                if not repo_path:
                    raise OutboxStoreError("bad_repo_source_path")
                disp_name = self.validate_text(
                    entry.get("display_name") or Path(repo_path).name or repo_path,
                    field="repo_source_display_name",
                    max_bytes=512,
                ).strip() or repo_path
                stored_repo_sources.append({
                    "id": src_id,
                    "path": repo_path,
                    "is_directory": bool(entry.get("is_directory", True)),
                    "display_name": disp_name,
                    "added_at": entry.get("added_at") if isinstance(entry.get("added_at"), str) else now,
                    "is_included": bool(entry.get("is_included", True)),
                })

            stored_studio_items: list[dict[str, Any]] = []
            for entry in raw_studio_items:
                if not isinstance(entry, dict):
                    raise OutboxStoreError("bad_studio_item")
                item_id = self.validate_id(entry.get("id"), field="studio_item_id")
                kind = str(entry.get("kind") or "saved_note").strip().lower()[:64]
                item_title = self.validate_text(
                    entry.get("title") or "Studio Output",
                    field="studio_item_title",
                    max_bytes=512,
                ).strip() or "Studio Output"
                content = self.validate_text(
                    entry.get("content"),
                    field="studio_item_content",
                    max_bytes=self.brief_max_bytes,
                )
                src_count = entry.get("source_count_used")
                dur_val = entry.get("audio_duration_seconds")
                pd_id = entry.get("pairdrop_file_id")
                stored_studio_items.append({
                    "id": item_id,
                    "kind": kind,
                    "title": item_title,
                    "content": content,
                    "created_at": entry.get("created_at") if isinstance(entry.get("created_at"), str) else now,
                    "updated_at": entry.get("updated_at") if isinstance(entry.get("updated_at"), str) else now,
                    "provider": self.validate_optional_provider(entry.get("provider")),
                    "model": self.validate_optional_model(entry.get("model")),
                    "source_count_used": int(src_count) if isinstance(src_count, int) and src_count >= 0 else None,
                    "pairdrop_file_id": pd_id.strip() if isinstance(pd_id, str) and self._file_id_re.fullmatch(pd_id.strip()) else None,
                    "audio_duration_seconds": float(dur_val) if isinstance(dur_val, (int, float)) and 0 <= dur_val <= 86400 else None,
                    "tts_engine": str(entry.get("tts_engine") or "").strip()[:64] or None,
                })

            stored_ships: list[dict[str, Any]] = []
            for entry in raw_ships:
                if not isinstance(entry, dict):
                    continue
                stored_ships.append({
                    "id": str(entry.get("id") or "")[:128],
                    "destination": str(entry.get("destination") or "")[:64],
                    "session_id": str(entry.get("session_id") or "")[:256] or None,
                    "project_path": str(entry.get("project_path") or "")[:2048] or None,
                    "provider_id": str(entry.get("provider_id") or "")[:64] or None,
                    "shipped_at": str(entry.get("shipped_at") or now)[:64],
                })

            if notes:
                self._atomic_write_bytes(draft_dir / "notes.md", notes.encode("utf-8"))
            if brief:
                self._atomic_write_bytes(draft_dir / "brief.md", brief.encode("utf-8"))
            if stored_studio_items:
                studio_md = self._render_studio_markdown(draft_id, stored_studio_items)
                self._atomic_write_bytes(draft_dir / "studio.md", studio_md.encode("utf-8"))

            manifest = {
                "schema_version": self.schema_version,
                "draft_id": draft_id,
                "title": title,
                "status": status,
                "created_at": existing_manifest.get("created_at") or payload.get("created_at") or now,
                "updated_at": now,
                "sent_at": payload.get("sent_at") if isinstance(payload.get("sent_at"), str) else existing_manifest.get("sent_at"),
                "target_project_path": target_project,
                "target_provider_id": target_provider,
                "target_model": target_model,
                "notes_text": notes,
                "notes_included": notes_included_bool,
                "brief_text": brief,
                "overview_summary": overview_summary or existing_manifest.get("overview_summary"),
                "suggested_prompts": suggested_prompts if suggested_prompts else (existing_manifest.get("suggested_prompts") or []),
                "source_summaries": source_summaries if source_summaries else (existing_manifest.get("source_summaries") or {}),
                "voice_notes": stored_voice_notes,
                "attachments": stored_attachments,
                "links": stored_links,
                "session_sources": stored_session_sources,
                "repo_sources": stored_repo_sources,
                "studio_items": stored_studio_items,
                "ship_records": stored_ships,
                "library_path": f"{self.display_root}/{draft_id}",
            }
            self._atomic_write_json(draft_dir / "draft.json", manifest)

            return {
                "ok": True,
                "draft_id": draft_id,
                "status": status,
                "synced_at": now,
                "library_path": manifest["library_path"],
                "voice_note_count": len(stored_voice_notes),
                "attachment_count": len(stored_attachments),
                "link_count": len(stored_links),
            }

    def record_cleaned_transcript(
        self,
        *,
        draft_id: str,
        voice_note_id: str,
        raw_transcript: str,
        cleaned_transcript: str,
        provider: str,
        model: str | None,
    ) -> dict[str, Any]:
        validated_draft = self.validate_id(draft_id, field="draft_id")
        validated_vn = self.validate_id(voice_note_id, field="voice_note_id")
        validated_raw = self.validate_text(
            raw_transcript,
            field="raw_transcript",
            max_bytes=self.transcript_max_bytes,
            allow_none=False,
        )
        validated_cleaned = self.validate_text(
            cleaned_transcript,
            field="cleaned_transcript",
            max_bytes=self.transcript_max_bytes,
            allow_none=False,
        )
        validated_provider = self.validate_optional_provider(provider)
        validated_model = self.validate_optional_model(model)
        now = self._now()

        with self._draft_lock(validated_draft):
            draft_dir = self._ensure_safe_dir(self.root / validated_draft)
            voice_dir = self._ensure_safe_dir(draft_dir / "voice")
            manifest = self._read_draft_json_unlocked(draft_dir) or self.to_payload_blank_manifest(validated_draft, now)
            self._atomic_write_bytes(voice_dir / f"{validated_vn}.raw.txt", validated_raw.encode("utf-8"))
            self._atomic_write_bytes(voice_dir / f"{validated_vn}.cleaned.txt", validated_cleaned.encode("utf-8"))
            voice_notes = list(manifest.get("voice_notes") or [])
            matched = False
            for entry in voice_notes:
                if isinstance(entry, dict) and entry.get("id") == validated_vn:
                    entry["raw_transcript"] = validated_raw
                    entry["cleaned_transcript"] = validated_cleaned
                    entry["cleanup_provider"] = validated_provider
                    entry["cleanup_model"] = validated_model
                    entry["cleaned_at"] = now
                    matched = True
                    break
            if not matched:
                voice_notes.append({
                    "id": validated_vn,
                    "created_at": now,
                    "raw_transcript": validated_raw,
                    "cleaned_transcript": validated_cleaned,
                    "cleanup_provider": validated_provider,
                    "cleanup_model": validated_model,
                    "cleaned_at": now,
                })
            manifest["voice_notes"] = voice_notes
            manifest["updated_at"] = now
            self._atomic_write_json(draft_dir / "draft.json", manifest)

        return {
            "draft_id": validated_draft,
            "voice_note_id": validated_vn,
            "cleaned_transcript": validated_cleaned,
            "provider": validated_provider,
            "model": validated_model,
            "cleaned_at": now,
            "library_path": f"{self.display_root}/{validated_draft}",
        }

    def draft_directory(self, draft_id: str) -> Path:
        validated = self.validate_id(draft_id, field="draft_id")
        return self._ensure_safe_dir(self.root / validated)

    def append_think_entries(
        self,
        *,
        draft_id: str,
        entries: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Append Think turns or Ask Two Models entries to think.json and think.md."""
        validated = self.validate_id(draft_id, field="draft_id")
        now = self._now()
        with self._draft_lock(validated):
            draft_dir = self._ensure_safe_dir(self.root / validated)
            think_json_path = draft_dir / "think.json"
            raw = self._read_draft_json_unlocked(draft_dir, filename="think.json", kind="think")
            existing: list[dict[str, Any]] = []
            if raw:
                raw_entries = raw.get("entries")
                if not isinstance(raw_entries, list):
                    raise OutboxStoreError("corrupt_think_manifest", "Think history manifest is corrupt.", status=409)
                existing = [e for e in raw_entries if isinstance(e, dict)]
            existing.extend(entries)
            if len(existing) > 200:
                existing = existing[-200:]
            payload = {
                "schema_version": 1,
                "draft_id": validated,
                "updated_at": now,
                "entries": existing,
            }
            self._atomic_write_json(think_json_path, payload)
            md_text = self._render_think_markdown(validated, existing)
            self._atomic_write_bytes(draft_dir / "think.md", md_text.encode("utf-8"))
            return {
                "draft_id": validated,
                "think_path": f"{self.display_root}/{validated}/think.md",
                "entry_count": len(existing),
                "updated_at": now,
            }

    def record_distilled_brief(
        self,
        *,
        draft_id: str,
        brief_text: str,
        provider: str,
        model: str | None,
    ) -> dict[str, Any]:
        validated = self.validate_id(draft_id, field="draft_id")
        validated_brief = self.validate_text(
            brief_text,
            field="brief_text",
            max_bytes=self.brief_max_bytes,
            allow_none=False,
        )
        now = self._now()
        with self._draft_lock(validated):
            draft_dir = self._ensure_safe_dir(self.root / validated)
            manifest = self._read_draft_json_unlocked(draft_dir) or self.to_payload_blank_manifest(validated, now)
            self._atomic_write_bytes(draft_dir / "brief.md", validated_brief.encode("utf-8"))
            manifest["brief_text"] = validated_brief
            manifest["brief_distilled_by"] = {"provider": provider, "model": model, "at": now}
            manifest["updated_at"] = now
            self._atomic_write_json(draft_dir / "draft.json", manifest)
        return {
            "draft_id": validated,
            "brief_text": validated_brief,
            "provider": provider,
            "model": model,
            "distilled_at": now,
            "library_path": f"{self.display_root}/{validated}",
        }

    def record_notebook_overview(
        self,
        *,
        draft_id: str,
        title: str,
        overview_summary: str,
        suggested_prompts: list[str],
        source_summaries: dict[str, str],
        provider: str,
        model: str | None,
    ) -> dict[str, Any]:
        validated = self.validate_id(draft_id, field="draft_id")
        clean_title = self.validate_text(title, field="title", max_bytes=self.title_max_bytes).strip()
        clean_summary = self.validate_text(
            overview_summary,
            field="overview_summary",
            max_bytes=32_000,
        ).strip()
        now = self._now()
        with self._draft_lock(validated):
            draft_dir = self._ensure_safe_dir(self.root / validated)
            manifest = self._read_draft_json_unlocked(draft_dir) or self.to_payload_blank_manifest(validated, now)
            if clean_title and not str(manifest.get("title") or "").strip():
                manifest["title"] = clean_title
            manifest["overview_summary"] = clean_summary
            manifest["suggested_prompts"] = suggested_prompts[:6]
            merged_summaries = dict(manifest.get("source_summaries") or {})
            merged_summaries.update(source_summaries)
            manifest["source_summaries"] = merged_summaries
            manifest["overview_generated_by"] = {"provider": provider, "model": model, "at": now}
            manifest["updated_at"] = now
            self._atomic_write_json(draft_dir / "draft.json", manifest)
        return {
            "draft_id": validated,
            "title": clean_title,
            "overview_summary": clean_summary,
            "suggested_prompts": suggested_prompts[:6],
            "source_summaries": source_summaries,
            "provider": provider,
            "model": model,
            "distilled_at": now,
            "library_path": f"{self.display_root}/{validated}",
        }

    @staticmethod
    def _render_studio_markdown(draft_id: str, items: list[dict[str, Any]]) -> str:
        lines: list[str] = [f"# Compose Studio ({draft_id})", ""]
        for item in items:
            title = str(item.get("title") or "Output").strip()
            kind = str(item.get("kind") or "").strip()
            updated = str(item.get("updated_at") or "").strip()
            lines.append(f"## {title} [{kind}] ({updated})")
            lines.append(str(item.get("content") or "").strip())
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    @staticmethod
    def _render_think_markdown(draft_id: str, entries: list[dict[str, Any]]) -> str:
        lines: list[str] = [f"# Outbox Think Workspace ({draft_id})", ""]
        for entry in entries:
            kind = str(entry.get("kind") or entry.get("role") or "note")
            created_at = str(entry.get("created_at") or "")
            if kind == "comparison":
                lines.append(f"## Ask Two Models ({created_at})")
                prompt = str(entry.get("prompt") or "").strip()
                if prompt:
                    lines.append(f"**Prompt:** {prompt}")
                    lines.append("")
                for side_key, label in (("side_a", "Side A"), ("side_b", "Side B")):
                    side = entry.get(side_key)
                    if isinstance(side, dict):
                        prov = str(side.get("provider") or label)
                        mdl = str(side.get("model") or "").strip()
                        heading = f"{prov} ({mdl})" if mdl else prov
                        lines.append(f"### {heading}")
                        lines.append(str(side.get("content") or side.get("error") or "").strip())
                        lines.append("")
            else:
                role = str(entry.get("role") or "user").strip().lower()
                if role == "user":
                    lines.append(f"## User ({created_at})")
                else:
                    prov = str(entry.get("provider") or "Assistant")
                    mdl = str(entry.get("model") or "").strip()
                    heading = f"{prov} ({mdl})" if mdl else prov
                    lines.append(f"## {heading} ({created_at})")
                lines.append(str(entry.get("content") or "").strip())
                lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def to_payload_blank_manifest(self, draft_id: str, now: str) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "draft_id": draft_id, "title": "",
            "status": "draft", "created_at": now, "updated_at": now,
            "voice_notes": [], "attachments": [], "links": [], "ship_records": [],
            "library_path": f"{self.display_root}/{draft_id}",
        }

    @staticmethod
    def _read_draft_json_unlocked(
        draft_dir: Path,
        *,
        filename: str = "draft.json",
        kind: str = "draft",
    ) -> dict[str, Any]:
        manifest_path = draft_dir / filename
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(str(manifest_path), flags)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OutboxStoreError(f"unsafe_{kind}_manifest", f"{kind.capitalize()} manifest cannot be a symlink.", status=409) from exc
            raise OutboxStoreError(f"{kind}_manifest_unavailable", f"Could not read {kind} manifest: {exc}", status=503) from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OutboxStoreError(f"unsafe_{kind}_manifest", f"{kind.capitalize()} manifest must be a regular file.", status=409)
            fh = os.fdopen(fd, "r", encoding="utf-8")
            fd = -1
            with fh:
                raw_text = fh.read()
        except OutboxStoreError:
            raise
        except UnicodeDecodeError as exc:
            raise OutboxStoreError(f"corrupt_{kind}_manifest", f"{kind.capitalize()} manifest is corrupt.", status=409) from exc
        except OSError as exc:
            raise OutboxStoreError(f"{kind}_manifest_unavailable", f"Could not read {kind} manifest: {exc}", status=503) from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            raise OutboxStoreError(f"corrupt_{kind}_manifest", f"{kind.capitalize()} manifest is corrupt.", status=409) from exc
        if not isinstance(data, dict):
            raise OutboxStoreError(f"corrupt_{kind}_manifest", f"{kind.capitalize()} manifest must be a JSON object.", status=409)
        return data
