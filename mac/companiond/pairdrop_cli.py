#!/usr/bin/env python3
"""Local Mac commands for the PairDrop managed vault."""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO

from pairdrop_store import PairDropStore, PairDropStoreError, _try_apfs_clonefile
from runtime_paths import pairdrop_root


CHUNK_BYTES = 4 * 1024 * 1024
SOURCE_DEVICE_ID = "pairling-mac-cli"
SOURCE_INSTALL_ID = "local-mac"
SOURCE_ROUTE = "pairling-mac-cli"


class PairDropCLIError(ValueError):
    pass


def _vault_root() -> Path:
    return pairdrop_root()


def _snapshot(handle: BinaryIO) -> tuple[int, int, int, int, int]:
    value = os.fstat(handle.fileno())
    return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns


def _open_regular_file(path: Path) -> BinaryIO:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PairDropCLIError(f"Could not open {path}: {exc.strerror or exc}") from exc
    try:
        value = os.fstat(descriptor)
        if not stat.S_ISREG(value.st_mode):
            raise PairDropCLIError("PairDrop can add regular files only.")
        if value.st_size <= 0:
            raise PairDropCLIError("PairDrop cannot add an empty file.")
        return os.fdopen(descriptor, "rb", closefd=True)
    except Exception:
        os.close(descriptor)
        raise


def _hash_open_file(handle: BinaryIO, identity: tuple[int, int, int, int, int]) -> str:
    digest = hashlib.sha256()
    handle.seek(0)
    while True:
        chunk = handle.read(CHUNK_BYTES)
        if not chunk:
            break
        digest.update(chunk)
    if _snapshot(handle) != identity:
        raise PairDropCLIError("The source file changed while PairDrop was reading it.")
    return digest.hexdigest()


def _create_key(path: Path, identity: tuple[int, int, int, int, int], digest: str) -> str:
    value = "\0".join((os.path.abspath(path), str(identity[2]), str(identity[3]), digest))
    return "mac-cli-" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _public_file(item: dict) -> dict:
    return {
        key: item.get(key)
        for key in (
            "id",
            "parent_id",
            "kind",
            "display_name",
            "content_type",
            "byte_size",
            "sha256",
            "tags",
            "pinned",
            "has_ocr_text",
            "source_provider",
            "source_repository",
            "source_session_id",
            "created_at",
            "updated_at",
        )
    }


def _emit(value: dict, *, json_mode: bool, message: str) -> None:
    if json_mode:
        print(json.dumps(value, sort_keys=True, separators=(",", ":")))
    else:
        print(message)


def _add(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    store = PairDropStore(_vault_root())
    try:
        try:
            result = store.import_local_file(
                path,
                filename=path.name,
                content_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream",
                source_device_id=SOURCE_DEVICE_ID,
                source_install_id=SOURCE_INSTALL_ID,
                source_route=SOURCE_ROUTE,
            )
        except PairDropStoreError as exc:
            if exc.code in {"source_open_failed", "bad_source_file", "empty_body", "source_changed"}:
                raise PairDropCLIError(str(exc)) from exc
            raise
        item = _public_file(result["file"])
        _emit(
            {"ok": True, "file": item, "vault": str(store.root)},
            json_mode=args.json,
            message=f"Added {item['display_name']} to PairDrop ({item['id']}).",
        )
        return 0
    finally:
        store.close()


def _list(args: argparse.Namespace) -> int:
    store = PairDropStore(_vault_root())
    query = str(getattr(args, "query", "") or "").strip() or None
    kind_filter = str(getattr(args, "kind", "") or "").strip() or None
    session_id = str(getattr(args, "session", "") or "").strip() or None
    filter_kwargs: dict[str, str | None] = {}
    if query or kind_filter or session_id:
        filter_kwargs = {
            "query": query,
            "kind_filter": kind_filter,
            "session_id": session_id,
        }
    try:
        if getattr(args, "all", False):
            files_raw: list[dict] = []
            cursor: str | None = getattr(args, "cursor", None)
            has_more = True
            next_cursor: str | None = None
            while has_more:
                page = store.list_files_page(limit=200, cursor=cursor, **filter_kwargs)
                files_raw.extend(page["files"])
                has_more = bool(page["has_more"])
                next_cursor = page["next_cursor"]
                cursor = next_cursor
            page = {"files": files_raw, "has_more": False, "next_cursor": None}
        else:
            page = store.list_files_page(
                limit=args.limit,
                cursor=getattr(args, "cursor", None),
                **filter_kwargs,
            )
        files = [_public_file(item) for item in page["files"]]
        if args.json:
            payload = {
                "ok": True,
                "files": files,
                "has_more": page["has_more"],
                "vault": str(store.root),
            }
            if page.get("next_cursor"):
                payload["next_cursor"] = page["next_cursor"]
            _emit(payload, json_mode=True, message="")
            return 0
        if not files:
            print(f"PairDrop is empty. Managed vault: {store.root}")
            return 0
        for item in files:
            print(f"{item['id']}\t{item['byte_size']}\t{item['display_name']}")
        if page["has_more"]:
            print(
                f"Showing {len(files)} files. Use --all or --cursor {page.get('next_cursor')} for more.",
                file=sys.stderr,
            )
        return 0
    finally:
        store.close()


def _destination_file(directory: Path, filename: str) -> Path:
    directory = directory.expanduser()
    try:
        value = directory.lstat()
    except OSError as exc:
        raise PairDropCLIError(f"Could not open export folder {directory}: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(value.st_mode) or not stat.S_ISDIR(value.st_mode):
        raise PairDropCLIError("The export destination must be a real folder, not a symlink.")
    destination = directory / filename
    if destination.exists() or destination.is_symlink():
        raise PairDropCLIError(f"Refusing to replace existing file: {destination}")
    return destination


def _export(args: argparse.Namespace) -> int:
    store = PairDropStore(_vault_root())
    try:
        with store.open_download(args.file_id) as descriptor:
            item = descriptor["item"]
            input_handle = descriptor["handle"]
            source_path = Path(descriptor["path"])
            destination = _destination_file(Path(args.to), str(item["display_name"]))
            temporary = destination.parent / f".{destination.name}.pairdrop-{os.getpid()}-{hashlib.sha256(os.urandom(16)).hexdigest()[:12]}"
            digest = hashlib.sha256()
            byte_count = 0
            try:
                identity = _snapshot(input_handle)
                if _try_apfs_clonefile(source_path, temporary):
                    # Verify cloned bytes once before fsync and link.
                    with temporary.open("rb") as verify_handle:
                        while True:
                            chunk = verify_handle.read(CHUNK_BYTES)
                            if not chunk:
                                break
                            digest.update(chunk)
                            byte_count += len(chunk)
                        if (
                            _snapshot(input_handle) != identity
                            or byte_count != int(item["byte_size"])
                            or digest.hexdigest() != str(item["sha256"])
                        ):
                            raise PairDropCLIError("PairDrop export verification failed.")
                        os.fsync(verify_handle.fileno())
                else:
                    temporary_fd, temporary_name = tempfile.mkstemp(
                        prefix=f".{destination.name}.pairdrop-",
                        dir=destination.parent,
                    )
                    temporary = Path(temporary_name)
                    with os.fdopen(temporary_fd, "wb") as output_handle:
                        while True:
                            chunk = input_handle.read(CHUNK_BYTES)
                            if not chunk:
                                break
                            output_handle.write(chunk)
                            digest.update(chunk)
                            byte_count += len(chunk)
                        output_handle.flush()
                        if _snapshot(input_handle) != identity:
                            raise PairDropCLIError(
                                "The PairDrop object changed while it was exported."
                            )
                        if (
                            byte_count != int(item["byte_size"])
                            or digest.hexdigest() != str(item["sha256"])
                        ):
                            raise PairDropCLIError("PairDrop export verification failed.")
                        os.fsync(output_handle.fileno())
                try:
                    os.link(temporary, destination, follow_symlinks=False)
                except FileExistsError as exc:
                    raise PairDropCLIError(
                        f"Refusing to replace existing file: {destination}"
                    ) from exc
                temporary.unlink()
                directory_fd = os.open(
                    destination.parent,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                temporary.unlink(missing_ok=True)
        _emit(
            {"ok": True, "file": _public_file(item), "path": str(destination)},
            json_mode=args.json,
            message=f"Exported {item['display_name']} to {destination}.",
        )
        return 0
    finally:
        store.close()


def _detect_workspace_root(explicit_project: str | None) -> Path:
    if explicit_project:
        return Path(explicit_project).expanduser().resolve()
    import subprocess

    cwd = Path.cwd().resolve()
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return Path(proc.stdout.strip()).resolve()
    except Exception:
        pass
    return cwd


def _detect_agent_context(
    explicit_provider: str | None = None,
    explicit_session: str | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[str | None, str | None]:
    values = os.environ if environ is None else environ
    provider = str(explicit_provider or values.get("PAIRLING_AGENT_PROVIDER") or "").strip().lower() or None
    session_id = str(explicit_session or values.get("PAIRLING_AGENT_SESSION_ID") or "").strip() or None

    if not provider or not session_id:
        broker_id = str(values.get("PAIRLING_BROKER_SESSION_ID") or "").strip()
        if ":" in broker_id:
            broker_provider, broker_native = broker_id.split(":", 1)
            broker_provider = broker_provider.strip().lower()
            broker_native = broker_native.strip()
            if not provider and broker_provider:
                provider = broker_provider
            if not session_id and broker_native and not broker_native.startswith(("launch-", "pending-")):
                session_id = broker_native

    if not session_id:
        candidates = (
            ("codex", values.get("CODEX_THREAD_ID")),
            ("claude", values.get("CLAUDE_CODE_SESSION_ID") or values.get("CLAUDE_SESSION_ID")),
            ("omp", values.get("OMP_SESSION_ID")),
            ("gemini_cli", values.get("GEMINI_SESSION_ID")),
            ("antigravity", values.get("ANTIGRAVITY_CONVERSATION_ID")),
        )
        for candidate_provider, raw_candidate in candidates:
            cleaned = str(raw_candidate or "").strip()
            if cleaned:
                if not provider:
                    provider = candidate_provider
                session_id = cleaned
                break

    return provider, session_id


def _publish(args: argparse.Namespace) -> int:
    explicit_project = getattr(args, "project", None)
    project_root = _detect_workspace_root(explicit_project)
    path = Path(args.path).expanduser()
    publish_boundary = project_root
    if not explicit_project:
        candidate = path if path.is_absolute() else (project_root / path)
        try:
            resolved_candidate = candidate.resolve(strict=True)
            if not resolved_candidate.is_relative_to(project_root):
                publish_boundary = resolved_candidate.parent
        except OSError:
            pass
    tags_raw = str(getattr(args, "tags", "") or "").strip()
    tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else None
    provider, session_id = _detect_agent_context(
        explicit_provider=getattr(args, "provider", None),
        explicit_session=getattr(args, "session", None),
    )
    store = PairDropStore(_vault_root())
    try:
        published = store.publish_file(
            path,
            project_root=publish_boundary,
            display_name=getattr(args, "name", None),
            tags=tags,
            source_provider=provider,
            source_session_id=session_id,
            source_repository=project_root.name,
            source_device_id=SOURCE_DEVICE_ID,
            source_install_id=SOURCE_INSTALL_ID,
            source_route="pairling-publish",
        )
        item = _public_file(published)
        _emit(
            {
                "ok": True,
                "file": item,
                "project_root": str(project_root),
                "vault": str(store.root),
            },
            json_mode=args.json,
            message=f"Published {item['display_name']} from {project_root.name} to PairDrop ({item['id']}).",
        )
        return 0
    finally:
        store.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pairling pairdrop", description="Manage Pairling's local PairDrop vault.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    add = subparsers.add_parser("add", help="Add a Mac file to PairDrop.")
    add.add_argument("path")
    add.add_argument("--json", action="store_true")
    add.set_defaults(run=_add)

    publish = subparsers.add_parser("publish", help="Publish a workspace file to PairDrop with project/session provenance.")
    publish.add_argument("path")
    publish.add_argument("--project", default=None, help="Workspace or repository root boundary (defaults to git root or cwd).")
    publish.add_argument("--session", default=None, help="Source session ID.")
    publish.add_argument("--provider", default=None, help="Source agent provider (e.g. claude, codex, omp).")
    publish.add_argument("--name", default=None, help="Optional display name override.")
    publish.add_argument("--tags", default="", help="Optional comma-separated tags.")
    publish.add_argument("--json", action="store_true")
    publish.set_defaults(run=_publish)

    listing = subparsers.add_parser("list", help="List files in PairDrop.")
    listing.add_argument("--limit", type=int, choices=range(1, 201), default=100, metavar="1-200")
    listing.add_argument("--cursor", default=None)
    listing.add_argument("--query", "-q", default="", help="Optional case-insensitive search query.")
    listing.add_argument("--kind", default="", help="Optional kind filter (image, audio, video, doc, agent, pinned, folder).")
    listing.add_argument("--session", default="", help="Optional source session ID filter.")
    listing.add_argument("--all", action="store_true")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(run=_list)

    export = subparsers.add_parser("export", help="Export a verified PairDrop file to a Mac folder.")
    export.add_argument("file_id")
    export.add_argument("--to", default="~/Downloads", metavar="FOLDER")
    export.add_argument("--json", action="store_true")
    export.set_defaults(run=_export)
    return parser


def main() -> int:
    args = _parser().parse_args()
    try:
        return int(args.run(args))
    except (ValueError, PairDropStoreError, OSError) as exc:
        code = exc.code if isinstance(exc, PairDropStoreError) else "pairdrop_cli_error"
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": {"code": code, "message": str(exc)}}))
        else:
            print(f"PairDrop: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
