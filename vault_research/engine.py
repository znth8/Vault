"""Safe deterministic snapshot, verification, and restore primitives.

The toolkit is intentionally local/offline. It refuses symlinks, suspicious
credential material, path traversal, oversized snapshots, and overwrites.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from datetime import datetime, timezone
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

EXCLUDED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".cache", "dist", "build"}
DENIED_NAMES = re.compile(r"(^|/)(?:\.env(?:\..*)?|secrets?|credentials?|private|customer-data|user-data|vault)(?:$|[._/-])", re.I)
SECRET_PATTERNS = [
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(rb"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(rb"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(rb"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(rb"AKIA[0-9A-Z]{16}"),
    re.compile(rb"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*[\"'][^\"']{12,}[\"']"),
]
MAX_FILES = 2000
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_BYTES = MAX_TOTAL_BYTES + 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
DATA_CLASSIFICATIONS = {"public", "synthetic"}


class VaultError(ValueError):
    """Snapshot is unsafe, inconsistent, or invalid."""


def _digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def _hash_file(path: Path) -> str:
    """Hash a file incrementally so archive verification is memory-bounded."""
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_zip_entry(archive: ZipFile, info: ZipInfo, limit: int) -> bytes:
    """Read one ZIP member only after enforcing its declared and actual size."""
    if info.file_size < 0 or info.file_size > limit:
        raise VaultError("snapshot_entry_size_limit")
    with archive.open(info, "r") as stream:
        data = stream.read(limit + 1)
        if len(data) > limit or stream.read(1):
            raise VaultError("snapshot_entry_size_limit")
    if len(data) != info.file_size:
        raise VaultError("snapshot_entry_size_mismatch")
    return data


def _safe_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or "\\" in name
        or "\x00" in name
        or name.startswith("/")
        or re.match(r"^[A-Za-z]:", name)
    ):
        raise VaultError("unsafe_snapshot_path")
    raw_parts = name.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise VaultError("unsafe_snapshot_path")
    path = PurePosixPath(name)
    if path.is_absolute():
        raise VaultError("unsafe_snapshot_path")
    # Keep archives portable and prevent Windows drive/alternate-stream/device paths.
    reserved_devices = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    if any(
        ":" in part
        or part.endswith((" ", "."))
        or part.split(".", 1)[0].upper() in reserved_devices
        for part in path.parts
    ):
        raise VaultError("unsafe_snapshot_path")
    normalized = path.as_posix()
    if normalized == "SNAPSHOT_MANIFEST.json":
        raise VaultError("reserved_snapshot_path")
    if DENIED_NAMES.search(normalized):
        raise VaultError("restricted_snapshot_path")
    return normalized


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise VaultError("duplicate_json_key:" + key)
        result[key] = value
    return result


def _check_bytes(name: str, data: bytes) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise VaultError("snapshot_file_size_limit")
    if any(pattern.search(data) for pattern in SECRET_PATTERNS):
        raise VaultError("possible_credential_material_detected")


def _iter_source_files(root: Path):
    if root.is_symlink() or not root.is_dir():
        raise VaultError("source_root_must_be_real_directory")
    base = root.resolve()
    for current, directories, filenames in __import__("os").walk(base, topdown=True, followlinks=False):
        current_path = Path(current)
        retained = []
        for dirname in sorted(directories):
            child = current_path / dirname
            if dirname in EXCLUDED_DIRS:
                continue
            if child.is_symlink():
                raise VaultError("symlink_directory_not_allowed")
            retained.append(dirname)
        directories[:] = retained
        for filename in sorted(filenames):
            path = current_path / filename
            if path.is_symlink():
                raise VaultError("symlink_file_not_allowed")
            if not path.is_file():
                continue
            relative = path.relative_to(base).as_posix()
            safe = _safe_name(relative)
            yield safe, path


def build_snapshot(
    source_root: str | Path,
    output_dir: str | Path,
    *,
    snapshot_id: str,
    data_classification: str = "synthetic",
) -> dict:
    """Create a bounded public/synthetic snapshot without overwriting."""
    if not isinstance(snapshot_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", snapshot_id):
        raise VaultError("snapshot_id_invalid")
    if not isinstance(data_classification, str) or data_classification not in DATA_CLASSIFICATIONS:
        raise VaultError("snapshot_data_classification_invalid")
    root = Path(source_root)
    output = Path(output_dir)
    if output.exists() or output.is_symlink():
        raise FileExistsError("output_directory_must_not_exist")
    if root.resolve() == output.resolve() or root.resolve() in output.resolve().parents:
        raise VaultError("output_must_not_be_inside_source")

    # Preflight file count and declared sizes before creating output or reading bytes.
    sources = []
    total = 0
    for name, path in _iter_source_files(root):
        try:
            info = path.stat(follow_symlinks=False)
        except OSError as exc:
            raise VaultError("snapshot_source_stat_failed") from exc
        if not stat.S_ISREG(info.st_mode):
            raise VaultError("snapshot_source_not_regular_file")
        if info.st_size > MAX_FILE_BYTES:
            raise VaultError("snapshot_file_size_limit")
        total += info.st_size
        if total > MAX_TOTAL_BYTES:
            raise VaultError("snapshot_total_size_limit")
        sources.append((name, path, info))
        if len(sources) > MAX_FILES:
            raise VaultError("snapshot_file_count_limit")
    if not sources:
        raise VaultError("empty_snapshot_not_allowed")

    output.mkdir(parents=True, exist_ok=False)
    entries = []
    archive_path = output / (snapshot_id + ".zip")
    temporary_archive = output / (snapshot_id + ".zip.tmp")
    try:
        with ZipFile(temporary_archive, "x", compression=ZIP_DEFLATED, compresslevel=9) as archive:
            for name, path, expected_info in sources:
                # Refuse symlink-following and bind the read to the preflight inode.
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    descriptor = os.open(path, flags)
                except OSError as exc:
                    raise VaultError("snapshot_source_changed_or_symlinked") from exc
                with os.fdopen(descriptor, "rb") as stream:
                    opened_info = os.fstat(stream.fileno())
                    identity = (opened_info.st_dev, opened_info.st_ino, opened_info.st_size, opened_info.st_mtime_ns)
                    expected_identity = (expected_info.st_dev, expected_info.st_ino, expected_info.st_size, expected_info.st_mtime_ns)
                    if not stat.S_ISREG(opened_info.st_mode) or identity != expected_identity:
                        raise VaultError("snapshot_source_changed_during_pack")
                    data = stream.read(MAX_FILE_BYTES + 1)
                    if len(data) > MAX_FILE_BYTES or stream.read(1):
                        raise VaultError("snapshot_file_size_limit")
                    after_info = os.fstat(stream.fileno())
                    after_identity = (after_info.st_dev, after_info.st_ino, after_info.st_size, after_info.st_mtime_ns)
                    if after_identity != expected_identity:
                        raise VaultError("snapshot_source_changed_during_pack")
                if len(data) != expected_info.st_size:
                    raise VaultError("snapshot_source_changed_during_pack")
                _check_bytes(name, data)
                info = ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(info, data)
                entries.append({"path": name, "bytes": len(data), "sha256": _digest(data)})

            manifest = {
                "schema_version": "1.0",
                "snapshot_id": snapshot_id,
                "data_classification": data_classification,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "file_count": len(entries),
                "total_bytes": sum(item["bytes"] for item in entries),
                "files": sorted(entries, key=lambda item: item["path"]),
            }
            manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
            info = ZipInfo("SNAPSHOT_MANIFEST.json", date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            archive.writestr(info, manifest_bytes)

        temporary_archive.replace(archive_path)
        if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise VaultError("snapshot_archive_size_limit")
        archive_digest = _hash_file(archive_path)
        sidecar = {
            "schema_version": "1.0",
            "snapshot_id": snapshot_id,
            "data_classification": data_classification,
            "archive": archive_path.name,
            "archive_sha256": archive_digest,
            "manifest_sha256": _digest(manifest_bytes),
            "file_count": len(entries),
            "total_bytes": manifest["total_bytes"],
        }
        sidecar_path = output / (snapshot_id + ".manifest.json")
        sidecar_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {"archive_path": str(archive_path), "manifest_path": str(sidecar_path), **sidecar}
    except Exception:
        temporary_archive.unlink(missing_ok=True)
        archive_path.unlink(missing_ok=True)
        try:
            output.rmdir()
        except OSError:
            pass
        raise


def verify_snapshot(archive_path: str | Path, sidecar_path: str | Path) -> dict:
    """Verify archive metadata and contents within strict memory/size bounds."""
    archive = Path(archive_path)
    sidecar_file = Path(sidecar_path)
    try:
        if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > MAX_ARCHIVE_BYTES:
            raise VaultError("snapshot_archive_size_or_type_invalid")
        if sidecar_file.is_symlink() or not sidecar_file.is_file() or sidecar_file.stat().st_size > MAX_MANIFEST_BYTES:
            raise VaultError("snapshot_sidecar_size_or_type_invalid")
        sidecar = json.loads(sidecar_file.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VaultError("snapshot_metadata_unreadable") from exc
    if not isinstance(sidecar, dict) or sidecar.get("schema_version") != "1.0":
        raise VaultError("snapshot_sidecar_schema_invalid")
    if sidecar.get("archive") != archive.name:
        raise VaultError("snapshot_archive_name_mismatch")
    if not isinstance(sidecar.get("archive_sha256"), str) or not DIGEST_RE.fullmatch(sidecar["archive_sha256"]):
        raise VaultError("snapshot_archive_digest_invalid")
    if _hash_file(archive) != sidecar["archive_sha256"]:
        raise VaultError("archive_digest_mismatch")

    with ZipFile(archive, "r") as zf:
        infos = zf.infolist()
        names = [info.filename for info in infos]
        if len(names) > MAX_FILES + 1 or len(names) != len(set(names)):
            raise VaultError("snapshot_archive_inventory_invalid")
        info_by_name = {}
        for info in infos:
            name = info.filename
            if name == "SNAPSHOT_MANIFEST.json":
                if info.file_size > MAX_MANIFEST_BYTES:
                    raise VaultError("snapshot_manifest_size_limit")
            else:
                _safe_name(name)
                if info.is_dir():
                    raise VaultError("snapshot_directory_entry_not_allowed")
            file_type = stat.S_IFMT(info.external_attr >> 16)
            if file_type not in (0, stat.S_IFREG):
                raise VaultError("snapshot_non_regular_entry_not_allowed")
            info_by_name[name] = info
        manifest_info = info_by_name.get("SNAPSHOT_MANIFEST.json")
        if manifest_info is None:
            raise VaultError("embedded_manifest_missing")
        manifest_bytes = _read_zip_entry(zf, manifest_info, MAX_MANIFEST_BYTES)
        if not isinstance(sidecar.get("manifest_sha256"), str) or not DIGEST_RE.fullmatch(sidecar["manifest_sha256"]):
            raise VaultError("snapshot_manifest_digest_invalid")
        if _digest(manifest_bytes) != sidecar["manifest_sha256"]:
            raise VaultError("manifest_digest_mismatch")
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise VaultError("snapshot_manifest_unreadable") from exc
        if not isinstance(manifest, dict) or manifest.get("schema_version") != "1.0":
            raise VaultError("snapshot_manifest_schema_invalid")
        sidecar_classification = sidecar.get("data_classification")
        manifest_classification = manifest.get("data_classification")
        if (
            not isinstance(sidecar_classification, str)
            or sidecar_classification not in DATA_CLASSIFICATIONS
            or manifest_classification != sidecar_classification
        ):
            raise VaultError("snapshot_data_classification_mismatch")
        if manifest.get("snapshot_id") != sidecar.get("snapshot_id"):
            raise VaultError("snapshot_id_mismatch")
        records = manifest.get("files")
        if not isinstance(records, list) or not 1 <= len(records) <= MAX_FILES:
            raise VaultError("snapshot_manifest_inventory_invalid")
        if manifest.get("file_count") != len(records) or sidecar.get("file_count") != len(records):
            raise VaultError("snapshot_file_count_mismatch")
        expected = {}
        total = 0
        for record in records:
            if not isinstance(record, dict) or not isinstance(record.get("path"), str):
                raise VaultError("snapshot_manifest_record_invalid")
            name = _safe_name(record["path"])
            size = record.get("bytes")
            digest = record.get("sha256")
            if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_FILE_BYTES:
                raise VaultError("snapshot_manifest_file_size_invalid")
            if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                raise VaultError("snapshot_manifest_file_digest_invalid")
            if name in expected:
                raise VaultError("duplicate_manifest_paths")
            expected[name] = {"bytes": size, "sha256": digest}
            total += size
            if total > MAX_TOTAL_BYTES:
                raise VaultError("snapshot_total_size_limit")
        if total != manifest.get("total_bytes") or total != sidecar.get("total_bytes"):
            raise VaultError("snapshot_total_size_mismatch")
        archive_files = set(info_by_name) - {"SNAPSHOT_MANIFEST.json"}
        if archive_files != set(expected):
            raise VaultError("archive_inventory_mismatch")
        verified = []
        for name, record in expected.items():
            data = _read_zip_entry(zf, info_by_name[name], MAX_FILE_BYTES)
            _check_bytes(name, data)
            if len(data) != record["bytes"] or _digest(data) != record["sha256"]:
                raise VaultError("snapshot_file_digest_mismatch:" + name)
            verified.append(name)
    return {"verified": True, "snapshot_id": manifest["snapshot_id"], "file_count": len(verified), "archive_sha256": sidecar["archive_sha256"]}


def restore_snapshot(archive_path: str | Path, sidecar_path: str | Path, destination: str | Path) -> dict:
    """Restore to a new empty destination only after full verification."""
    verification = verify_snapshot(archive_path, sidecar_path)
    archive_file = Path(archive_path)
    target = Path(destination)
    if target.exists() or target.is_symlink():
        raise FileExistsError("restore_destination_must_not_exist")
    try:
        # Hash and extract through the same open file handle. This prevents an archive
        # path swap between verification and extraction from bypassing the digest check.
        with archive_file.open("rb") as stream:
            digest = sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            if digest.hexdigest() != verification["archive_sha256"]:
                raise VaultError("archive_digest_mismatch_during_restore")
            stream.seek(0)
            with ZipFile(stream, "r") as zf:
                target.mkdir(parents=True, exist_ok=False)
                for name in zf.namelist():
                    if name == "SNAPSHOT_MANIFEST.json":
                        continue
                    safe = _safe_name(name)
                    destination_file = target.joinpath(*PurePosixPath(safe).parts)
                    destination_file.parent.mkdir(parents=True, exist_ok=True)
                    if destination_file.exists() or destination_file.is_symlink():
                        raise VaultError("restore_path_collision")
                    destination_file.write_bytes(zf.read(name))
    except Exception:
        # Do not recursively remove partially restored data automatically.
        raise
    return {"restored": True, "destination": str(target), **verification}
