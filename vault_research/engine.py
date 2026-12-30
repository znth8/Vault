"""Safe deterministic snapshot, verification, and restore primitives.

The toolkit is intentionally local/offline. It refuses symlinks, suspicious
credential material, path traversal, oversized snapshots, and overwrites.
"""
from __future__ import annotations

from hashlib import sha256
import json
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


class VaultError(ValueError):
    """Snapshot is unsafe, inconsistent, or invalid."""


def _digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def _safe_name(name: str) -> str:
    if not isinstance(name, str) or not name or "\\" in name or name.startswith("/"):
        raise VaultError("unsafe_snapshot_path")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise VaultError("unsafe_snapshot_path")
    normalized = path.as_posix()
    if DENIED_NAMES.search(normalized):
        raise VaultError("restricted_snapshot_path")
    return normalized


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


def build_snapshot(source_root: str | Path, output_dir: str | Path, *, snapshot_id: str) -> dict:
    """Create a compressed snapshot and sidecar manifest without overwriting."""
    if not isinstance(snapshot_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", snapshot_id):
        raise VaultError("snapshot_id_invalid")
    root = Path(source_root)
    output = Path(output_dir)
    if output.exists() or output.is_symlink():
        raise FileExistsError("output_directory_must_not_exist")
    if root.resolve() == output.resolve() or root.resolve() in output.resolve().parents:
        raise VaultError("output_must_not_be_inside_source")
    output.mkdir(parents=True, exist_ok=False)
    entries = []
    payloads = []
    total = 0
    for name, path in _iter_source_files(root):
        data = path.read_bytes()
        _check_bytes(name, data)
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise VaultError("snapshot_total_size_limit")
        entries.append({"path": name, "bytes": len(data), "sha256": _digest(data)})
        payloads.append((name, data))
        if len(entries) > MAX_FILES:
            raise VaultError("snapshot_file_count_limit")
    if not entries:
        raise VaultError("empty_snapshot_not_allowed")

    manifest = {
        "schema_version": "1.0",
        "snapshot_id": snapshot_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "file_count": len(entries),
        "total_bytes": total,
        "files": sorted(entries, key=lambda item: item["path"]),
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    archive_path = output / (snapshot_id + ".zip")
    with ZipFile(archive_path, "x", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in payloads:
            info = ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, data)
        info = ZipInfo("SNAPSHOT_MANIFEST.json", date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = ZIP_DEFLATED
        archive.writestr(info, manifest_bytes)
    archive_digest = _digest(archive_path.read_bytes())
    sidecar = {
        "schema_version": "1.0",
        "snapshot_id": snapshot_id,
        "archive": archive_path.name,
        "archive_sha256": archive_digest,
        "manifest_sha256": _digest(manifest_bytes),
        "file_count": len(entries),
        "total_bytes": total,
    }
    sidecar_path = output / (snapshot_id + ".manifest.json")
    sidecar_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"archive_path": str(archive_path), "manifest_path": str(sidecar_path), **sidecar}


def verify_snapshot(archive_path: str | Path, sidecar_path: str | Path) -> dict:
    """Verify archive digest, embedded manifest, safe paths and every file digest."""
    archive = Path(archive_path)
    sidecar_file = Path(sidecar_path)
    sidecar = json.loads(sidecar_file.read_text(encoding="utf-8"))
    archive_bytes = archive.read_bytes()
    if _digest(archive_bytes) != sidecar.get("archive_sha256"):
        raise VaultError("archive_digest_mismatch")
    with ZipFile(archive, "r") as zf:
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise VaultError("duplicate_archive_entries")
        for name in names:
            if name == "SNAPSHOT_MANIFEST.json":
                continue
            _safe_name(name)
        if "SNAPSHOT_MANIFEST.json" not in names:
            raise VaultError("embedded_manifest_missing")
        manifest_bytes = zf.read("SNAPSHOT_MANIFEST.json")
        if _digest(manifest_bytes) != sidecar.get("manifest_sha256"):
            raise VaultError("manifest_digest_mismatch")
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        expected = {item["path"]: item for item in manifest.get("files", [])}
        archive_files = set(names) - {"SNAPSHOT_MANIFEST.json"}
        if archive_files != set(expected):
            raise VaultError("archive_inventory_mismatch")
        verified = []
        for name, record in expected.items():
            data = zf.read(name)
            _check_bytes(name, data)
            if len(data) != record.get("bytes") or _digest(data) != record.get("sha256"):
                raise VaultError("snapshot_file_digest_mismatch:" + name)
            verified.append(name)
    return {"verified": True, "snapshot_id": manifest["snapshot_id"], "file_count": len(verified), "archive_sha256": sidecar["archive_sha256"]}


def restore_snapshot(archive_path: str | Path, sidecar_path: str | Path, destination: str | Path) -> dict:
    """Restore to a new empty destination only after full verification."""
    verification = verify_snapshot(archive_path, sidecar_path)
    target = Path(destination)
    if target.exists() or target.is_symlink():
        raise FileExistsError("restore_destination_must_not_exist")
    target.mkdir(parents=True, exist_ok=False)
    try:
        with ZipFile(archive_path, "r") as zf:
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
