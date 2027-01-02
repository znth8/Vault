from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE_FIXTURE = ROOT / "examples" / "sample-vault-source"
SNAPSHOT_ID = "open-vault-operational-20270102"


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    return digest_bytes(path.read_bytes())


def run_cli(*args: str, expected_code: int = 0) -> tuple[dict | None, subprocess.CompletedProcess[str]]:
    completed = subprocess.run(
        [sys.executable, "-m", "vault_research", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != expected_code:
        raise AssertionError(
            f"Vault CLI exit mismatch: expected={expected_code} actual={completed.returncode}; "
            f"stdout={completed.stdout[-2000:]} stderr={completed.stderr[-2000:]}"
        )
    payload = None
    if expected_code == 0:
        payload = json.loads(completed.stdout)
    return payload, completed


def inventory(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        result[path.relative_to(root).as_posix()] = digest_file(path)
    return result


def main() -> None:
    if not SOURCE_FIXTURE.is_dir():
        raise AssertionError("synthetic Vault fixture is missing")
    with tempfile.TemporaryDirectory(prefix="open-vault-acceptance-") as temp:
        base = Path(temp)
        source = base / "source"
        shutil.copytree(SOURCE_FIXTURE, source)
        package_dir = base / "package"
        restore_dir = base / "restored"

        packed, _ = run_cli(
            "pack",
            str(source),
            "--output",
            str(package_dir),
            "--snapshot-id",
            SNAPSHOT_ID,
            "--data-classification",
            "synthetic",
        )
        archive = Path(packed["archive_path"])
        sidecar = Path(packed["manifest_path"])
        assert archive.is_file() and archive.stat().st_size > 0
        assert sidecar.is_file() and sidecar.stat().st_size > 0
        archive_sha256 = digest_file(archive)
        sidecar_sha256 = digest_file(sidecar)
        assert archive_sha256 == packed["archive_sha256"]

        verified, _ = run_cli("verify", str(archive), str(sidecar))
        assert verified["verified"] is True
        assert verified["snapshot_id"] == SNAPSHOT_ID
        assert verified["file_count"] == packed["file_count"]

        restored, _ = run_cli(
            "restore",
            str(archive),
            str(sidecar),
            "--destination",
            str(restore_dir),
        )
        assert restored["restored"] is True
        assert restored["archive_sha256"] == archive_sha256

        source_inventory = inventory(source)
        restored_inventory = inventory(restore_dir)
        assert source_inventory == restored_inventory
        assert len(source_inventory) == packed["file_count"]
        for relative_path in source_inventory:
            assert digest_file(source / relative_path) == digest_file(restore_dir / relative_path)

        # A pre-existing restore destination must be refused and left byte-identical.
        occupied = base / "occupied-destination"
        occupied.mkdir()
        sentinel = occupied / "owner-data.txt"
        sentinel.write_text("must-not-be-overwritten\n", encoding="utf-8")
        _, refusal = run_cli(
            "restore",
            str(archive),
            str(sidecar),
            "--destination",
            str(occupied),
            expected_code=2,
        )
        assert sentinel.read_text(encoding="utf-8") == "must-not-be-overwritten\n"
        assert list(occupied.iterdir()) == [sentinel]
        assert "restore_destination_must_not_exist" in refusal.stderr

        # Corrupt a byte-for-byte copy while preserving the original expected archive digest.
        tampered_archive = base / "tampered.zip"
        tampered_archive.write_bytes(archive.read_bytes() + b"tamper")
        tampered_sidecar_data = json.loads(sidecar.read_text(encoding="utf-8"))
        tampered_sidecar_data["archive"] = tampered_archive.name
        tampered_sidecar = base / "tampered.manifest.json"
        tampered_sidecar.write_text(
            json.dumps(tampered_sidecar_data, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        _, tamper_refusal = run_cli(
            "verify",
            str(tampered_archive),
            str(tampered_sidecar),
            expected_code=2,
        )
        assert "archive_digest_mismatch" in tamper_refusal.stderr

        evidence_dir = ROOT / "dist" / "open-vault-operational-acceptance"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        artifact_archive = evidence_dir / "snapshot.zip"
        artifact_sidecar = evidence_dir / "snapshot.manifest.json"
        shutil.copy2(archive, artifact_archive)
        shutil.copy2(sidecar, artifact_sidecar)

        evidence = {
            "schema_version": 1,
            "evidence_type": "open-vault-snapshot-operational-acceptance",
            "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
            "run_id": int(os.environ.get("GITHUB_RUN_ID", "0")),
            "run_attempt": int(os.environ.get("GITHUB_RUN_ATTEMPT", "1")),
            "snapshot_id": SNAPSHOT_ID,
            "data_classification": "synthetic",
            "pack_status": "completed",
            "verify_status": "verified",
            "restore_status": "restored",
            "file_count": len(source_inventory),
            "source_inventory": source_inventory,
            "restored_inventory": restored_inventory,
            "archive_sha256": archive_sha256,
            "sidecar_sha256": sidecar_sha256,
            "restored_file_hashes_match": True,
            "existing_destination_overwrite": "rejected_and_sentinel_preserved",
            "tampered_archive": "rejected_by_archive_digest",
            "external_intake_enabled": False,
            "dispatch_enabled": False,
            "external_services_used": False,
            "paid_services_used": False,
        }
        evidence_path = evidence_dir / "execution-evidence.json"
        evidence_path.write_text(
            json.dumps(evidence, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

        file_entries = []
        for path in (artifact_archive, artifact_sidecar, evidence_path):
            data = path.read_bytes()
            file_entries.append({
                "path": path.name,
                "size_bytes": len(data),
                "sha256": digest_bytes(data),
            })
        manifest = {
            "schema_version": 1,
            "artifact_type": "vault-synthetic-snapshot-acceptance",
            "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "run_id": int(os.environ.get("GITHUB_RUN_ID", "0")),
            "files": file_entries,
        }
        manifest_path = evidence_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        readback = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in readback["files"]:
            data = (evidence_dir / entry["path"]).read_bytes()
            assert len(data) == entry["size_bytes"]
            assert digest_bytes(data) == entry["sha256"]

        print(json.dumps({
            "acceptance": "PASS",
            "snapshot_id": SNAPSHOT_ID,
            "file_count": len(source_inventory),
            "archive_sha256": archive_sha256,
            "sidecar_sha256": sidecar_sha256,
            "restored_file_hashes_match": True,
            "overwrite_refusal": "PASS",
            "tamper_rejection": "PASS",
            "evidence_manifest_readback": "PASS",
            "dispatch_enabled": False,
        }, sort_keys=True))


if __name__ == "__main__":
    main()
