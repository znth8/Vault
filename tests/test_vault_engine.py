import json
import os
import tempfile
from pathlib import Path
import unittest
from unittest import mock
import zipfile

from vault_research.engine import VaultError, build_snapshot, restore_snapshot, verify_snapshot


class VaultResearchTests(unittest.TestCase):
    def test_pack_verify_and_restore_round_trip(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("research notes\n", encoding="utf-8")
            nested = source / "data"
            nested.mkdir()
            (nested / "observations.json").write_text('{"n": 3}\n', encoding="utf-8")
            result = build_snapshot(source, base / "package", snapshot_id="test-snapshot", data_classification="synthetic")
            verified = verify_snapshot(result["archive_path"], result["manifest_path"])
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["file_count"], 2)
            self.assertEqual(result["data_classification"], "synthetic")
            with zipfile.ZipFile(result["archive_path"]) as archive:
                embedded = json.loads(archive.read("SNAPSHOT_MANIFEST.json"))
            sidecar = json.loads(Path(result["manifest_path"]).read_text())
            self.assertEqual(embedded["data_classification"], "synthetic")
            self.assertEqual(sidecar["data_classification"], "synthetic")
            restored = restore_snapshot(result["archive_path"], result["manifest_path"], base / "restored")
            self.assertTrue(restored["restored"])
            self.assertEqual((base / "restored" / "notes.txt").read_text(), "research notes\n")

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            source.mkdir()
            (source / "a.txt").write_text("x")
            output = Path(temp) / "existing"
            output.mkdir()
            with self.assertRaises(FileExistsError):
                build_snapshot(source, output, snapshot_id="x")

    def test_restricted_paths_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            source.mkdir()
            (source / ".env").write_text("TOKEN=placeholder")
            with self.assertRaises(VaultError):
                build_snapshot(source, Path(temp) / "package", snapshot_id="x")

    def test_suspicious_credential_content_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            source.mkdir()
            (source / "notes.txt").write_text("-----BEGIN PRIVATE KEY-----")
            with self.assertRaises(VaultError):
                build_snapshot(source, Path(temp) / "package", snapshot_id="x")

    def test_tampered_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("original")
            result = build_snapshot(source, base / "package", snapshot_id="snap")
            Path(result["archive_path"]).write_bytes(b"tampered")
            with self.assertRaises(VaultError):
                verify_snapshot(result["archive_path"], result["manifest_path"])

    def test_path_traversal_and_noncanonical_paths_are_rejected(self):
        from vault_research.engine import _safe_name
        for name in ("../outside.txt", "folder//file.txt", "folder/./file.txt"):
            with self.subTest(name=name), self.assertRaises(VaultError):
                _safe_name(name)

    def test_invalid_snapshot_classification_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("synthetic")
            with self.assertRaisesRegex(VaultError, "snapshot_data_classification_invalid"):
                build_snapshot(source, base / "package", snapshot_id="invalid-class", data_classification="private")
            self.assertFalse((base / "package").exists())

    def test_source_swapped_for_symlink_during_pack_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            item = source / "notes.txt"
            item.write_text("original")
            target = base / "outside.txt"
            target.write_text("outside")
            real_open = os.open

            def replace_then_open(path, flags, *args, **kwargs):
                if Path(path) == item and not item.is_symlink():
                    item.unlink()
                    item.symlink_to(target)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("vault_research.engine.os.open", side_effect=replace_then_open):
                with self.assertRaisesRegex(VaultError, "snapshot_source_changed_or_symlinked"):
                    build_snapshot(source, base / "package", snapshot_id="race-symlink")

    def test_oversized_source_is_rejected_before_output_creation(self):
        from vault_research.engine import MAX_FILE_BYTES
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            oversized = source / "oversized.bin"
            with oversized.open("wb") as stream:
                stream.truncate(MAX_FILE_BYTES + 1)
            output = base / "package"
            with self.assertRaisesRegex(VaultError, "snapshot_file_size_limit"):
                build_snapshot(source, output, snapshot_id="too-large")
            self.assertFalse(output.exists())

    def test_oversized_manifest_entry_is_rejected_before_payload_read(self):
        from hashlib import sha256
        from zipfile import ZIP_DEFLATED, ZipFile
        from vault_research.engine import MAX_FILE_BYTES
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            output = base / "malicious.zip"
            manifest = {
                "schema_version": "1.0",
                "snapshot_id": "malicious",
                "data_classification": "synthetic",
                "file_count": 1,
                "total_bytes": MAX_FILE_BYTES + 1,
                "files": [{
                    "path": "payload.bin",
                    "bytes": MAX_FILE_BYTES + 1,
                    "sha256": "0" * 64,
                }],
            }
            manifest_bytes = (json.dumps(manifest, sort_keys=True) + "\n").encode()
            with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
                archive.writestr("payload.bin", b"small placeholder")
                archive.writestr("SNAPSHOT_MANIFEST.json", manifest_bytes)
            sidecar = {
                "schema_version": "1.0",
                "snapshot_id": "malicious",
                "data_classification": "synthetic",
                "archive": output.name,
                "archive_sha256": sha256(output.read_bytes()).hexdigest(),
                "manifest_sha256": sha256(manifest_bytes).hexdigest(),
                "file_count": 1,
                "total_bytes": MAX_FILE_BYTES + 1,
            }
            sidecar_path = base / "malicious.manifest.json"
            sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
            with self.assertRaisesRegex(VaultError, "snapshot_manifest_file_size_invalid"):
                verify_snapshot(output, sidecar_path)

    def test_restore_rejects_tampered_archive_before_creating_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("trusted")
            result = build_snapshot(source, base / "package", snapshot_id="tamper")
            Path(result["archive_path"]).write_bytes(b"tampered")
            destination = base / "restored"
            with self.assertRaises(VaultError):
                restore_snapshot(result["archive_path"], result["manifest_path"], destination)
            self.assertFalse(destination.exists())

    def test_restore_never_overwrites_an_existing_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("trusted")
            result = build_snapshot(source, base / "package", snapshot_id="no-overwrite")
            destination = base / "existing"
            destination.mkdir()
            sentinel = destination / "keep.txt"
            sentinel.write_text("do not replace")
            with self.assertRaises(FileExistsError):
                restore_snapshot(result["archive_path"], result["manifest_path"], destination)
            self.assertEqual(sentinel.read_text(), "do not replace")

    def test_reserved_embedded_manifest_name_is_rejected_in_source(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "SNAPSHOT_MANIFEST.json").write_text("{}")
            output = base / "package"
            with self.assertRaisesRegex(VaultError, "reserved_snapshot_path"):
                build_snapshot(source, output, snapshot_id="reserved")
            self.assertFalse(output.exists())

    def test_windows_drive_and_alternate_stream_paths_are_rejected(self):
        from vault_research.engine import _safe_name
        for name in ("C:/Windows/system.ini", "notes.txt:secret", "CON.txt"):
            with self.subTest(name=name):
                with self.assertRaises(VaultError):
                    _safe_name(name)

    def test_restore_detects_archive_replaced_after_initial_verification(self):
        from vault_research.engine import verify_snapshot as real_verify
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("trusted")
            result = build_snapshot(source, base / "package", snapshot_id="swap-test")
            destination = base / "restored"

            def verify_then_replace(archive_path, sidecar_path):
                verification = real_verify(archive_path, sidecar_path)
                Path(archive_path).write_bytes(b"replaced after verification")
                return verification

            with mock.patch("vault_research.engine.verify_snapshot", side_effect=verify_then_replace):
                with self.assertRaisesRegex(VaultError, "archive_digest_mismatch_during_restore"):
                    restore_snapshot(result["archive_path"], result["manifest_path"], destination)
            self.assertFalse(destination.exists())

    def test_verifier_rejects_archive_path_traversal(self):
        from hashlib import sha256
        from zipfile import ZIP_DEFLATED, ZipFile
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            archive_path = base / "unsafe.zip"
            manifest_bytes = json.dumps({
                "schema_version": "1.0",
                "snapshot_id": "unsafe",
                "data_classification": "synthetic",
                "file_count": 1,
                "total_bytes": 4,
                "files": [{
                    "path": "safe.txt",
                    "bytes": 4,
                    "sha256": sha256(b"safe").hexdigest(),
                }],
            }, sort_keys=True).encode() + b"\n"
            with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
                archive.writestr("../outside.txt", b"evil")
                archive.writestr("SNAPSHOT_MANIFEST.json", manifest_bytes)
            sidecar_path = base / "unsafe.manifest.json"
            sidecar_path.write_text(json.dumps({
                "schema_version": "1.0",
                "snapshot_id": "unsafe",
                "data_classification": "synthetic",
                "archive": archive_path.name,
                "archive_sha256": sha256(archive_path.read_bytes()).hexdigest(),
                "manifest_sha256": sha256(manifest_bytes).hexdigest(),
                "file_count": 1,
                "total_bytes": 4,
            }), encoding="utf-8")
            with self.assertRaisesRegex(VaultError, "unsafe_snapshot_path"):
                verify_snapshot(archive_path, sidecar_path)

    def test_sidecar_and_embedded_classification_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("synthetic")
            result = build_snapshot(source, base / "package", snapshot_id="classification")
            sidecar = json.loads(Path(result["manifest_path"]).read_text())
            sidecar["data_classification"] = "public"
            Path(result["manifest_path"]).write_text(json.dumps(sidecar), encoding="utf-8")
            with self.assertRaisesRegex(VaultError, "snapshot_data_classification_mismatch"):
                verify_snapshot(result["archive_path"], result["manifest_path"])

    def test_duplicate_json_keys_in_sidecar_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("synthetic")
            result = build_snapshot(source, base / "package", snapshot_id="duplicate-sidecar")
            Path(result["manifest_path"]).write_text('{"schema_version":"1.0","schema_version":"1.0"}', encoding="utf-8")
            with self.assertRaisesRegex(VaultError, "duplicate_json_key"):
                verify_snapshot(result["archive_path"], result["manifest_path"])

    def test_duplicate_json_keys_in_embedded_manifest_are_rejected(self):
        from hashlib import sha256
        from zipfile import ZIP_DEFLATED, ZipFile
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            (source / "notes.txt").write_text("synthetic")
            result = build_snapshot(source, base / "package", snapshot_id="duplicate-embedded")
            archive_path = Path(result["archive_path"])
            sidecar_path = Path(result["manifest_path"])
            sidecar = json.loads(sidecar_path.read_text())
            with ZipFile(archive_path, "r") as original:
                payloads = {info.filename: original.read(info.filename) for info in original.infolist() if info.filename != "SNAPSHOT_MANIFEST.json"}
            duplicate_manifest = b'{"schema_version":"1.0","schema_version":"1.0","snapshot_id":"duplicate-embedded"}'
            rebuilt = base / "rebuilt.zip"
            with ZipFile(rebuilt, "w", compression=ZIP_DEFLATED) as archive:
                for name, payload in payloads.items():
                    archive.writestr(name, payload)
                archive.writestr("SNAPSHOT_MANIFEST.json", duplicate_manifest)
            archive_path.write_bytes(rebuilt.read_bytes())
            sidecar["archive_sha256"] = sha256(archive_path.read_bytes()).hexdigest()
            sidecar["manifest_sha256"] = sha256(duplicate_manifest).hexdigest()
            sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
            with self.assertRaisesRegex(VaultError, "duplicate_json_key"):
                verify_snapshot(archive_path, sidecar_path)


if __name__ == "__main__":
    unittest.main()
