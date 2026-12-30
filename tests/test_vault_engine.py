import json
import tempfile
from pathlib import Path
import unittest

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
            result = build_snapshot(source, base / "package", snapshot_id="test-snapshot")
            verified = verify_snapshot(result["archive_path"], result["manifest_path"])
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["file_count"], 2)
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

    def test_path_traversal_is_rejected(self):
        from vault_research.engine import _safe_name
        with self.assertRaises(VaultError):
            _safe_name("../outside.txt")


if __name__ == "__main__":
    unittest.main()
