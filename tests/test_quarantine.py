import tempfile
import unittest
from pathlib import Path

from quarantine.quarantine_manager import QuarantineManager


class QuarantineTests(unittest.TestCase):
    def test_quarantine_and_verified_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "scope" / "sample.bin"
            source.parent.mkdir()
            source.write_bytes(b"harmless fixture")
            manager = QuarantineManager(root / "quarantine", root / "scope")
            item = manager.quarantine(source, reason="unit test", detection_source="fixture")
            self.assertFalse(source.exists())
            self.assertEqual("quarantined", manager.get(item["item_id"])["status"])
            restored = manager.restore(item["item_id"], "restored/sample.bin")
            self.assertEqual("restored", restored["status"])
            self.assertEqual(b"harmless fixture", (root / "scope" / "restored" / "sample.bin").read_bytes())

    def test_restore_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "scope" / "sample.bin"
            source.parent.mkdir()
            source.write_bytes(b"fixture")
            manager = QuarantineManager(root / "quarantine", root / "scope")
            item = manager.quarantine(source, reason="unit test", detection_source="fixture")
            with self.assertRaises(ValueError):
                manager.restore(item["item_id"], "../escaped.bin")
