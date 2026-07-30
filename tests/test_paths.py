import tempfile
import unittest
from pathlib import Path

from core.platform.paths import confined_path


class PathSecurityTests(unittest.TestCase):
    def test_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(root / "allowed.txt", confined_path(root, "allowed.txt"))
            with self.assertRaises(ValueError):
                confined_path(root, "../outside.txt")
