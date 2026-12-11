import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from storage_optimiser import cli
from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.scanner import StorageScanner


class VerifyGroupCliTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = smoke_config(self.root)
        self.db = Path(self.config["database_path"])
        self.config_path = self.root / "config.json"
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")
        self.data = b"synthetic"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.files = [self.root / "files" / name for name in ("one.bin", "two.bin")]

    def scan(self) -> int:
        self.files[0].parent.mkdir()
        for path in self.files:
            path.write_bytes(self.data)
        cache = StorageCache(self.db)
        try:
            return StorageScanner(self.config, cache).scan("test")["scan_id"]
        finally:
            cache.close()

    def verify(self, scan_id: int) -> tuple[int, str]:
        argv = [
            "cli", "--config", str(self.config_path), "verify-group",
            "--scan-id", str(scan_id), "--full-hash", self.digest.upper(), "--size", str(len(self.data)),
        ]
        output = StringIO()
        code = 0
        with patch("sys.argv", argv), redirect_stdout(output), redirect_stderr(output):
            try:
                cli.main()
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue()

    def test_verifies_only_current_matches_without_modifying_the_cache(self) -> None:
        scan_id = self.scan()
        before = self.db.read_bytes()
        code, output = self.verify(scan_id)
        self.assertEqual(code, 0, output)
        self.assertIn("2 physical files", output)
        for path in self.files:
            self.assertIn(path.name, output)
            self.assertEqual(path.read_bytes(), self.data)
        self.files[1].write_bytes(b"x" * len(self.data))
        code, output = self.verify(scan_id)
        self.assertEqual(code, 1, output)
        self.assertIn("Unverified", output)
        self.assertEqual(self.db.read_bytes(), before)

    def test_unknown_scan_fails_closed(self) -> None:
        code, output = self.verify(self.scan() + 1)
        self.assertNotEqual(code, 0, output)

    def test_missing_database_is_not_created(self) -> None:
        code, output = self.verify(1)
        self.assertNotEqual(code, 0, output)
        self.assertFalse(self.db.parent.exists())

    def test_existing_unrelated_database_is_not_initialised(self) -> None:
        self.db.parent.mkdir()
        connection = sqlite3.connect(self.db)
        try:
            connection.execute("CREATE TABLE unrelated(value TEXT)")
        finally:
            connection.close()
        before = self.db.read_bytes()
        code, output = self.verify(1)
        self.assertNotEqual(code, 0, output)
        self.assertEqual(self.db.read_bytes(), before)
