import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from storage_optimiser import cli, scan_control
from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.preflight import run_preflight, snapshot_roots
from storage_optimiser.recovery import RecoveryAction, assess_recovery
from storage_optimiser.scanner import StorageScanner


class ScanStateSafetyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = smoke_config(self.root)
        self.files = self.root / "files"
        self.files.mkdir()
        self.roots = self.config["test_paths"]
        self.db = Path(self.config["database_path"])
        self.control = Path(self.config["scan_control_path"])
        self.progress = Path(self.config["progress_path"])

    def test_unrelated_files_are_preserved_by_all_scan_entry_points(self):
        for key in ("progress_path", "scan_control_path"):
            with self.subTest(key=key):
                path = self.files / f"{key}.json"
                content = b'{"private": "personal test data"}'
                path.write_bytes(content)
                config = {**self.config, key: str(path)}
                self.assertTrue(run_preflight("test", self.roots, config).blocked)
                with patch.object(scan_control, "launch_detached") as launch:
                    result = scan_control.start_background_scan("test", self.roots, config)
                    launch.assert_not_called()
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(scan_control.scan_status(config)["status"], "blocked")
                self.assertEqual(scan_control.request_stop(config)["status"], "blocked")
                scan_control.mark_scan_done(config, "failed")
                with closing(StorageCache(self.db)) as cache:
                    with self.assertRaises(ValueError):
                        StorageScanner(config, cache).scan("test")
                    self.assertEqual(cache.scans(), [])
                self.assertEqual(path.read_bytes(), content)

    def test_preflight_blocks_shared_state_and_database_paths_before_creation(self):
        for key, dest in (
            ("progress_path", self.control),
            ("scan_control_path", self.db),
            ("stop_request_path", self.progress),
            ("progress_path", str(self.db) + "-wal"),
        ):
            with self.subTest(key=key, dest=dest):
                config = {**self.config, key: str(dest)}
                self.assertTrue(run_preflight("test", self.roots, config).blocked)
                with patch.object(cli, "load_config", return_value=config), patch(
                    "sys.argv", ["cli", "scan", "--mode", "test"]
                ), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    cli.main()
                self.assertEqual(error.exception.code, 2)
                self.assertFalse(self.db.exists())
                self.assertFalse(Path(dest).exists())

    def test_unrelated_database_is_never_initialised_or_migrated(self):
        self.db.parent.mkdir()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("CREATE TABLE photos (path TEXT PRIMARY KEY)")
        before = self.db.read_bytes()
        self.assertTrue(run_preflight("test", self.roots, self.config).blocked)
        self.assertEqual(scan_control.scan_status(self.config)["status"], "blocked")
        with self.assertRaises(ValueError):
            StorageCache(self.db)
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(list(self.db.parent.iterdir()), [self.db])

    def test_existing_companion_without_a_database_is_preserved(self):
        self.db.parent.mkdir()
        companion = Path(str(self.db) + "-wal")
        companion.write_bytes(b"unrelated")
        with self.assertRaises(ValueError):
            StorageCache(self.db)
        self.assertEqual(companion.read_bytes(), b"unrelated")
        self.assertFalse(self.db.exists())

    def test_cache_with_an_extra_hard_link_is_left_untouched(self):
        StorageCache(self.db).close()
        before = self.db.read_bytes()
        try:
            os.link(self.db, self.files / "other.db")
        except OSError as exc:
            self.skipTest(str(exc))
        with self.assertRaises(ValueError):
            StorageCache(self.db)
        self.assertEqual(self.db.read_bytes(), before)

    def test_unrelated_companion_beside_real_cache_is_preserved_before_any_open(self):
        StorageCache(self.db).close()
        before = self.db.read_bytes()
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                companion = Path(str(self.db) + suffix)
                content = b"private data" * 50
                companion.write_bytes(content)
                self.assertTrue(run_preflight("test", self.roots, self.config).blocked)
                for read_only in (True, False):
                    with self.assertRaises(ValueError):
                        StorageCache(self.db, read_only=read_only)
                self.assertEqual(companion.read_bytes(), content)
                self.assertEqual(self.db.read_bytes(), before)
                companion.unlink()

    def test_active_cache_allows_readers_before_and_after_wal_truncation(self):
        with closing(StorageCache(self.db)) as writer:
            scan_id = writer.start_scan("test", self.roots, source_state=snapshot_roots(self.roots))
            for truncate in (False, True):
                if truncate:
                    writer.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                with closing(StorageCache(self.db, read_only=True)) as reader:
                    self.assertEqual(reader.latest_running_scan_id(), scan_id)

    def test_recheck_after_initial_validation_preserves_changed_target(self):
        self.assertFalse(run_preflight("test", self.roots, self.config).blocked)
        self.progress.parent.mkdir()
        for data in (b"not JSON", b"[]", b"{}", b'{"status":"complete"}'):
            self.progress.write_bytes(data)
            self.assertFalse(scan_control.write_json(self.progress, {"phase": "scanning"}))
            self.assertEqual(self.progress.read_bytes(), data)
            self.assertEqual(list(self.progress.parent.glob("*.tmp")), [])

    def test_legacy_state_can_be_updated_but_cannot_be_swapped(self):
        self.progress.parent.mkdir()
        self.progress.write_text(json.dumps({
            "scan_id": 2, "mode": "test", "phase": "complete", "heartbeat_at": scan_control.now_text(),
            "files_scanned": 1,
        }), encoding="utf-8")
        self.control.write_text(json.dumps({
            "status": "complete", "updated_at": scan_control.now_text(), "message": "Scan complete.",
        }), encoding="utf-8")
        self.assertFalse(run_preflight("test", self.roots, self.config).blocked)
        self.assertTrue(scan_control.write_json(self.progress, {"phase": "indexing", "scan_id": 3}))
        self.assertTrue(scan_control.write_json(self.control, {"status": "running", "pid": 1234}))
        self.assertFalse(scan_control.write_json(self.control, {"phase": "indexing"}))
        self.assertFalse(scan_control.write_json(self.progress, {"status": "running", "pid": 1234}))

    def test_do_not_replace_hardlinked_state_even_when_recognised(self):
        self.assertTrue(scan_control.write_json(self.progress, {"phase": "indexing", "scan_id": 1}))
        try:
            os.link(self.progress, self.files / "linked.json")
        except OSError as exc:
            self.skipTest(str(exc))
        self.assertTrue(run_preflight("test", self.roots, self.config).blocked)
        self.assertFalse(scan_control.write_json(self.progress, {"phase": "complete"}))
        self.assertTrue(self.progress.samefile(self.files / "linked.json"))

    def test_dead_worker_before_first_heartbeat_uses_newer_scan(self):
        for keep_old_progress in (True, False):
            with self.subTest(keep_old_progress=keep_old_progress), closing(StorageCache(self.db)) as cache:
                (self.files / "file.txt").write_text("example", encoding="utf-8")
                previous = StorageScanner(self.config, cache).scan("test")
                if not keep_old_progress:
                    self.progress.unlink()
                self.assertTrue(scan_control.write_json(self.control, {"status": "running", "pid": 999999}))
                current = cache.start_scan("test", self.roots, source_state=snapshot_roots(self.roots))
                with patch.object(scan_control, "is_pid_running", return_value=False):
                    for _ in range(2):
                        status = scan_control.scan_status(self.config)
                        self.assertEqual(status["status"], "interrupted")
                        self.assertEqual(status["scan_id"], current)
                        self.assertEqual(status["files_scanned"], 0)
                self.assertEqual(cache.scan_row(previous["scan_id"])["status"], "complete")
                self.assertEqual(cache.scan_row(current)["status"], "interrupted")
                self.assertEqual(assess_recovery(cache, "test", self.roots).action, RecoveryAction.RESUME)
                StorageScanner(self.config, cache).scan("test", recovery="resume")

    def test_live_worker_before_first_heartbeat_is_left_alone(self):
        with closing(StorageCache(self.db)) as cache:
            StorageScanner(self.config, cache).scan("test")
            self.assertTrue(scan_control.write_json(self.control, {"status": "running", "pid": 999999}))
            current = cache.start_scan("test", self.roots, source_state=snapshot_roots(self.roots))
            with patch.object(scan_control, "is_pid_running", return_value=True):
                scan_control.scan_status(self.config)
            self.assertEqual(cache.scan_row(current)["status"], "running")


if __name__ == "__main__":
    unittest.main()
