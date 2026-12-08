import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from storage_optimiser.cache import StorageCache
from storage_optimiser.recovery import RecoveryAction, assess_recovery, reconcile_orphaned_scan
from storage_optimiser.scan_control import scan_status, write_json


class RecoveryTests(unittest.TestCase):
    def test_dead_worker_scan_becomes_interrupted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            cache = StorageCache(root / "cache.sqlite3")
            try:
                scan_id = cache.start_scan("full", [str(root)], source_state={"roots": []})
                changed = reconcile_orphaned_scan(cache, scan_id, worker_running=False)
                row = cache.scan_row(scan_id)
            finally:
                cache.close()

        self.assertTrue(changed)
        self.assertEqual(row["status"], "interrupted")
        self.assertIsNotNone(row["completed_at"])

    def test_compatible_interrupted_scan_offers_resume(self) -> None:
        source_state = {"roots": [{"path": "X:\\data", "exists": True, "identity": "same"}]}
        with tempfile.TemporaryDirectory() as temp_dir:
            cache = StorageCache(Path(temp_dir) / "cache.sqlite3")
            try:
                scan_id = cache.start_scan("full", ["X:\\data"], source_state=source_state)
                cache.mark_scan_status(scan_id, "interrupted", "worker ended")
                with patch("storage_optimiser.recovery.snapshot_roots", return_value=source_state):
                    plan = assess_recovery(cache, "full", ["X:\\data"])
            finally:
                cache.close()

        self.assertEqual(plan.action, RecoveryAction.RESUME)
        self.assertEqual(plan.scan_id, scan_id)

    def test_changed_source_marks_old_scan_stale_and_restarts_validation(self) -> None:
        old_state = {"roots": [{"path": "X:\\data", "exists": True, "identity": "old"}]}
        new_state = {"roots": [{"path": "X:\\data", "exists": True, "identity": "new"}]}
        with tempfile.TemporaryDirectory() as temp_dir:
            cache = StorageCache(Path(temp_dir) / "cache.sqlite3")
            try:
                scan_id = cache.start_scan("full", ["X:\\data"], source_state=old_state)
                cache.mark_scan_status(scan_id, "interrupted", "worker ended")
                with patch("storage_optimiser.recovery.snapshot_roots", return_value=new_state):
                    plan = assess_recovery(cache, "full", ["X:\\data"])
                row = cache.scan_row(scan_id)
            finally:
                cache.close()

        self.assertEqual(plan.action, RecoveryAction.RESTART_VALIDATE)
        self.assertEqual(row["status"], "stale")
        self.assertIn("source changed", row["recovery_note"].casefold())

    def test_status_reconciles_crash_or_restart_to_interrupted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = {
                "database_path": str(root / "cache.sqlite3"),
                "scan_control_path": str(root / "control.json"),
                "progress_path": str(root / "progress.json"),
                "progress_stall_seconds": 30,
            }
            cache = StorageCache(config["database_path"])
            try:
                scan_id = cache.start_scan("full", [str(root)], source_state={"roots": []})
            finally:
                cache.close()
            write_json(config["scan_control_path"], {"status": "running", "pid": 999999})
            write_json(
                config["progress_path"],
                {"scan_id": scan_id, "mode": "full", "phase": "indexing"},
            )
            with patch("storage_optimiser.scan_control.is_pid_running", return_value=False):
                status = scan_status(config)
            cache = StorageCache(config["database_path"])
            try:
                row = cache.scan_row(scan_id)
            finally:
                cache.close()

        self.assertEqual(status["status"], "interrupted")
        self.assertEqual(row["status"], "interrupted")


if __name__ == "__main__":
    unittest.main()
