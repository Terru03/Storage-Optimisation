import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from storage_optimiser import scanner
from storage_optimiser.cache import StorageCache
from storage_optimiser.preflight import snapshot_roots
from storage_optimiser.recovery import RecoveryAction, assess_recovery, scan_freshness
from storage_optimiser.verification import verify_duplicate_group
from test_scanner_results import scanner_config


class SourceFreshnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.config = scanner_config(base)
        self.data = base / "files"
        self.drive = base / "removable"
        self.disconnected = base / "disconnected"
        self.data.mkdir()
        self.drive.mkdir()
        self.roots = [str(self.data), str(self.drive)]
        self.body = b"matching synthetic files"
        self.digest = hashlib.sha256(self.body).hexdigest()
        for name in ("a.bin", "b.bin"):
            (self.data / name).write_bytes(self.body)
        self.cache = StorageCache(base / "app" / "cache.sqlite3")
        self.addCleanup(self.cache.close)

    def scan(self, **kwargs):
        return scanner.StorageScanner(self.config, self.cache).scan("test", roots=self.roots, **kwargs)

    def verify(self, scan_id):
        return verify_duplicate_group(self.cache, scan_id, self.digest, len(self.body))

    def test_drive_replaced_before_scan_finished_must_not_look_current(self):
        # The replacement remains mounted. The end and current snapshots agree.
        def swap_drive():
            self.drive.rename(self.disconnected)
            self.drive.mkdir()

        with patch.object(self.cache, "optimize", side_effect=swap_drive):
            scan_id = self.scan()["scan_id"]
        self.assertEqual(self.cache.scan_row(scan_id)["status"], "complete_with_errors")
        self.assertEqual(self.cache.latest_error(scan_id)["error_type"], "SourceChangedDuringScan")
        self.assertEqual(self.cache.scan_row(scan_id)["files_skipped"], 0)
        self.assertEqual(scan_freshness(self.cache.scan_row(scan_id))[0], "stale")
        with patch("storage_optimiser.verification.full_hash_file") as read:
            self.assertFalse(self.verify(scan_id)["verified"])
            read.assert_not_called()
        self.assertEqual(self.scan()["cache_hits"], 0)

    def test_root_lost_while_verifying_other_files_returns_no_verified_paths(self):
        scan_id = self.scan()["scan_id"]
        self.assertTrue(self.verify(scan_id)["verified"])

        def disconnect_after_read(*args, **kwargs):
            digest = scanner.full_hash_file(*args, **kwargs)
            if self.drive.exists():
                self.drive.rename(self.disconnected)
            return digest

        with patch("storage_optimiser.verification.full_hash_file", side_effect=disconnect_after_read):
            result = self.verify(scan_id)
        self.assertFalse(result["verified"])
        self.assertEqual(result["paths"], [])
        self.assertIn("root", result["reason"])

    def test_matching_unavailable_snapshots_cannot_resume_or_verify(self):
        for condition in ("missing", "inaccessible"):
            with self.subTest(condition=condition):
                state = snapshot_roots(self.roots)
                state["roots"][1]["accessible"] = False
                if condition == "missing":
                    state["roots"][1].update(exists=False, identity="missing")
                scan_id = self.cache.start_scan("test", self.roots, source_state=state)
                self.cache.finish_scan(scan_id, {}, "complete_with_errors", source_state=state)
                with patch("storage_optimiser.recovery.snapshot_roots", return_value=state):
                    self.assertEqual(scan_freshness(self.cache.scan_row(scan_id))[0], "stale")
                    plan = assess_recovery(self.cache, "test", self.roots)
                self.assertEqual(plan.action, RecoveryAction.RESTART_VALIDATE)
                self.assertTrue(plan.source_changed)

    def test_interrupted_with_different_end_snapshot_bypasses_cached_hashes(self):
        first = self.scan()
        self.drive.rename(self.disconnected)
        self.cache.finish_scan(first["scan_id"], first, "cancelled", source_state=snapshot_roots(self.roots))
        self.disconnected.rename(self.drive)
        # The original drive is back. Work saved while it was gone is suspect.
        result = self.scan()
        self.assertEqual(result["cache_hits"], 0)
        self.assertEqual(result["files_hashed"], 4)
        self.assertEqual(self.cache.scan_row(first["scan_id"])["status"], "stale")
        self.assertTrue(self.verify(result["scan_id"])["verified"])

    def test_malformed_snapshot_is_never_current_and_does_not_raise(self):
        scan = self.cache.scan_row(self.scan()["scan_id"])
        for field, raw in (
            ("source_state_start", '{"roots":[{},{}]}'),
            ("source_state_end", '{"roots":[null,null]}'),
            ("source_state_end", "invalid-json"),
            ("source_state_end", "{}"),
            ("root_paths", "42"),
            ("root_paths", json.dumps([self.roots[0], None])),
        ):
            with self.subTest(field=field, raw=raw):
                self.assertNotEqual(scan_freshness({**scan, field: raw})[0], "current_at_check")

    def test_reconnecting_a_drive_does_not_clear_an_invalidated_scan(self):
        scan_id = self.scan()["scan_id"]
        self.cache.mark_scan_status(scan_id, "interrupted")
        self.drive.rename(self.disconnected)
        self.assertTrue(assess_recovery(self.cache, "test", self.roots).source_changed)
        self.disconnected.rename(self.drive)
        self.assertEqual(scan_freshness(self.cache.scan_row(scan_id))[0], "stale")
        self.assertEqual(self.scan()["cache_hits"], 0)


if __name__ == "__main__":
    unittest.main()
