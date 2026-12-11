import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from storage_optimiser import scanner
from storage_optimiser.cache import StorageCache
from storage_optimiser.recovery import RecoveryAction, assess_recovery
from storage_optimiser.verification import verify_duplicate_group
from test_scanner_results import scanner_config


class DuplicateIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.config = scanner_config(root)
        self.folder = root / "files" / "local"
        self.folder.mkdir(parents=True)
        self.first = self.folder / "a.bin"
        self.second = self.folder / "b.bin"
        self.body = bytes(range(256)) * 8
        self.digest = hashlib.sha256(self.body).hexdigest()
        for path in (self.first, self.second):
            path.write_bytes(self.body)
        self.cache = StorageCache(root / "app" / "cache.sqlite3")
        self.addCleanup(self.cache.close)

    def scan(self, **kwargs):
        return scanner.StorageScanner(self.config, self.cache).scan("test", **kwargs)

    def verify(self, scan_id):
        return verify_duplicate_group(self.cache, scan_id, self.digest, len(self.body))

    def test_changed_sample_size_refreshes_existing_and_new_files_together(self):
        original = self.scan()
        self.config["partial_hash_bytes"] = 128
        (self.folder / "c.bin").write_bytes(self.body)
        with patch("storage_optimiser.scanner.partial_hash_file", wraps=scanner.partial_hash_file) as sample:
            result = self.scan()
        self.assertEqual(sample.call_count, 3)
        self.assertEqual(result["files_hashed"], 4)  # Three samples, only the new file needs a full hash.
        self.assertEqual(self.cache.duplicate_group_rows(result["scan_id"])[0]["file_count"], 3)
        old = self.cache.file_rows(original["scan_id"])[0]
        updated = self.cache.file_rows(result["scan_id"])[0]
        self.assertEqual(old["partial_hash_bytes"], 64)
        self.assertEqual(updated["partial_hash_bytes"], 128)
        self.assertNotEqual(old["partial_hash"], updated["partial_hash"])
        self.assertEqual(self.scan()["files_hashed"], 0)

    def test_fresh_samples_overrule_conflicting_cached_full_hashes(self):
        self.scan()
        stamp = self.second.stat().st_mtime_ns
        self.second.write_bytes(b"x" * len(self.body))
        os.utime(self.second, ns=(stamp, stamp))
        # Simulate systems where the creation time stays constant after an in-place edit.
        self.cache.conn.execute(
            "UPDATE files SET file_identity=? WHERE path=?",
            (scanner.file_identity(self.second.stat()), str(self.second)),
        )
        self.cache.commit()
        self.config["partial_hash_bytes"] = 128
        result = self.scan()
        self.assertEqual(result["duplicate_groups"], 0)
        self.assertTrue(all(not row["full_hash"] for row in self.cache.file_rows(result["scan_id"])))
        self.assertEqual(self.scan()["duplicate_groups"], 0)

    def test_legacy_cache_and_explicit_restart_require_fresh_hashing(self):
        self.scan()
        self.cache.conn.execute("UPDATE files SET file_identity=NULL, partial_hash_bytes=NULL")
        self.cache.commit()
        self.assertEqual(self.scan()["files_hashed"], 4)
        self.assertEqual(self.scan(recovery="restart")["files_hashed"], 4)

    def test_same_size_replacement_with_restored_mtime_is_rehashed(self):
        completed = self.scan()
        stamp = self.second.stat().st_mtime_ns
        replacement = self.folder / "new"
        replacement.write_bytes(b"x" * len(self.body))
        os.utime(replacement, ns=(stamp, stamp))
        os.replace(replacement, self.second)
        updated = self.scan()
        self.assertEqual(updated["cache_hits"], 1)
        self.assertEqual(updated["duplicate_groups"], 0)
        self.assertFalse(self.verify(completed["scan_id"])["verified"])

    def test_file_changed_during_either_hash_is_removed_and_not_cached(self):
        for kind in ("partial", "full"):
            with self.subTest(kind=kind):
                self.second.write_bytes(self.body)
                name = f"{kind}_hash_file"
                original = getattr(scanner, name)

                def mutate_after_read(path, *args, **kwargs):
                    digest = original(path, *args, **kwargs)
                    if path.endswith("b.bin"):
                        self.second.write_bytes(b"changed")
                    return digest

                with patch.object(scanner, name, side_effect=mutate_after_read):
                    result = self.scan(recovery="restart")
                self.assertEqual(result["duplicate_groups"], 0)
                self.assertEqual(self.cache.file_rows_count(result["scan_id"]), 1)
                self.assertEqual(self.cache.latest_error(result["scan_id"])["error_type"], "FileChangedDuringScan")
                self.assertIsNone(self.cache.conn.execute("SELECT 1 FROM files WHERE path=?", (str(self.second),)).fetchone())

    def test_open_handle_must_match_the_indexed_file_even_for_identical_bytes(self):
        for hash_function, args in (
            (scanner.partial_hash_file, (len(self.body), 64)),
            (scanner.full_hash_file, ()),
        ):
            with self.subTest(function=hash_function.__name__):
                with self.assertRaises(scanner.FileChangedDuringScan):
                    hash_function(str(self.second), *args, expected=self.first.stat())

    def test_windows_creation_and_change_times_are_compared_like_for_like(self):
        def info(birth, change):
            return SimpleNamespace(
                st_dev=1, st_ino=42, st_mode=0o100644, st_size=len(self.body), st_mtime_ns=20,
                st_birthtime_ns=birth, st_ctime_ns=change,
            )

        expected, opened = info(10, 10), info(10, 20)
        path = str(self.first)
        with patch.object(scanner.os, "name", "nt"):
            with patch.object(scanner.os, "fstat", side_effect=[opened, opened]):
                self.assertEqual(scanner.full_hash_file(path, expected=expected), self.digest)
            with patch.object(scanner.os, "fstat", return_value=info(11, 20)):
                with self.assertRaises(scanner.FileChangedDuringScan):
                    scanner.full_hash_file(path, expected=expected)
            with patch.object(scanner.os, "fstat", side_effect=[opened, info(10, 21)]):
                with self.assertRaises(scanner.FileChangedDuringScan):
                    scanner.partial_hash_file(path, len(self.body), 64, expected=expected)

    def test_short_sample_is_rejected(self):
        with self.assertRaises(scanner.FileChangedDuringScan):
            scanner.partial_hash_file(str(self.first), len(self.body) + 1, 64)

    def test_missing_after_read_is_not_recorded_as_a_match(self):
        original = scanner.full_hash_file

        def disappear(path, *args, **kwargs):
            digest = original(path, *args, **kwargs)
            if path.endswith("b.bin"):
                self.second.unlink()
            return digest

        with patch.object(scanner, "full_hash_file", side_effect=disappear):
            result = self.scan()
        self.assertEqual(result["duplicate_groups"], 0)
        self.assertEqual(result["errors"], 1)

    def test_fresh_verification_reads_the_entire_group_and_rejects_cache_only_matches(self):
        (self.folder / "c.bin").write_bytes(self.body)
        scan_id = self.scan()["scan_id"]
        with patch("storage_optimiser.verification.full_hash_file", wraps=scanner.full_hash_file) as read:
            result = self.verify(scan_id)
        self.assertTrue(result["verified"], result)
        self.assertEqual(read.call_count, 3)
        self.assertEqual(result["physical_files"], 3)
        stamp = self.second.stat().st_mtime_ns
        self.second.write_bytes(b"x" * len(self.body))
        os.utime(self.second, ns=(stamp, stamp))
        # Simulate a legacy snapshot with no file identity and an unchanged timestamp.
        self.cache.conn.execute("UPDATE scan_files SET file_identity=NULL")
        self.cache.commit()
        check = self.verify(scan_id)
        self.assertFalse(check["verified"])
        self.assertIn("Content changed", check["reason"])

    def test_verification_rechecks_early_members_before_returning(self):
        scan_id = self.scan()["scan_id"]

        def mutate_first(path, *args, **kwargs):
            digest = scanner.full_hash_file(path, *args, **kwargs)
            if path.endswith("b.bin"):
                self.first.write_bytes(b"mutated")
            return digest

        with patch("storage_optimiser.verification.full_hash_file", side_effect=mutate_first):
            self.assertFalse(self.verify(scan_id)["verified"])

    def test_unreadable_missing_and_incomplete_results_are_unverified(self):
        scan_id = self.scan()["scan_id"]
        with patch("storage_optimiser.verification.full_hash_file", side_effect=PermissionError("locked")):
            self.assertFalse(self.verify(scan_id)["verified"])
        self.second.unlink()
        self.assertFalse(self.verify(scan_id)["verified"])
        self.cache.mark_scan_status(scan_id, "interrupted")
        self.assertFalse(self.verify(scan_id)["verified"])

    def test_hardlinks_alone_do_not_verify_as_separate_files(self):
        self.second.unlink()
        try:
            os.link(self.first, self.second)
        except OSError as exc:
            self.skipTest(str(exc))
        scan_id = self.scan()["scan_id"]
        self.assertFalse(self.verify(scan_id)["verified"])

    def test_old_interrupted_scan_is_superseded_and_cannot_poison_latest_cache(self):
        old = self.scan()["scan_id"]
        self.cache.mark_scan_status(old, "interrupted")
        latest = self.scan(recovery="resume")
        self.cache.update_hashes(old, str(self.first), full_hash="stale")
        self.cache.commit()
        plan = assess_recovery(self.cache, "test", self.config["test_paths"])
        self.assertEqual(plan.action, RecoveryAction.NONE)
        self.assertEqual(self.scan()["duplicate_groups"], 1)
        self.assertTrue(self.verify(latest["scan_id"])["verified"])


if __name__ == "__main__":
    unittest.main()
