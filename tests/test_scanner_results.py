import os
import tempfile
import unittest
from pathlib import Path

from storage_optimiser.cache import StorageCache
from storage_optimiser.scanner import StorageScanner


def scanner_config(root: Path) -> dict:
    return {
        "progress_path": str(root / "app" / "scan_progress.json"),
        "stop_request_path": str(root / "app" / "stop_scan.json"),
        "test_paths": [str(root / "files")],
        "test_drive_aliases": {
            str(root / "files" / "B_reference"): "B",
            str(root / "files" / "P_portable"): "P",
            str(root / "files" / "local"): "TEST",
        },
        "partial_hash_bytes": 64,
        "hash_progress_bytes": 64,
        "hash_commit_every_files": 1,
        "commit_every_files": 1,
        "include_system_folders": False,
        "scan_recycle_bin": False,
        "follow_symlinks": False,
        "media_only_extensions": [".bin"],
        "excluded_folder_names": ["windows", "$recycle.bin"],
        "excluded_path_fragments": [],
        "excluded_path_patterns": [],
        "hash_algorithm": "sha256",
    }


class ScannerResultTests(unittest.TestCase):
    def test_exact_duplicates_ignore_filename_and_same_size_different_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            (data / "first.bin").write_bytes(b"same-content")
            (data / "renamed.bin").write_bytes(b"same-content")
            (data / "same-size-a.bin").write_bytes(b"aaaaaaaaaaaa")
            (data / "same-size-b.bin").write_bytes(b"bbbbbbbbbbbb")
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                result = StorageScanner(scanner_config(root), cache).scan("test")
                groups = cache.duplicate_group_rows(result["scan_id"])
            finally:
                cache.close()

        self.assertEqual(result["duplicate_groups"], 1)
        self.assertEqual(groups[0]["file_count"], 2)

    def test_portable_backup_comparison_uses_content_not_name(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup = root / "files" / "B_reference"
            portable = root / "files" / "P_portable"
            backup.mkdir(parents=True)
            portable.mkdir(parents=True)
            (backup / "archive-name.bin").write_bytes(b"backed-up")
            (portable / "working-name.bin").write_bytes(b"backed-up")
            (portable / "only-portable.bin").write_bytes(b"not-backed")
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                result = StorageScanner(scanner_config(root), cache).scan(
                    "backup_vs_portable", roots=[str(backup), str(portable)]
                )
                on_backup = cache.p_files_on_b_rows(result["scan_id"], "P", "B")
                not_on_backup = cache.p_files_not_on_b_rows(result["scan_id"], "P", "B")
            finally:
                cache.close()

        self.assertEqual([row["filename"] for row in on_backup], ["working-name.bin"])
        self.assertEqual([row["filename"] for row in not_on_backup], ["only-portable.bin"])

    def test_hash_cache_reused_then_invalidated_by_metadata_change(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            first = data / "first.bin"
            second = data / "second.bin"
            first.write_bytes(b"same-content")
            second.write_bytes(b"same-content")
            config = scanner_config(root)
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                initial = StorageScanner(config, cache).scan("test")
                reused = StorageScanner(config, cache).scan("test")
                old_mtime = first.stat().st_mtime_ns
                first.write_bytes(b"new!-content")
                os.utime(first, ns=(old_mtime + 10_000_000, old_mtime + 10_000_000))
                invalidated = StorageScanner(config, cache).scan("test")
            finally:
                cache.close()

        self.assertEqual(initial["duplicate_groups"], 1)
        self.assertEqual(reused["cache_hits"], 2)
        self.assertEqual(reused["files_hashed"], 0)
        self.assertEqual(invalidated["cache_hits"], 1)
        self.assertEqual(invalidated["duplicate_groups"], 0)

    def test_completed_scan_snapshot_survives_later_partial_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            (data / "one.bin").write_bytes(b"one")
            (data / "two.bin").write_bytes(b"two")
            config = scanner_config(root)
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                complete = StorageScanner(config, cache).scan("test")
                (data / "two.bin").unlink()
                partial = StorageScanner(config, cache).scan("test")
                complete_count = cache.file_rows_count(complete["scan_id"])
                partial_count = cache.file_rows_count(partial["scan_id"])
            finally:
                cache.close()

        self.assertEqual(complete_count, 2)
        self.assertEqual(partial_count, 1)

    def test_expected_system_recycle_and_symlink_skips_do_not_fail_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            (data / "Windows").mkdir(parents=True)
            (data / "$Recycle.Bin").mkdir()
            (data / "Windows" / "system.bin").write_bytes(b"system")
            (data / "$Recycle.Bin" / "deleted.bin").write_bytes(b"deleted")
            symlink_created = False
            try:
                os.symlink(data / "Windows", data / "system-link", target_is_directory=True)
                symlink_created = True
            except (OSError, NotImplementedError):
                pass
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                result = StorageScanner(scanner_config(root), cache).scan("test")
                events = cache.error_rows(result["scan_id"])
            finally:
                cache.close()

        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["files_skipped"], 2 + int(symlink_created))
        self.assertTrue(all(row["severity"] == "skipped" for row in events))

    def test_empty_drive_and_empty_folder_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "files" / "empty" / "nested").mkdir(parents=True)
            config = scanner_config(root)
            config["test_paths"] = [str(root / "files" / "empty")]
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                result = StorageScanner(config, cache).scan("test")
                row = cache.scan_row(result["scan_id"])
            finally:
                cache.close()

        self.assertEqual(row["status"], "complete")
        self.assertEqual(result["files_scanned"], 0)

    def test_long_unicode_filename_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            filename = ("lung_ședință_测试_" * 10) + ".bin"
            (data / filename).write_bytes(b"unicode")
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                result = StorageScanner(scanner_config(root), cache).scan("test")
                rows = cache.file_rows(result["scan_id"])
            finally:
                cache.close()

        self.assertEqual(rows[0]["filename"], filename)

    def test_hardlinks_do_not_overstate_duplicate_space(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            original = data / "original.bin"
            hardlink = data / "hardlink.bin"
            copy = data / "copy.bin"
            original.write_bytes(b"same physical content")
            try:
                os.link(original, hardlink)
            except OSError as exc:
                self.skipTest(f"Hardlinks not available: {exc}")
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                first = StorageScanner(scanner_config(root), cache).scan("test")
                copy.write_bytes(b"same physical content")
                second = StorageScanner(scanner_config(root), cache).scan("test")
            finally:
                cache.close()

        self.assertEqual(first["duplicate_groups"], 0)
        self.assertEqual(second["duplicate_groups"], 1)
        self.assertEqual(second["duplicate_review_bytes"], len(b"same physical content"))

    def test_cancelled_scan_is_linked_when_compatible_work_resumes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            (data / "one.bin").write_bytes(b"one")
            config = scanner_config(root)
            stop_path = Path(config["stop_request_path"])
            stop_path.parent.mkdir(parents=True)
            stop_path.write_text("{}", encoding="utf-8")
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                cancelled = StorageScanner(config, cache).scan("test")
                stop_path.unlink()
                resumed = StorageScanner(config, cache).scan("test", recovery="auto")
                resumed_row = cache.scan_row(resumed["scan_id"])
            finally:
                cache.close()

        self.assertTrue(cancelled["cancelled"])
        self.assertEqual(resumed_row["resumed_from_scan_id"], cancelled["scan_id"])


if __name__ == "__main__":
    unittest.main()
