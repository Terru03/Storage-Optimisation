import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from streamlit.testing.v1 import AppTest

from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.scanner import StorageScanner


def duplicate_panel(db_path, scan_id):
    # AppTest runs this function as an isolated Streamlit script.
    from contextlib import closing

    from storage_optimiser.cache import StorageCache
    from storage_optimiser.dashboard import duplicate_groups_for_table, render_group_verification

    with closing(StorageCache(db_path, read_only=True)) as cache:
        groups = duplicate_groups_for_table(cache.duplicate_group_rows(scan_id))
        render_group_verification(cache, scan_id, groups)


class DashboardVerificationTests(unittest.TestCase):
    def test_visible_files_use_all_matching_peers_even_after_5000_rows(self):
        from storage_optimiser.dashboard import load_filtered_page, load_scan_views

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = smoke_config(root)
            config["large_file_threshold_mb"] = 1
            db_path = config["database_path"]
            with closing(StorageCache(db_path)) as cache:
                scan_id = cache.start_scan("test", [str(root)])
                # Only the first portable file and the last backup have identical content.
                cache.conn.executemany(
                    """
                    INSERT INTO scan_files(last_seen_scan_id, path, folder, drive, filename,
                                           extension, size, mtime_ns, modified_at, full_hash, scan_date, updated_at)
                    VALUES (?, ?, ?, ?, ?, '.bin', 1048576, 0, '2024-01-01T00:00:00+00:00', ?, '', '')
                    """,
                    (
                        (scan_id, str(root / f"{i:05}.bin"), str(root), "B" if 1 <= i <= 200 or i == 5000 else "P",
                         f"{i:05}.bin", f"{i % 5000:064x}")
                        for i in range(5001)
                    ),
                )
                cache.commit()

            args = (db_path, scan_id, "v1", json.dumps(config))
            views = load_scan_views(*args)
            self.assertEqual(len(views["p_on_b"]), 1)
            # The first eligible large file follows a backed-up file and 200 backup paths.
            self.assertEqual(len(views["large_not_b"]), 200)
            self.assertEqual(views["large_not_b"][0]["filename"], "00201.bin")
            self.assertTrue(all(row["drive"] != "B" for row in views["large_not_b"]))
            total, page = load_filtered_page(*args, "{}", 1, 1)
            self.assertEqual(total, 5001)
            for row in (views["p_on_b"][0], views["top_files"][0], page[0]):
                self.assertEqual(row["filename"], "00000.bin")
                self.assertEqual(row["duplicate_status"], "Duplicate")
                self.assertTrue(row["exact_duplicate_exists_on_b"])
                self.assertFalse(row["only_found_on_p"])
                self.assertTrue(row["same_size_different_content"])

    def test_recheck_after_mutation_replaces_success_with_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = smoke_config(root)
            folder = root / "files"
            folder.mkdir()
            first, second = folder / "one.bin", folder / "two.bin"
            first.write_bytes(b"identical")
            second.write_bytes(b"identical")
            with closing(StorageCache(config["database_path"])) as cache:
                scan_id = StorageScanner(config, cache).scan("test")["scan_id"]

            app = AppTest.from_function(
                duplicate_panel, args=(config["database_path"], scan_id), default_timeout=20
            ).run()
            self.assertFalse(app.exception)
            self.assertFalse(app.success)
            self.assertEqual(app.button[0].label, "Verify group now")
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertIn("2 distinct files", app.success[0].value)
            self.assertCountEqual(app.code[0].value.splitlines(), [str(first), str(second)])

            second.write_bytes(b"different")
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertIn("could not be verified", app.warning[0].value)
            self.assertFalse(app.success)
            self.assertFalse(app.code)
            self.assertEqual(first.read_bytes(), b"identical")
            self.assertEqual(second.read_bytes(), b"different")
