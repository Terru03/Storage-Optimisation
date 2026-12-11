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
