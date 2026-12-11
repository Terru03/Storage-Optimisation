import json
import os
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from storage_optimiser import reports
from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.scanner import StorageScanner


class ExportSafetyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "files"
        self.folder.mkdir()
        self.original = self.folder / "personal.bin"
        self.content = b"keep this file"
        self.original.write_bytes(self.content)
        config = smoke_config(self.root)
        self.reports = Path(config["report_dir"])
        self.config_path = self.root / "config.json"
        self.config_path.write_text(json.dumps(config), encoding="utf-8")
        with closing(StorageCache(config["database_path"])) as cache:
            StorageScanner(config, cache).scan("test")

    def test_explicit_file_exports_never_overwrite_a_source_or_hard_link(self):
        alias = self.root / "report.xlsx"
        try:
            os.link(self.original, alias)
        except OSError as exc:
            self.skipTest(str(exc))
        for export in (reports.export_excel_report, reports.export_scan_errors_csv):
            for target in (self.original, alias):
                with self.subTest(export=export.__name__, target=target):
                    with self.assertRaises(FileExistsError):
                        export(self.config_path, target)
                    self.assertEqual(self.original.read_bytes(), self.content)
                    self.assertTrue(alias.samefile(self.original))

    def test_csv_accepts_empty_directory_but_never_merges_into_an_existing_report(self):
        output = self.root / "tables"
        output.mkdir()
        self.assertEqual(reports.export_csv_report(self.config_path, output, include_all_files=True), output)
        contents = {item.name: item.read_bytes() for item in output.iterdir()}
        self.assertIn("all_files.csv", contents)
        with self.assertRaises(FileExistsError):
            reports.export_csv_report(self.config_path, output)
        self.assertEqual({item.name: item.read_bytes() for item in output.iterdir()}, contents)

    def test_exports_never_follow_existing_symlink_destinations(self):
        output = self.root / "tables"
        output.mkdir()
        alias = self.root / "alias"
        try:
            (output / "summary.csv").symlink_to(self.original)
            alias.symlink_to(self.reports, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        for target in (alias, output):
            with self.assertRaises(FileExistsError):
                reports.export_csv_report(self.config_path, target)
        with self.assertRaises(FileExistsError):
            reports.export_excel_report(self.config_path, output / "summary.csv")
        self.assertEqual(self.original.read_bytes(), self.content)
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_repeated_exports_in_one_second_are_separate(self):
        with patch.object(reports, "datetime") as clock:
            clock.now.return_value.strftime.return_value = "20261211_090000"
            for export in (reports.export_excel_report, reports.export_scan_errors_csv):
                first = export(self.config_path)
                first.write_bytes(self.content)
                second = export(self.config_path)
                self.assertNotEqual(first, second)
                self.assertEqual(first.read_bytes(), self.content)
                self.assertTrue(second.is_file())
            full = reports.export_csv_report(self.config_path, include_all_files=True)
            compact = reports.export_csv_report(self.config_path)
            self.assertNotEqual(full, compact)
            self.assertTrue((full / "all_files.csv").is_file())
            self.assertFalse((compact / "all_files.csv").exists())

    def test_failed_writes_publish_no_partial_report(self):
        def fail_after_header(handle):
            handle.write(b"partial")
            raise OSError("simulated write failure")

        def broken_rows():
            yield {"path": "first"}
            raise OSError("simulated query failure")

        with patch.object(reports.Workbook, "save", side_effect=fail_after_header):
            with self.assertRaises(OSError):
                reports.export_excel_report(self.config_path)
        for export in (reports.export_scan_errors_csv, reports.export_csv_report):
            with patch.object(StorageCache, "iter_error_rows", return_value=broken_rows()):
                with self.assertRaises(OSError):
                    export(self.config_path)
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_late_csv_collision_keeps_new_file_and_withholds_summary(self):
        output = self.root / "tables"
        publish = reports._publish_file
        collision = output / "scan_errors.csv"

        def race(staged, path):
            if path == collision:
                collision.write_bytes(self.content)
            return publish(staged, path)

        with patch.object(reports, "_publish_file", side_effect=race):
            with self.assertRaises(FileExistsError):
                reports.export_csv_report(self.config_path, output)
        self.assertEqual(collision.read_bytes(), self.content)
        self.assertFalse((output / "summary.csv").exists())

    def test_report_does_not_recreate_missing_scan_roots(self):
        self.folder.rename(self.root / "moved")
        reports.export_excel_report(self.config_path)
        self.assertFalse(self.folder.exists())
