import csv
import json
import os
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from openpyxl import load_workbook

from storage_optimiser.analysis import enrich_files
from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.reports import collect_report_data, export_csv_report, export_excel_report
from storage_optimiser.scanner import StorageScanner


class BackupIdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.backup = self.root / "files" / "B_reference"
        self.portable = self.root / "files" / "P_portable"
        self.backup.mkdir(parents=True)
        self.portable.mkdir()
        self.source = self.portable / "archive.bin"
        self.source.write_bytes(b"only copy")
        try:
            os.link(self.source, self.backup / "alias.bin")
        except OSError as exc:
            self.skipTest(str(exc))
        self.config = smoke_config(self.root)
        self.config_file = self.root / "config.json"
        self.config_file.write_text(json.dumps(self.config), encoding="utf-8")

    def scan(self, copies, backed_up):
        events = []
        with closing(StorageCache(self.config["database_path"])) as cache:
            scanner = StorageScanner(self.config, cache, progress_callback=events.append)
            result = scanner.scan("backup_vs_portable", roots=[str(self.backup), str(self.portable)])
            scan_id = result["scan_id"]
            self.assertEqual(result["duplicate_groups"], int(copies > 1))
            self.assertEqual(result["duplicate_review_bytes"], (copies - 1) * self.source.stat().st_size)
            self.assertEqual(cache.portable_backup_counts(scan_id, "P", "B"), (int(backed_up), int(not backed_up)))
            self.assertEqual(bool(cache.p_files_on_b_rows(scan_id, "P", "B")), backed_up)
            self.assertEqual(bool(cache.p_files_not_on_b_rows(scan_id, "P", "B")), not backed_up)
            self.assertEqual(bool(cache.duplicate_file_rows(scan_id)), copies > 1)
            groups = cache.duplicate_group_rows(scan_id)
            if copies > 1:
                self.assertEqual(groups[0]["file_count"], copies)
                self.assertEqual(groups[0]["path_count"], copies + 1)
            else:
                self.assertFalse(groups)
                self.assertFalse(any(e.get("duplicate_groups_found", 0) for e in events))
        tables = collect_report_data(self.config_file, scan_id)["tables"]
        self.assertEqual(bool(tables["Files on P also found on B"]), backed_up)
        self.assertEqual(bool(tables["Files on P not found on B"]), not backed_up)
        self.assertEqual(bool(tables["Duplicate Groups"]), copies > 1)
        directory = export_csv_report(self.config_file, scan_id=scan_id)
        for name, expected in (
            ("duplicate_groups", copies > 1), ("duplicate_files", copies > 1),
            ("portable_already_backed_up", backed_up), ("portable_not_found_on_backup", not backed_up),
        ):
            with (directory / f"{name}.csv").open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
                self.assertEqual(bool(rows), expected, name)
                if name == "duplicate_groups" and expected:
                    self.assertEqual(int(rows[0]["file_count"]), copies)

    def test_different_drive_labels_do_not_make_an_extra_copy(self):
        self.scan(1, False)
        (self.backup / "separate.bin").write_bytes(self.source.read_bytes())
        self.scan(2, True)

    def test_old_totals_are_corrected_in_exports_without_rewriting_history(self):
        with closing(StorageCache(self.config["database_path"])) as cache:
            scan_id = StorageScanner(self.config, cache).scan("test")["scan_id"]
            cache.conn.execute("UPDATE scans SET duplicate_groups = 1 WHERE id = ?", (scan_id,))
            cache.conn.commit()
        self.assertEqual(collect_report_data(self.config_file, scan_id)["metrics"]["duplicate_groups"], 0)
        directory = export_csv_report(self.config_file, scan_id=scan_id)
        with (directory / "summary.csv").open(encoding="utf-8-sig", newline="") as f:
            summary = {row["Metric"]: row["Value"] for row in csv.DictReader(f)}
        self.assertEqual(summary["Duplicate groups"], "0")
        with closing(StorageCache(self.config["database_path"], read_only=True)) as cache:
            self.assertEqual(cache.scan_row(scan_id)["duplicate_groups"], 1)

    def test_copy_on_a_third_drive_does_not_make_the_alias_a_backup(self):
        local = self.root / "files" / "local"
        local.mkdir()
        self.config["test_drive_aliases"][str(local)] = "TEST"
        (local / "other.bin").write_bytes(self.source.read_bytes())
        with closing(StorageCache(self.config["database_path"])) as cache:
            scan_id = StorageScanner(self.config, cache).scan("test")["scan_id"]
            self.assertEqual(cache.portable_backup_counts(scan_id, "P", "B"), (0, 1))
            rows, metrics = enrich_files(cache.file_rows(scan_id), self.config)
            self.assertEqual(metrics["duplicate_groups"], 1)
            matches = {row["drive"]: row["exact_duplicate_exists_on_b"] for row in rows}
            self.assertEqual(matches, {"B": False, "P": False, "TEST": True})

        self.config["report_max_rows_per_sheet"] = 1
        self.config_file.write_text(json.dumps(self.config), encoding="utf-8")
        output = export_excel_report(self.config_file, scan_id=scan_id)
        with closing(load_workbook(output, read_only=True)) as workbook:
            self.assertEqual(workbook["Files on P also found on B"].max_row, 1)
            headers, values = workbook["Files on P not found on B"].values
            portable = dict(zip(headers, values))
            self.assertEqual(portable["Filename"], "archive.bin")
            self.assertEqual(portable["Duplicate status"], "Duplicate")
            self.assertFalse(portable["Exact duplicate exists on B:"])
            self.assertTrue(portable["Hardlinked file"])
            headers, values = workbook["Duplicate Group Summary"].values
            group = dict(zip(headers, values))
            self.assertEqual(group["File count"], 2)
            self.assertEqual(group["Path count (includes hardlinks)"], 3)
            self.assertEqual(group["Review bytes"], self.source.stat().st_size)
            self.assertEqual(group["Drives"], "B, P, TEST")
