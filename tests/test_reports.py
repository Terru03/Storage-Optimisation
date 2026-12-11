import csv
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from openpyxl import load_workbook

from storage_optimiser.analysis import path_uri
from storage_optimiser.cache import StorageCache
from storage_optimiser.launcher import smoke_config
from storage_optimiser.reports import export_csv_report, export_excel_report
from storage_optimiser.scanner import StorageScanner
from tests.test_scanner_results import scanner_config


class ReportTests(unittest.TestCase):
    def test_one_row_excel_limit_is_applied_after_full_scan_classification(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            portable = root / "files" / "A_portable"
            backup = root / "files" / "Z_backup"
            portable.mkdir(parents=True)
            backup.mkdir()
            (portable / "archive.bin").write_bytes(b"matching content")
            (backup / "copy.bin").write_bytes(b"matching content")
            (portable / "missing.jpg").write_bytes(b"one copy")
            (portable / "other.jpg").write_bytes(b"tiny")
            config = smoke_config(root)
            config["test_drive_aliases"] = {str(portable): "P", str(backup): "B"}
            config["report_max_rows_per_sheet"] = 1
            config_path = root / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            with closing(StorageCache(config["database_path"])) as cache:
                scan_id = StorageScanner(config, cache).scan("test")["scan_id"]

            output = export_excel_report(config_path, scan_id=scan_id)
            with closing(load_workbook(output, read_only=True)) as workbook:
                summary = dict(workbook["Summary"].values)
                self.assertEqual(summary["Files on P also found on B"], 1)
                self.assertEqual(summary["Files on P not found on B"], 2)
                self.assertEqual(summary["Duplicate groups"], 1)
                self.assertEqual(summary["Rows available for scan"], 4)
                for sheet in workbook:
                    if sheet.title != "Summary":
                        self.assertLessEqual(sheet.max_row, 2, sheet.title)

                def first_row(title):
                    headers, values = workbook[title].values
                    return dict(zip(headers, values))

                group = first_row("Duplicate Group Summary")
                self.assertEqual(group["File count"], 2)
                self.assertEqual(group["Path count (includes hardlinks)"], 2)
                self.assertEqual(group["Review bytes"], len(b"matching content"))
                self.assertEqual(group["Drives"], "B, P")
                self.assertIn(str(backup), group["Folders"])
                for title in ("Duplicate Groups", "Files on P also found on B", "Top 100 Biggest Files"):
                    row = first_row(title)
                    self.assertEqual(row["Filename"], "archive.bin")
                    self.assertEqual(row["Duplicate status"], "Duplicate")
                    self.assertEqual(row["Duplicate group"], group["Duplicate group"])
                    self.assertEqual(row["Matched drives"], "B, P")
                    self.assertTrue(row["Exact duplicate exists on B:"])
                    self.assertFalse(row["Only found on P:"])
                    self.assertFalse(row["Duplicate only outside B:"])
                for title in ("Files on P not found on B", "Files not found on B", "Google Takeout Review"):
                    self.assertEqual(first_row(title)["Filename"], "missing.jpg")
                self.assertEqual(first_row("Folder Size Summary")["File count"], 3)
                self.assertEqual(first_row("Drive Summary")["File count"], 3)
                self.assertEqual(first_row("Extension Summary")["File count"], 2)

    def test_path_uri_keeps_report_links_clickable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ședință report.bin"
            path.write_bytes(b"test")

            uri = path_uri(str(path))

        self.assertEqual(uri, path.resolve().as_uri())
        self.assertEqual(path_uri(None), "")

    def test_spreadsheet_outputs_neutralize_formula_leading_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup = root / "files" / "B_reference"
            portable = root / "files" / "P_portable"
            backup.mkdir(parents=True)
            portable.mkdir(parents=True)
            (backup / "known-safe-name").write_bytes(b"matching content")
            (portable / "=1+1").write_bytes(b"matching content")
            (portable / "+2+2").write_bytes(b"portable only")
            config = scanner_config(root)
            config.update(
                {
                    "database_path": str(root / "app" / "cache.sqlite3"),
                    "report_dir": str(root / "reports"),
                    "large_file_threshold_mb": 1,
                    "old_file_days": 365,
                    "possible_old_editing_extensions": [],
                }
            )
            cache = StorageCache(config["database_path"])
            try:
                result = StorageScanner(config, cache).scan(
                    "backup_vs_portable", roots=[str(backup), str(portable)]
                )
            finally:
                cache.close()

            config_path = root / "config.json"
            config_path.write_text(__import__("json").dumps(config), encoding="utf-8")
            csv_dir = export_csv_report(config_path, scan_id=result["scan_id"])
            xlsx_path = export_excel_report(config_path, scan_id=result["scan_id"])

            csv_expectations = {
                "portable_already_backed_up.csv": "'=1+1",
                "portable_not_found_on_backup.csv": "'+2+2",
            }
            for name, expected in csv_expectations.items():
                with (csv_dir / name).open(
                    encoding="utf-8-sig", newline=""
                ) as handle:
                    filenames = [row["filename"] for row in csv.DictReader(handle)]
                self.assertIn(expected, filenames)

            workbook = load_workbook(xlsx_path, data_only=False)
            try:
                excel_expectations = {
                    "Files on P also found on B": "'=1+1",
                    "Files on P not found on B": "'+2+2",
                }
                for sheet_name, expected in excel_expectations.items():
                    sheet = workbook[sheet_name]
                    headers = [cell.value for cell in sheet[1]]
                    filename_column = headers.index("Filename") + 1
                    cells = [
                        sheet.cell(row=row, column=filename_column)
                        for row in range(2, sheet.max_row + 1)
                    ]
                    matching = [cell for cell in cells if cell.value == expected]
                    self.assertEqual(len(matching), 1)
                    self.assertEqual(matching[0].data_type, "s")
            finally:
                workbook.close()

    def test_csv_and_excel_show_scan_state_and_review_only_warning(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            (data / "one.bin").write_bytes(b"duplicate")
            (data / "two.bin").write_bytes(b"duplicate")
            config = scanner_config(root)
            config.update(
                {
                    "database_path": str(root / "app" / "cache.sqlite3"),
                    "report_dir": str(root / "reports"),
                    "large_file_threshold_mb": 1,
                    "old_file_days": 365,
                    "possible_old_editing_extensions": [],
                    "report_max_rows_per_sheet": 1000,
                }
            )
            cache = StorageCache(config["database_path"])
            try:
                result = StorageScanner(config, cache).scan("test")
            finally:
                cache.close()

            config_path = root / "config.json"
            config_path.write_text(
                __import__("json").dumps(config), encoding="utf-8"
            )
            csv_dir = export_csv_report(config_path, scan_id=result["scan_id"])
            xlsx_path = export_excel_report(config_path, scan_id=result["scan_id"])

            with (csv_dir / "summary.csv").open(encoding="utf-8-sig", newline="") as handle:
                summary = {row["Metric"]: row["Value"] for row in csv.DictReader(handle)}
            workbook = load_workbook(xlsx_path, read_only=True)
            try:
                excel_summary = {
                    str(row[0]): row[1]
                    for row in workbook["Summary"].iter_rows(min_row=2, values_only=True)
                    if row[0] is not None
                }
                excel_duplicate_rows = workbook["Duplicate Groups"].max_row - 1
            finally:
                workbook.close()
            with (csv_dir / "duplicate_files.csv").open(encoding="utf-8-sig", newline="") as handle:
                csv_duplicate_rows = sum(1 for _ in csv.DictReader(handle))
            portable_csv_files_exist = (
                (csv_dir / "portable_already_backed_up.csv").exists()
                and (csv_dir / "portable_not_found_on_backup.csv").exists()
            )

        self.assertEqual(summary["Scan status"], "complete")
        self.assertEqual(excel_summary["Scan status"], "complete")
        self.assertIn("never proof", summary["Safety guidance"].casefold())
        self.assertEqual(csv_duplicate_rows, excel_duplicate_rows)
        self.assertTrue(portable_csv_files_exist)

    def test_cancelled_scan_report_marks_results_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            data = root / "files" / "local"
            data.mkdir(parents=True)
            (data / "one.bin").write_bytes(b"one")
            config = scanner_config(root)
            config.update(
                {
                    "database_path": str(root / "app" / "cache.sqlite3"),
                    "report_dir": str(root / "reports"),
                    "large_file_threshold_mb": 1,
                    "old_file_days": 365,
                    "possible_old_editing_extensions": [],
                }
            )
            stop_path = Path(config["stop_request_path"])
            stop_path.parent.mkdir(parents=True, exist_ok=True)
            stop_path.write_text("{}", encoding="utf-8")
            cache = StorageCache(config["database_path"])
            try:
                result = StorageScanner(config, cache).scan("test")
            finally:
                cache.close()
            config_path = root / "config.json"
            config_path.write_text(__import__("json").dumps(config), encoding="utf-8")
            csv_dir = export_csv_report(config_path, scan_id=result["scan_id"])
            with (csv_dir / "summary.csv").open(encoding="utf-8-sig", newline="") as handle:
                summary = {row["Metric"]: row["Value"] for row in csv.DictReader(handle)}

        self.assertEqual(summary["Scan status"], "cancelled")
        self.assertIn("partial", summary["Result completeness"].casefold())


if __name__ == "__main__":
    unittest.main()
