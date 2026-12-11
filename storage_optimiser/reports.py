import csv
import json
import os
import stat
import tempfile
from collections.abc import Iterable
from contextlib import ExitStack, closing
from datetime import datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.comments import Comment
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .analysis import ReviewRules, duplicate_group_row, human_bytes, is_google_takeout_file, path_uri
from .cache import StorageCache
from .config import load_config
from .recovery import scan_freshness


HEADERS = {
    "path": "Full path",
    "folder": "Folder",
    "drive": "Drive",
    "filename": "Filename",
    "extension": "Extension",
    "size": "Size bytes",
    "size_human": "Size",
    "modified_at": "Modified date",
    "age_days": "Age days",
    "partial_hash": "Partial hash",
    "full_hash": "Full SHA-256 hash",
    "group_id": "Duplicate group",
    "duplicate_status": "Duplicate status",
    "duplicate_exists_on_b": "Duplicate exists on B:",
    "exact_duplicate_exists_on_b": "Exact duplicate exists on B:",
    "duplicate_only_outside_b": "Duplicate only outside B:",
    "same_filename_different_content": "Same filename but different content",
    "same_size_different_content": "Same size but different content",
    "only_found_on_p": "Only found on P:",
    "possible_old_editing_file": "Possible old editing file",
    "large_file": "Large file",
    "hardlinked_file": "Hardlinked file",
    "safe_to_review_manually": "Safe to review manually",
    "labels": "Review labels",
    "member_drives": "Matched drives",
    "folder_url": "Open folder link",
    "file_url": "Open file link",
    "phase": "Scan phase",
}

SPREADSHEET_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


FILE_COLUMNS = [
    "group_id",
    "drive",
    "filename",
    "extension",
    "size",
    "size_human",
    "modified_at",
    "age_days",
    "duplicate_status",
    "exact_duplicate_exists_on_b",
    "duplicate_only_outside_b",
    "same_filename_different_content",
    "same_size_different_content",
    "only_found_on_p",
    "possible_old_editing_file",
    "large_file",
    "hardlinked_file",
    "safe_to_review_manually",
    "labels",
    "member_drives",
    "folder",
    "path",
    "folder_url",
    "file_url",
    "partial_hash",
    "full_hash",
]


def collect_report_data(
    config_path: str | Path | None = None,
    scan_id: int | None = None,
) -> dict[str, Any]:
    config = load_config(config_path, prepare_test_data=False)
    max_rows = min(200_000, max(1, int(config.get("report_max_rows_per_sheet", 200000))))
    cache = StorageCache(config["database_path"])
    try:
        if scan_id is None:
            scan_id = cache.latest_scan_id()
        if scan_id is None:
            raise RuntimeError("No complete scan found. Run scan first.")
        scan = cache.scan_row(scan_id)
        if scan is None:
            raise RuntimeError(f"Scan {scan_id} not found.")
        # Recalculate historical summaries without modifying the saved scan.
        scan.update(cache.duplicate_stats(scan_id))
        metrics = basic_scan_metrics(scan, config)
        metrics.update(backup_drive=config["backup_drive"], portable_drive=config["portable_drive"])
        tables = _excel_file_tables(cache, scan_id, config, metrics, max_rows)
        tables.update(_excel_size_tables(cache, scan_id, max_rows))
        errors = cache.error_rows(scan_id, limit=max_rows)
        tables["Scan Errors"] = errors
        error_count = cache.error_count(scan_id)
    finally:
        cache.close()

    return {
        "config": config,
        "scan": scan,
        "scan_id": scan_id,
        "errors": errors,
        "error_count": error_count,
        "metrics": metrics,
        "max_rows": max_rows,
        "tables": tables,
    }


def _excel_file_tables(
    cache: StorageCache, scan_id: int, config: dict[str, Any], metrics: dict[str, Any], limit: int
) -> dict[str, list[dict[str, Any]]]:
    portable, backup = config["portable_drive"], config["backup_drive"]
    rules = ReviewRules(config)
    tables: dict[str, list[dict[str, Any]]] = {
        "Duplicate Groups": [],
        "Files on P also found on B": [],
        "Files on P not found on B": [],
        "Files not found on B": [],
        "Top 100 Biggest Files": [],
        "Google Takeout Review": [],
        "Large Files": [],
        "Old Files": [],
    }
    groups: dict[int, dict[str, Any]] = {}
    folders: dict[int, set[str]] = {}
    loaded = total = 0
    for row in cache.iter_report_files(scan_id, backup):
        total += 1
        group_id = row["group_id"]
        drives = sorted(json.loads(row.pop("drives") or "[]"))
        row["member_drives"] = ", ".join(drives)
        on_portable = row["drive"] == portable
        row["only_found_on_p"] = on_portable and (not drives or drives == [portable])
        row["duplicate_only_outside_b"] = bool(group_id) and backup not in drives
        for field in ("exact_duplicate_exists_on_b", "same_size_different_content", "same_filename_different_content"):
            row[field] = bool(row[field])
        backed_up = row["exact_duplicate_exists_on_b"]
        if on_portable:
            if backed_up:
                metrics["files_on_p_also_found_on_b"] += 1
            else:
                metrics["files_on_p_not_found_on_b"] += 1
        rules.apply(row)

        # Group ranks and counts include even the paths omitted from the detail sheets.
        if group_id and group_id <= limit:
            if group_id not in groups:
                folders[group_id] = set()
                groups[group_id] = duplicate_group_row(
                    row, row["file_count"], row["path_count"], row["member_drives"], set(), False
                )
            samples = folders[group_id]
            samples.add(row["folder"])
            if len(samples) > 6:
                samples.remove(max(samples))
            groups[group_id]["safe_to_review_manually"] |= row["safe_to_review_manually"]

        # Share one row between sheets and resolve links only for displayed paths.
        included = False
        for title, matches in (
            ("Duplicate Groups", bool(group_id)),
            ("Files on P also found on B", on_portable and backed_up),
            ("Files on P not found on B", on_portable and not backed_up),
            ("Files not found on B", row["drive"] != backup and not backed_up),
            ("Top 100 Biggest Files", total <= 100),
            ("Google Takeout Review", is_google_takeout_file(row)),
            ("Large Files", row["large_file"]),
            ("Old Files", row["age_days"] >= rules.old_days),
        ):
            if matches and len(tables[title]) < limit:
                tables[title].append(row)
                included = True
        if included:
            loaded += 1
            row["folder_url"] = path_uri(row["folder"])
            row["file_url"] = path_uri(row["path"])

    for group_id, group in groups.items():
        group["folders"] = " | ".join(sorted(folders[group_id]))
    tables["Duplicate Group Summary"] = [groups[key] for key in sorted(groups)]
    metrics["files_already_backed_up_on_b"] = metrics["files_on_p_also_found_on_b"]
    metrics["report_rows_loaded"] = loaded
    metrics["report_rows_available"] = total
    return tables


def _excel_size_tables(cache: StorageCache, scan_id: int, limit: int) -> dict[str, list[dict[str, Any]]]:
    tables = {
        "Drive Summary": cache.drive_summary_rows(scan_id, limit),
        "Extension Summary": cache.extension_summary_rows(scan_id, limit),
        "Folder Size Summary": cache.folder_summary_rows(scan_id, limit),
        "Possible Duplicate Folders": list(cache.possible_duplicate_folder_rows(scan_id, limit)),
    }
    for rows in tables.values():
        for row in rows:
            row["total_size"] = human_bytes(row["total_bytes"])
            if "extension" in row:
                row["extension"] = row["extension"] or "(none)"
            if "folder" in row:
                row["open_folder"] = path_uri(row["folder"])
            if "matching_folder_count" in row:
                row["signature"] = f"{row['file_count']} files / {row['total_size']}"
    tables["Top 50 Biggest Folders"] = tables["Folder Size Summary"][:50]
    return tables


def _destinations(path: Path, automatic: bool) -> Iterable[Path]:
    yield path
    if automatic:
        number = 2
        while True:
            yield path.with_name(f"{path.stem}_{number}{path.suffix}")
            number += 1


def _publish_file(staged: Path, path: Path, automatic: bool = False) -> Path:
    """Publish a finished file without replacing an existing name, even in a race."""
    for candidate in _destinations(path, automatic):
        try:
            if os.name == "nt":
                # Windows rename refuses existing names and works on exFAT.
                staged.rename(candidate)
            else:
                # POSIX rename would overwrite the destination. Link on the
                # same filesystem and let the staging context remove its copy.
                os.link(staged, candidate)
            return candidate
        except FileExistsError:
            if not automatic:
                raise
    raise FileExistsError(path)


def _csv_directory(path: Path, automatic: bool) -> Path:
    for candidate in _destinations(path, automatic):
        try:
            candidate.mkdir()
        except FileExistsError:
            if automatic:
                continue
            info = candidate.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or any(candidate.iterdir())
            ):
                raise FileExistsError(f"Choose a new or empty CSV output directory. Found {candidate}.")
        return candidate
    raise FileExistsError(path)


def export_excel_report(
    config_path: str | Path | None = None,
    output_path: str | Path | None = None,
    scan_id: int | None = None,
) -> Path:
    report = collect_report_data(config_path, scan_id)
    config = report["config"]
    scan = report["scan"]
    scan_id = int(report["scan_id"])
    metrics = report["metrics"]
    errors = report["errors"]
    max_rows = report["max_rows"]
    tables = report["tables"]

    wb = Workbook()
    wb.remove(wb.active)
    write_summary(wb, scan, metrics, int(report["error_count"]), config)
    write_table(wb, "Duplicate Groups", tables["Duplicate Groups"], FILE_COLUMNS)
    write_table(
        wb,
        "Duplicate Group Summary",
        tables["Duplicate Group Summary"],
        [
            "group_id",
            "file_count",
            "path_count",
            "file_size_bytes",
            "file_size",
            "wasted_bytes",
            "wasted_space",
            "involved_bytes",
            "involved_space",
            "drives",
            "sample_filename",
            "folders",
            "full_hash",
            "safe_to_review_manually",
        ],
        header_map={
            "group_id": "Duplicate group",
            "file_count": "File count",
            "path_count": "Path count (includes hardlinks)",
            "file_size_bytes": "Each file bytes",
            "file_size": "Each file size",
            "wasted_bytes": "Review bytes",
            "wasted_space": "Review space",
            "involved_bytes": "Involved bytes",
            "involved_space": "Involved space",
            "drives": "Drives",
            "sample_filename": "Sample filename",
            "folders": "Folders",
            "full_hash": "Full SHA-256 hash",
            "safe_to_review_manually": "Safe to review manually",
        },
    )
    write_table(wb, "Files on P also found on B", tables["Files on P also found on B"], FILE_COLUMNS)
    write_table(wb, "Files on P not found on B", tables["Files on P not found on B"], FILE_COLUMNS)
    write_table(wb, "Files not found on B", tables["Files not found on B"], FILE_COLUMNS)
    write_table(wb, "Top 100 Biggest Files", tables["Top 100 Biggest Files"], FILE_COLUMNS)
    write_table(
        wb,
        "Top 50 Biggest Folders",
        tables["Top 50 Biggest Folders"],
        ["folder", "open_folder", "file_count", "total_bytes", "total_size"],
        header_map={
            "folder": "Folder",
            "open_folder": "Open folder link",
            "file_count": "File count",
            "total_bytes": "Total bytes",
            "total_size": "Total size",
        },
    )
    write_table(
        wb,
        "Possible Duplicate Folders",
        tables["Possible Duplicate Folders"],
        ["signature", "folder", "open_folder", "file_count", "total_bytes", "total_size", "matching_folder_count"],
        header_map={
            "signature": "Folder signature",
            "folder": "Folder",
            "open_folder": "Open folder link",
            "file_count": "File count",
            "total_bytes": "Total bytes",
            "total_size": "Total size",
            "matching_folder_count": "Matching folder count",
        },
    )
    write_table(wb, "Google Takeout Review", tables["Google Takeout Review"], FILE_COLUMNS)
    write_table(wb, "Large Files", tables["Large Files"], FILE_COLUMNS)
    write_table(wb, "Old Files", tables["Old Files"], FILE_COLUMNS)
    write_table(
        wb,
        "Extension Summary",
        tables["Extension Summary"],
        ["extension", "file_count", "total_bytes", "total_size"],
        header_map={
            "extension": "Extension",
            "file_count": "File count",
            "total_bytes": "Total bytes",
            "total_size": "Total size",
        },
    )
    write_table(
        wb,
        "Drive Summary",
        tables["Drive Summary"],
        ["drive", "file_count", "total_bytes", "total_size"],
        header_map={
            "drive": "Drive",
            "file_count": "File count",
            "total_bytes": "Total bytes",
            "total_size": "Total size",
        },
    )
    write_table(
        wb,
        "Folder Size Summary",
        tables["Folder Size Summary"][:max_rows],
        ["folder", "open_folder", "file_count", "total_bytes", "total_size"],
        header_map={
            "folder": "Folder",
            "open_folder": "Open folder link",
            "file_count": "File count",
            "total_bytes": "Total bytes",
            "total_size": "Total size",
        },
    )
    write_table(
        wb,
        "Scan Errors",
        tables["Scan Errors"],
        ["path", "phase", "severity", "error_type", "error_message", "created_at"],
        header_map={
            "path": "Path",
            "phase": "Phase",
            "severity": "Result kind",
            "error_type": "Error type",
            "error_message": "Error message",
            "created_at": "When",
        },
    )

    report_dir = Path(config["report_dir"])
    if output_path is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = report_dir / f"storage_report_scan_{scan_id}_{stamp}.xlsx"
    else:
        output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".storage-export-") as folder:
        staged = Path(folder) / "report.xlsx"
        with staged.open("xb") as handle:
            wb.save(handle)
        return _publish_file(staged, output, automatic=output_path is None)


def export_csv_report(
    config_path: str | Path | None = None,
    output_dir: str | Path | None = None,
    scan_id: int | None = None,
    include_all_files: bool = False,
) -> Path:
    config = load_config(config_path, prepare_test_data=False)
    with closing(StorageCache(config["database_path"])) as cache, ExitStack() as staging:
        scan_id = scan_id or cache.latest_scan_id()
        if scan_id is None:
            raise RuntimeError("No scan found.")
        scan = cache.scan_row(scan_id)
        if scan is None:
            raise RuntimeError(f"Scan {scan_id} not found.")
        report_dir = Path(config["report_dir"])
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        destination = Path(output_dir) if output_dir else report_dir / f"storage_report_scan_{scan_id}_{stamp}_csv"
        destination.parent.mkdir(parents=True, exist_ok=True)
        output = Path(staging.enter_context(tempfile.TemporaryDirectory(dir=destination.parent, prefix=".storage-export-")))

        metrics = basic_scan_metrics(scan, config, cache, scan_id)
        summary_rows = summary_rows_for(scan, metrics, cache.error_count(scan_id), config)
        write_csv(
            output / "summary.csv",
            ({"Metric": key, "Value": value} for key, value in summary_rows[1:]),
            ["Metric", "Value"],
        )
        write_csv(
            output / "duplicate_groups.csv",
            cache.iter_duplicate_groups(scan_id),
            ["full_hash", "sample_filename", "file_size_bytes", "file_count", "path_count", "wasted_bytes", "involved_bytes", "drives"],
        )
        write_csv(
            output / "duplicate_files.csv",
            cache.iter_duplicate_files(scan_id),
            ["path", "folder", "drive", "filename", "extension", "size", "modified_at", "partial_hash", "full_hash"],
        )
        write_csv(
            output / "scan_errors.csv",
            cache.iter_error_rows(scan_id),
            ["path", "phase", "severity", "error_type", "error_message", "created_at"],
        )
        write_csv(
            output / "folder_summary.csv",
            cache.iter_query_rows(
                """
                SELECT folder, COUNT(*) AS file_count, COALESCE(SUM(size), 0) AS total_bytes
                FROM scan_files
                WHERE last_seen_scan_id = ?
                GROUP BY folder
                ORDER BY total_bytes DESC
                """,
                (scan_id,),
            ),
            ["folder", "file_count", "total_bytes"],
        )
        if include_all_files:
            write_csv(
                output / "all_files.csv",
                cache.iter_file_rows(scan_id),
                ["path", "folder", "drive", "filename", "extension", "size", "modified_at", "partial_hash", "full_hash"],
            )
        write_csv(
            output / "portable_already_backed_up.csv",
            cache.iter_portable_files(scan_id, config["portable_drive"], config["backup_drive"], backed_up=True),
            ["path", "folder", "drive", "filename", "extension", "size", "modified_at", "partial_hash", "full_hash"],
        )
        write_csv(
            output / "portable_not_found_on_backup.csv",
            cache.iter_portable_files(scan_id, config["portable_drive"], config["backup_drive"], backed_up=False),
            ["path", "folder", "drive", "filename", "extension", "size", "modified_at", "partial_hash", "full_hash"],
        )
        # Reserve a separate directory for each report. Publish the summary
        # last so a failed transfer cannot present an incomplete set as ready.
        result = _csv_directory(destination, automatic=not output_dir)
        for table in sorted(output.iterdir(), key=lambda item: item.name == "summary.csv"):
            _publish_file(table, result / table.name)
        return result


def basic_scan_metrics(
    scan: dict[str, Any],
    config: dict[str, Any],
    cache: StorageCache | None = None,
    scan_id: int | None = None,
) -> dict[str, Any]:
    on_backup = 0
    not_on_backup = 0
    if cache is not None and scan_id is not None:
        scan = {**scan, **cache.duplicate_stats(scan_id)}
        on_backup, not_on_backup = cache.portable_backup_counts(
            scan_id,
            str(config.get("portable_drive", "P")),
            str(config.get("backup_drive", "B")),
        )
    return {
        "total_files": int(scan.get("files_scanned") or 0),
        "total_size": int(scan.get("bytes_scanned") or 0),
        "duplicate_groups": int(scan.get("duplicate_groups") or 0),
        "duplicate_review_bytes": int(scan.get("duplicate_review_bytes") or 0),
        "duplicate_involved_bytes": int(scan.get("duplicate_involved_bytes") or 0),
        "biggest_duplicate_group_bytes": int(scan.get("biggest_duplicate_group_bytes") or 0),
        "files_already_backed_up_on_b": on_backup,
        "files_on_p_also_found_on_b": on_backup,
        "files_on_p_not_found_on_b": not_on_backup,
        "large_file_threshold_bytes": int(float(config.get("large_file_threshold_mb", 500)) * 1024 * 1024),
        "old_file_days": int(config.get("old_file_days", 365)),
    }


def export_scan_errors_csv(
    config_path: str | Path | None = None,
    output_path: str | Path | None = None,
    scan_id: int | None = None,
) -> Path:
    config = load_config(config_path, prepare_test_data=False)
    cache = StorageCache(config["database_path"])
    try:
        scan_id = scan_id or cache.latest_scan_id()
        if scan_id is None:
            raise RuntimeError("No scan found.")
        report_dir = Path(config["report_dir"])
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = Path(output_path) if output_path else report_dir / f"scan_errors_{scan_id}_{stamp}.csv"
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".storage-export-") as folder:
            staged = Path(folder) / "scan_errors.csv"
            write_csv(
                staged,
                cache.iter_error_rows(scan_id),
                ["path", "phase", "severity", "error_type", "error_message", "created_at"],
            )
            return _publish_file(staged, output, automatic=not output_path)
    finally:
        cache.close()


def write_csv(path: Path, rows: Iterable[dict[str, Any]], columns: list[str]) -> None:
    with path.open("x", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(spreadsheet_safe_row(row) for row in rows)


def spreadsheet_safe_value(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(SPREADSHEET_FORMULA_PREFIXES):
        return "'" + value
    return value


def spreadsheet_safe_row(row: dict[str, Any]) -> dict[str, Any]:
    return {key: spreadsheet_safe_value(value) for key, value in row.items()}


def safe_file_name(name: str) -> str:
    cleaned = "".join(char if char.isalnum() else "_" for char in name.lower())
    return "_".join(part for part in cleaned.split("_") if part)


def summary_rows_for(
    scan: dict[str, Any],
    metrics: dict[str, Any],
    error_count: int,
    config: dict[str, Any],
) -> list[tuple[str, Any]]:
    freshness, freshness_note = scan_freshness(scan)
    status = str(scan.get("status") or "unknown")
    if status == "complete":
        completeness = "Complete at scan time. Current source may change later."
    elif status == "complete_with_errors":
        completeness = "Completed with unreadable or failed items. Results are incomplete for those paths."
    elif status in {"cancelled", "stopped_by_user"}:
        completeness = "Cancelled by user. Results are partial and must not support cleanup decisions."
    elif status == "interrupted":
        completeness = "Interrupted. Results are partial; resume or run a new validation scan."
    elif status == "stale":
        completeness = "Stale. Source changed or became unavailable after saved scan state."
    else:
        completeness = "Failed or unknown state. Results are incomplete."
    return [
        ("Metric", "Value"),
        ("Scan ID", scan.get("id")),
        ("Mode", scan.get("mode")),
        ("Scan status", status),
        ("Result completeness", completeness),
        ("Source freshness", freshness),
        ("Freshness detail", freshness_note),
        ("Cache-derived hashes reused", int(scan.get("cache_hits") or 0)),
        ("Resumed from scan ID", scan.get("resumed_from_scan_id") or ""),
        ("Recovery note", scan.get("recovery_note") or ""),
        ("Started", scan.get("started_at")),
        ("Completed", scan.get("completed_at")),
        ("Total files scanned", metrics["total_files"]),
        ("Total scanned size", human_bytes(metrics["total_size"])),
        ("Total scanned bytes", metrics["total_size"]),
        ("Duplicate groups", metrics["duplicate_groups"]),
        ("Duplicate size to review", human_bytes(metrics["duplicate_review_bytes"])),
        ("Duplicate bytes to review", metrics["duplicate_review_bytes"]),
        ("Duplicate space involved", human_bytes(metrics["duplicate_involved_bytes"])),
        ("Biggest duplicate group", human_bytes(metrics["biggest_duplicate_group_bytes"])),
        ("Files already backed up on B", metrics["files_already_backed_up_on_b"]),
        ("Files on P also found on B", metrics["files_on_p_also_found_on_b"]),
        ("Files on P not found on B", metrics.get("files_on_p_not_found_on_b", 0)),
        ("Rows loaded into Excel tables", metrics.get("report_rows_loaded", metrics["total_files"])),
        ("Rows available for scan", metrics.get("report_rows_available", metrics["total_files"])),
        ("Large file threshold", human_bytes(metrics["large_file_threshold_bytes"])),
        ("Old file cutoff days", metrics["old_file_days"]),
        ("Scan errors / permission denied", error_count),
        ("Unreadable or filtered items skipped", int(scan.get("files_skipped") or 0)),
        ("Skip details suppressed after log cap", int(scan.get("skip_events_suppressed") or 0)),
        ("Safety", "Read-only. No delete, move, rename, or metadata change."),
        (
            "Safety guidance",
            "A matching hash is never proof that a file is safe to delete. Check backup completeness, source identity, and scan state manually.",
        ),
        ("Review wording", "Candidate for manual review only"),
        ("Database", config["database_path"]),
    ]


def write_summary(wb: Workbook, scan: dict[str, Any], metrics: dict[str, Any], error_count: int, config: dict[str, Any]) -> None:
    ws = wb.create_sheet("Summary")
    rows = summary_rows_for(scan, metrics, error_count, config)
    for row in rows:
        ws.append(tuple(spreadsheet_safe_value(value) for value in row))
    ws["A1"].font = Font(bold=True, color="FFFFFF")
    ws["B1"].font = Font(bold=True, color="FFFFFF")
    fill = PatternFill("solid", fgColor="1F2933")
    ws["A1"].fill = fill
    ws["B1"].fill = fill
    ws["B5"].comment = Comment("Partial, stale, cancelled, or failed results need a new validation scan.", "Codex")
    ws.freeze_panes = "A2"
    ws.column_dimensions["A"].width = 32
    ws.column_dimensions["B"].width = 80
    for cell in ws["B"]:
        cell.alignment = Alignment(wrap_text=True, vertical="top")


def write_table(
    wb: Workbook,
    title: str,
    rows: list[dict[str, Any]],
    columns: list[str],
    header_map: dict[str, str] | None = None,
) -> None:
    header_map = header_map or HEADERS
    ws = wb.create_sheet(safe_sheet_name(title))
    headers = [header_map.get(col, col) for col in columns]
    ws.append(headers)
    for row in rows:
        ws.append([spreadsheet_safe_value(row.get(col, "")) for col in columns])
    style_header(ws)
    ws.freeze_panes = "A2"
    if ws.max_row > 1:
        ws.auto_filter.ref = ws.dimensions
    set_widths(ws)
    for col_idx, col_name in enumerate(columns, start=1):
        if col_name in {"size", "total_bytes", "file_count", "age_days"}:
            for cell in ws.iter_cols(min_col=col_idx, max_col=col_idx, min_row=2):
                for item in cell:
                    item.number_format = "#,##0"
        if col_name in {"path", "folder", "labels", "error_message"}:
            for cell in ws.iter_cols(min_col=col_idx, max_col=col_idx, min_row=2):
                for item in cell:
                    item.alignment = Alignment(wrap_text=True, vertical="top")


def style_header(ws) -> None:
    fill = PatternFill("solid", fgColor="1F2933")
    font = Font(bold=True, color="FFFFFF")
    for cell in ws[1]:
        cell.fill = fill
        cell.font = font
        cell.alignment = Alignment(wrap_text=True, vertical="center")


def set_widths(ws) -> None:
    for col in range(1, ws.max_column + 1):
        letter = get_column_letter(col)
        max_len = 12
        for row in range(1, min(ws.max_row, 250) + 1):
            value = ws.cell(row=row, column=col).value
            if value is not None:
                max_len = max(max_len, min(len(str(value)) + 2, 80))
        ws.column_dimensions[letter].width = max_len


def safe_sheet_name(name: str) -> str:
    for char in "[]:*?/\\":
        name = name.replace(char, " ")
    return name[:31]
