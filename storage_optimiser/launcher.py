import argparse
import ctypes
import json
import os
import sys
import tempfile
from pathlib import Path

from storage_optimiser.paths import BUNDLE_ROOT


def hide_console_window() -> None:
    if os.name != "nt":
        return
    try:
        window = ctypes.windll.kernel32.GetConsoleWindow()
        if window:
            ctypes.windll.user32.ShowWindow(window, 0)
    except Exception:
        return


def smoke_config(root: Path) -> dict:
    files = root / "files"
    return {
        "backup_drive": "B",
        "portable_drive": "P",
        "database_path": str(root / "app" / "storage_cache.sqlite3"),
        "progress_path": str(root / "app" / "scan_progress.json"),
        "scan_control_path": str(root / "app" / "scan_control.json"),
        "stop_request_path": str(root / "app" / "stop_scan.json"),
        "report_dir": str(root / "reports"),
        "test_paths": [str(files)],
        "test_drive_aliases": {
            str(files / "B_reference"): "B",
            str(files / "P_portable"): "P",
        },
        "include_app_generated_files": False,
        "include_network_drives": False,
        "include_system_folders": False,
        "scan_recycle_bin": False,
        "follow_symlinks": False,
        "partial_hash_bytes": 64,
        "full_hash_chunk_bytes": 1024,
        "hash_progress_bytes": 1024,
        "hash_commit_every_files": 1,
        "hash_algorithm": "sha256",
        "commit_every_files": 1,
        "max_skip_events": 100,
        "large_scan_warning_gb": 500,
        "min_output_free_mb": 1,
        "large_file_threshold_mb": 1,
        "old_file_days": 365,
        "report_max_rows_per_sheet": 1000,
        "media_only_extensions": [".bin"],
        "possible_old_editing_extensions": [],
        "excluded_folder_names": ["windows", "$recycle.bin"],
        "excluded_path_fragments": [],
        "excluded_path_patterns": [],
    }


def run_smoke_test() -> dict[str, int | str]:
    from storage_optimiser.cache import StorageCache
    from storage_optimiser.preflight import run_preflight
    from storage_optimiser.reports import export_csv_report, export_excel_report
    from storage_optimiser.scanner import StorageScanner

    with tempfile.TemporaryDirectory(prefix="storage-optimisation-smoke-") as temp_dir:
        root = Path(temp_dir).resolve()
        backup = root / "files" / "B_reference"
        portable = root / "files" / "P_portable"
        backup.mkdir(parents=True)
        portable.mkdir(parents=True)
        (backup / "archive.bin").write_bytes(b"same bytes")
        (portable / "renamed_ședință_测试.bin").write_bytes(b"same bytes")
        (portable / "not_on_backup.bin").write_bytes(b"portable only")
        config = smoke_config(root)
        preflight = run_preflight("backup_vs_portable", [str(backup), str(portable)], config)
        if preflight.blocked:
            raise RuntimeError(f"Smoke preflight blocked: {preflight.to_dict()}")
        cache = StorageCache(config["database_path"])
        try:
            result = StorageScanner(config, cache).scan(
                "backup_vs_portable",
                roots=[str(backup), str(portable)],
                recovery="restart",
            )
            on_backup = cache.p_files_on_b_rows(result["scan_id"], "P", "B")
            not_on_backup = cache.p_files_not_on_b_rows(result["scan_id"], "P", "B")
        finally:
            cache.close()
        config_path = root / "config.json"
        config_path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
        csv_dir = export_csv_report(config_path, scan_id=result["scan_id"])
        excel_path = export_excel_report(config_path, scan_id=result["scan_id"])
        expected = [csv_dir / "summary.csv", csv_dir / "duplicate_files.csv", excel_path]
        if result["duplicate_groups"] != 1 or len(on_backup) != 1 or len(not_on_backup) != 1:
            raise RuntimeError(f"Smoke result mismatch: {result}")
        if not all(path.exists() and root in path.resolve().parents for path in expected):
            raise RuntimeError("Smoke reports escaped temp root or were not created")
        return {
            "scan_id": int(result["scan_id"]),
            "files_scanned": int(result["files_scanned"]),
            "duplicate_groups": int(result["duplicate_groups"]),
            "portable_on_backup": len(on_backup),
            "portable_not_on_backup": len(not_on_backup),
        }


def dashboard_arguments(dashboard: Path, extra_args: list[str] | None = None) -> list[str]:
    extra_args = extra_args or []
    defaults = [
        "--server.address=127.0.0.1",
        "--server.headless=false",
        "--server.fileWatcherType=none",
        "--browser.gatherUsageStats=false",
        "--global.developmentMode=false",
    ]
    overridden = {item.split("=", 1)[0] for item in extra_args if item.startswith("--")}
    defaults = [item for item in defaults if item.split("=", 1)[0] not in overridden]
    return [
        "streamlit",
        "run",
        str(dashboard),
        *defaults,
        *extra_args,
    ]


def run_dashboard(extra_args: list[str] | None = None) -> None:
    dashboard = BUNDLE_ROOT / "storage_optimiser" / "dashboard.py"
    if not dashboard.exists():
        raise RuntimeError(f"Dashboard resource missing: {dashboard}")
    hide_console_window()
    from streamlit.web import cli as streamlit_cli

    sys.argv = dashboard_arguments(dashboard, extra_args)
    raise SystemExit(streamlit_cli.main())


def main() -> None:
    parser = argparse.ArgumentParser(description="Storage Optimisation packaged launcher")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--cli", action="store_true")
    args, remainder = parser.parse_known_args()
    if args.smoke_test:
        result = run_smoke_test()
        print("PACKAGING_SMOKE_OK " + json.dumps(result, sort_keys=True))
        return
    if args.cli:
        from storage_optimiser.cli import main as cli_main

        sys.argv = ["storage-optimisation", *remainder]
        cli_main()
        return
    run_dashboard(remainder)


if __name__ == "__main__":
    main()
