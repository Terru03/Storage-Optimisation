import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from storage_optimiser.preflight import Severity, run_preflight


def preflight_config(root: Path) -> dict:
    return {
        "database_path": str(root / "app" / "cache.sqlite3"),
        "report_dir": str(root / "app" / "reports"),
        "backup_drive": "B",
        "portable_drive": "P",
        "include_network_drives": False,
        "include_system_folders": False,
        "scan_recycle_bin": False,
        "follow_symlinks": False,
        "large_scan_warning_gb": 1,
    }


class PreflightTests(unittest.TestCase):
    def test_missing_root_is_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            result = run_preflight("full", [str(root / "missing")], preflight_config(root))

        self.assertTrue(result.blocked)
        self.assertIn("root_missing", {item.code for item in result.findings})

    def test_duplicate_and_nested_roots_are_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            child = root / "child"
            child.mkdir()
            result = run_preflight(
                "full",
                [str(root), str(root), str(child)],
                preflight_config(root),
            )

        blocking_codes = {item.code for item in result.findings if item.severity == Severity.BLOCKING}
        self.assertEqual(blocking_codes, {"duplicate_root", "nested_root"})

    def test_full_system_drive_and_risky_settings_warn(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = preflight_config(root)
            config.update(
                {
                    "include_system_folders": True,
                    "scan_recycle_bin": True,
                    "follow_symlinks": True,
                }
            )
            with patch("storage_optimiser.preflight.is_system_drive_root", return_value=True):
                result = run_preflight("full", [str(root)], config)

        warning_codes = {item.code for item in result.findings if item.severity == Severity.WARNING}
        self.assertTrue(
            {"system_drive", "system_folders_enabled", "recycle_bin_enabled", "follow_symlinks_enabled"}
            <= warning_codes
        )

    def test_empty_accessible_root_is_ok(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            result = run_preflight("test", [str(root)], preflight_config(root))

        self.assertFalse(result.blocked)
        self.assertIn("root_accessible", {item.code for item in result.findings})

    def test_invalid_hash_settings_are_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = preflight_config(root)
            config.update(
                {
                    "hash_algorithm": "not-a-real-hash",
                    "partial_hash_bytes": 0,
                    "full_hash_chunk_bytes": 0,
                }
            )
            result = run_preflight("test", [str(root)], config)

        codes = {item.code for item in result.findings if item.severity == Severity.BLOCKING}
        self.assertEqual(
            codes,
            {"invalid_hash_algorithm", "invalid_partial_hash_bytes", "invalid_full_hash_chunk_bytes"},
        )

    def test_scanning_app_output_is_blocked_when_output_exclusion_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = preflight_config(root)
            config["include_app_generated_files"] = True
            result = run_preflight("full", [str(root)], config)

        self.assertIn("self_scanning_output", {item.code for item in result.findings})


if __name__ == "__main__":
    unittest.main()
