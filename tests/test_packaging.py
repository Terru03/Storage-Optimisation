import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from storage_optimiser.launcher import dashboard_arguments, run_smoke_test
from storage_optimiser.paths import ensure_packaged_test_data
from storage_optimiser.runtime import cli_command
from tools.verify_artifact import verify


class PackagingTests(unittest.TestCase):
    def test_dashboard_defaults_to_loopback_and_allows_explicit_override(self) -> None:
        dashboard = Path("dashboard.py")

        defaults = dashboard_arguments(dashboard)
        overridden = dashboard_arguments(
            dashboard, ["--server.address=192.0.2.10"]
        )

        self.assertIn("--server.address=127.0.0.1", defaults)
        self.assertNotIn("--server.address=127.0.0.1", overridden)
        self.assertEqual(overridden.count("--server.address=192.0.2.10"), 1)

    def test_source_smoke_uses_temp_data_and_exercises_reports(self) -> None:
        result = run_smoke_test()

        self.assertEqual(result["files_scanned"], 3)
        self.assertEqual(result["duplicate_groups"], 1)
        self.assertEqual(result["portable_on_backup"], 1)
        self.assertEqual(result["portable_not_on_backup"], 1)

    def test_frozen_background_command_relaunches_executable(self) -> None:
        with patch("storage_optimiser.runtime.FROZEN", True), patch(
            "storage_optimiser.runtime.sys.executable", "C:\\App\\StorageOptimisation.exe"
        ):
            command = cli_command("scan", "--mode", "test")

        self.assertEqual(
            command,
            ["C:\\App\\StorageOptimisation.exe", "--cli", "scan", "--mode", "test"],
        )

    def test_build_files_do_not_name_local_user_path(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for name in ("StorageOptimisation.spec", "build_windows.ps1", "build_windows.bat"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertNotIn("C:\\Users\\", text)

    def test_artifact_checker_finds_local_path_and_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            artifact = root / "artifact"
            artifact.mkdir()
            (artifact / "bad.pyc").write_bytes(str(root).encode("utf-8"))
            (artifact / "home.txt").write_text(str(Path.home()), encoding="utf-8")
            failures = verify(artifact, root)

        self.assertTrue(any("cache file" in item for item in failures))
        self.assertGreaterEqual(
            sum("local machine path embedded" in item for item in failures),
            2,
        )

    def test_artifact_checker_catches_original_and_resolved_windows_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            artifact = root / "artifact"
            artifact.mkdir()
            source = root / "RUNNER~1" / "project"
            resolved = root / "Runner Admin" / "project"
            home = root / "UserHome"
            (artifact / "short.txt").write_bytes(str(source).encode("utf-8"))
            (artifact / "expanded.txt").write_bytes(resolved.as_posix().encode("utf-16-le"))
            (artifact / "case.txt").write_bytes(str(home).encode("utf-8"))
            with patch("tools.verify_artifact.Path.home", return_value=home), patch.object(
                Path, "resolve", autospec=True, side_effect=lambda path: resolved if path == source else root / "userhome"
            ):
                failures = verify(artifact, source)

        self.assertCountEqual(failures, [
            "local machine path embedded: short.txt",
            "local machine path embedded: expanded.txt",
            "local machine path embedded: case.txt",
        ])

    def test_packaged_test_data_copies_only_to_app_test_folder(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bundle = root / "bundle"
            app_test_data = root / "app" / "test_data"
            other = root / "other"
            (bundle / "test_data").mkdir(parents=True)
            (bundle / "test_data" / "sample.bin").write_bytes(b"synthetic")
            with patch("storage_optimiser.paths.FROZEN", True), patch(
                "storage_optimiser.paths.BUNDLE_ROOT", bundle
            ), patch("storage_optimiser.paths.TEST_DATA_DIR", app_test_data):
                ensure_packaged_test_data({"test_paths": [str(other)]})
                self.assertFalse(other.exists())
                ensure_packaged_test_data({"test_paths": [str(app_test_data)]})

            self.assertEqual((app_test_data / "sample.bin").read_bytes(), b"synthetic")


if __name__ == "__main__":
    unittest.main()
