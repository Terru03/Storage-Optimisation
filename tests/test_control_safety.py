import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from storage_optimiser import cli, scan_control
from storage_optimiser.launcher import smoke_config


class ControlSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = smoke_config(self.root)
        self.stop = Path(self.config["stop_request_path"])
        self.stop.parent.mkdir()
        self.files = self.root / "files"
        self.files.mkdir()

    def test_unrelated_stop_path_is_preserved_on_start_stop_and_failure(self) -> None:
        content = b'{"requested_at":"2026-12-11T02:00:00+00:00","reason":"unrelated"}'
        self.stop.write_bytes(content)
        with patch.object(scan_control, "launch_detached") as launch:
            result = scan_control.start_background_scan("test", [str(self.files)], self.config)
        launch.assert_not_called()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.stop.read_bytes(), content)
        self.assertNotEqual(scan_control.request_stop(self.config)["status"], "stopping")
        self.assertEqual(self.stop.read_bytes(), content)
        scan_control.mark_scan_done(self.config, "failed")
        self.assertEqual(self.stop.read_bytes(), content)

    def test_stop_is_repeatable_and_only_app_marker_gets_cleared(self) -> None:
        for _ in range(2):
            self.assertEqual(scan_control.request_stop(self.config)["status"], "stopping")
        self.assertTrue(self.stop.exists())
        scan_control.mark_scan_done(self.config, "cancelled")
        self.assertFalse(self.stop.exists())

    def test_cli_rejects_unsafe_stop_file_before_scanning(self) -> None:
        self.stop.write_bytes(b"personal data")
        argv = ["cli", "scan", "--mode", "test"]
        with patch.object(cli, "load_config", return_value=self.config), patch("sys.argv", argv), patch.object(
            cli.StorageScanner, "scan"
        ) as scan, self.assertRaises(SystemExit) as failure:
            cli.main()
        self.assertEqual(failure.exception.code, 2)
        scan.assert_not_called()
        self.assertEqual(self.stop.read_bytes(), b"personal data")

    def test_background_worker_honours_stop_requested_during_startup(self) -> None:
        scan_control.request_stop(self.config)
        with patch.object(scan_control, "launch_detached", return_value=Mock(pid=1234)) as launch:
            scan_control.start_background_scan("test", [str(self.files)], self.config)
        self.assertFalse(self.stop.exists())
        scan_control.request_stop(self.config)
        argv = ["cli", *launch.call_args.args[0][3:]]
        with patch.object(cli, "load_config", return_value=self.config), patch("sys.argv", argv):
            cli.main()
        self.assertEqual(scan_control.read_json(self.config["scan_control_path"])["status"], "cancelled")
        self.assertFalse(self.stop.exists())

    def test_rotation_prunes_only_recognised_worker_logs(self) -> None:
        directory = scan_control.worker_log_dir(self.config)
        directory.mkdir()
        other = [directory / name for name in (
            "scan-personal.log", "scan-20260101-010101.log", f"scan-20260101-010101-{'a' * 32}.log",
        )]
        for path in other:
            path.write_bytes(b"preserve")
        with patch.object(scan_control, "launch_detached", return_value=Mock(pid=1234)):
            result = scan_control.start_background_scan("test", [str(self.files)], self.config)
        ours = Path(result["log_path"])
        self.assertTrue(ours.exists())
        scan_control.new_worker_log_path(self.config, keep=1)
        self.assertFalse(ours.exists())
        for path in other:
            self.assertEqual(path.read_bytes(), b"preserve")
