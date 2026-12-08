import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from storage_optimiser import scanner as scanner_module
from storage_optimiser.cache import StorageCache
from storage_optimiser.scan_control import read_log_tail, start_background_scan
from storage_optimiser.scanner import RateMeter, StorageScanner

from test_scanner_results import scanner_config


def make_pair_tree(root: Path, pairs: int, size: int = 4096) -> tuple[Path, Path]:
    backup = root / "files" / "B_reference"
    portable = root / "files" / "P_portable"
    backup.mkdir(parents=True)
    portable.mkdir(parents=True)
    for index in range(pairs):
        body = (f"file-{index:05d}-".encode() * size)[:size]
        (backup / f"b-{index:05d}.bin").write_bytes(body)
        (portable / f"p-{index:05d}.bin").write_bytes(body)
    return backup, portable


class HashEngineTests(unittest.TestCase):
    def test_heartbeat_keeps_coming_while_hashing_many_small_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup, portable = make_pair_tree(root, pairs=40, size=512)
            config = scanner_config(root)
            config["heartbeat_seconds"] = 1
            beats: list[tuple[float, str]] = []
            original_partial = scanner_module.partial_hash_file

            def slow_partial(*args, **kwargs):
                time.sleep(0.04)
                return original_partial(*args, **kwargs)

            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                scanner = StorageScanner(
                    config, cache, progress_callback=lambda payload: beats.append((time.monotonic(), payload["phase"]))
                )
                with patch("storage_optimiser.scanner.partial_hash_file", side_effect=slow_partial):
                    result = scanner.scan("backup_vs_portable", roots=[str(backup), str(portable)])
            finally:
                cache.close()

        hashing = [stamp for stamp, phase in beats if phase == "partial_hash"]
        self.assertGreaterEqual(len(hashing), 2)
        gaps = [later - earlier for earlier, later in zip(hashing, hashing[1:])]
        self.assertLess(max(gaps), 2.5)
        self.assertEqual(result["duplicate_groups"], 40)

    def test_each_drive_is_read_by_its_own_thread(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup, portable = make_pair_tree(root, pairs=6)
            threads_by_drive: dict[str, set[str]] = {"B": set(), "P": set()}
            original_full = scanner_module.full_hash_file

            def tracking_full(path, *args, **kwargs):
                drive = "B" if "B_reference" in str(path) else "P"
                threads_by_drive[drive].add(threading.current_thread().name)
                return original_full(path, *args, **kwargs)

            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                with patch("storage_optimiser.scanner.full_hash_file", side_effect=tracking_full):
                    result = StorageScanner(scanner_config(root), cache).scan(
                        "backup_vs_portable", roots=[str(backup), str(portable)]
                    )
                on_backup = cache.p_files_on_b_rows(result["scan_id"], "P", "B")
            finally:
                cache.close()

        self.assertEqual(result["duplicate_groups"], 6)
        self.assertEqual(len(on_backup), 6)
        self.assertTrue(all(name.startswith("hash-B") for name in threads_by_drive["B"]))
        self.assertTrue(all(name.startswith("hash-P") for name in threads_by_drive["P"]))

    def test_full_hash_step_reports_exact_byte_totals(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup, portable = make_pair_tree(root, pairs=3, size=10_000)
            payloads: list[dict] = []
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                StorageScanner(scanner_config(root), cache, progress_callback=payloads.append).scan(
                    "backup_vs_portable", roots=[str(backup), str(portable)]
                )
            finally:
                cache.close()

        full = [payload for payload in payloads if payload["phase"] == "full_hash"]
        self.assertTrue(full)
        self.assertEqual(full[0]["step"], 3)
        self.assertEqual(full[0]["step_total"], 6 * 10_000)
        partial = [payload for payload in payloads if payload["phase"] == "partial_hash"]
        self.assertEqual(partial[0]["step_total"], 6)
        self.assertEqual(partial[0]["step_unit"], "files")

    def test_live_duplicate_count_rises_during_full_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup, portable = make_pair_tree(root, pairs=5, size=2048)
            config = scanner_config(root)
            config["heartbeat_seconds"] = 1
            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                scanner = StorageScanner(config, cache)
                scanner.scan("backup_vs_portable", roots=[str(backup), str(portable)])
                live_groups = len([count for count in scanner.live_hash_counts.values() if count >= 2])
            finally:
                cache.close()
        self.assertEqual(live_groups, 5)

    def test_stop_during_hashing_cancels_cleanly_and_keeps_finished_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup, portable = make_pair_tree(root, pairs=30, size=512)
            config = scanner_config(root)
            stop_path = Path(config["stop_request_path"])
            calls = 0
            original_partial = scanner_module.partial_hash_file

            def stopping_partial(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 10:
                    stop_path.parent.mkdir(parents=True, exist_ok=True)
                    stop_path.write_text("{}", encoding="utf-8")
                time.sleep(0.02)
                return original_partial(*args, **kwargs)

            cache = StorageCache(root / "app" / "cache.sqlite3")
            try:
                with patch("storage_optimiser.scanner.partial_hash_file", side_effect=stopping_partial):
                    result = StorageScanner(config, cache).scan(
                        "backup_vs_portable", roots=[str(backup), str(portable)]
                    )
                scan = cache.scan_row(result["scan_id"])
                hashed = cache.conn.execute(
                    "SELECT COUNT(*) FROM files WHERE partial_hash IS NOT NULL"
                ).fetchone()[0]
            finally:
                cache.close()

        self.assertTrue(result["stopped"])
        self.assertEqual(scan["status"], "cancelled")
        self.assertGreater(hashed, 0)
        self.assertLess(calls, 60)
        self.assertEqual([t.name for t in threading.enumerate() if t.name.startswith("hash-")], [])

    def test_rate_meter_uses_recent_window(self) -> None:
        meter = RateMeter(window_seconds=10, min_span_seconds=1)
        meter.add(0, now=0)
        self.assertIsNone(meter.rate())
        meter.add(100, now=5)
        self.assertAlmostEqual(meter.rate(), 20.0)
        meter.add(100, now=20)
        meter.add(300, now=25)
        self.assertAlmostEqual(meter.rate(), 200 / 20)

    def test_background_scan_writes_worker_log(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = {
                "database_path": str(root / "data" / "cache.sqlite3"),
                "scan_control_path": str(root / "data" / "scan_control.json"),
                "stop_request_path": str(root / "data" / "stop_scan.json"),
                "progress_path": str(root / "data" / "scan_progress.json"),
            }
            preflight = Mock(blocked=False)
            preflight.to_dict.return_value = {}
            with patch("storage_optimiser.scan_control.ensure_app_dirs"), patch(
                "storage_optimiser.scan_control.scan_status", return_value={"status": "idle"}
            ), patch("storage_optimiser.scan_control.run_preflight", return_value=preflight), patch(
                "storage_optimiser.scan_control.subprocess.Popen", return_value=Mock(pid=4321)
            ) as popen:
                payload = start_background_scan("test", [str(root)], config)

            log_path = Path(payload["log_path"])
            self.assertTrue(log_path.exists())
            self.assertIn("Starting:", read_log_tail(log_path))
            control = json.loads(Path(config["scan_control_path"]).read_text(encoding="utf-8"))
            self.assertEqual(control["log_path"], str(log_path))
            self.assertIsNot(popen.call_args.kwargs["stdout"], None)


if __name__ == "__main__":
    unittest.main()
