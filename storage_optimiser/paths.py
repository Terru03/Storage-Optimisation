import os
import shutil
import sys
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[1]
FROZEN = bool(getattr(sys, "frozen", False))
BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", SOURCE_ROOT)).resolve()
EXECUTABLE_DIR = Path(sys.executable).resolve().parent if FROZEN else SOURCE_ROOT
if FROZEN:
    default_home = Path(os.environ.get("LOCALAPPDATA", EXECUTABLE_DIR)) / "StorageOptimisation"
    PROJECT_ROOT = Path(os.environ.get("STORAGE_OPTIMISER_HOME", default_home)).resolve()
else:
    # Source runs keep data in the repo unless a separate home is set (handy for test copies).
    PROJECT_ROOT = Path(os.environ.get("STORAGE_OPTIMISER_HOME", SOURCE_ROOT)).resolve()
DATA_DIR = PROJECT_ROOT / "data"
REPORT_DIR = PROJECT_ROOT / "reports"
TEST_DATA_DIR = PROJECT_ROOT / "test_data"


def ensure_packaged_test_data(config: dict) -> None:
    """Copy bundled synthetic data only to the packaged app-owned test folder."""
    if not FROZEN:
        return
    configured_test_dirs = {
        Path(str(path)).resolve() for path in config.get("test_paths", [])
    }
    if TEST_DATA_DIR.resolve() not in configured_test_dirs:
        return
    bundled_test_data = BUNDLE_ROOT / "test_data"
    if not bundled_test_data.exists():
        return
    TEST_DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not any(TEST_DATA_DIR.iterdir()):
        shutil.copytree(bundled_test_data, TEST_DATA_DIR, dirs_exist_ok=True)


def ensure_app_dirs(config: dict | None = None) -> None:
    if config is None:
        data_dir = DATA_DIR
        report_dir = REPORT_DIR
        test_dirs = [TEST_DATA_DIR]
    else:
        data_paths = [
            Path(str(config[key])).parent
            for key in ("database_path", "progress_path", "scan_control_path", "stop_request_path")
            if config.get(key)
        ]
        data_dir = data_paths[0] if data_paths else DATA_DIR
        report_dir = Path(str(config.get("report_dir") or (data_dir / "reports")))
        test_dirs = [Path(str(path)) for path in config.get("test_paths", [])]
        for path in data_paths:
            path.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    for path in test_dirs:
        path.mkdir(parents=True, exist_ok=True)
    if config is not None:
        ensure_packaged_test_data(config)
