import ctypes
import hashlib
import os
import shutil
import sqlite3
import stat as stat_mode
import threading
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .cache import StorageCache
from .config import drive_for_path
from .models import FileRecord
from .paths import ensure_app_dirs
from .preflight import scan_state_error, snapshot_roots
from .recovery import RecoveryAction, assess_recovery, source_states_match
from .scan_control import stop_requested, write_json

ProgressCallback = Callable[[dict], None]

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_OFFLINE = 0x1000
DRIVE_TYPE_NAMES = {
    DRIVE_REMOVABLE: "removable",
    DRIVE_FIXED: "fixed",
    DRIVE_REMOTE: "network",
}


class ScanStopped(Exception):
    pass


class FileChangedDuringScan(OSError):
    pass


SCAN_STEPS = {
    "indexing": (1, "Listing files"),
    "partial_hash": (2, "Quick-checking same-size files"),
    "full_hash": (3, "Comparing full file contents"),
}
SCAN_STEP_COUNT = len(SCAN_STEPS)

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def keep_system_awake(enabled: bool) -> None:
    """Ask Windows not to sleep while a scan runs. Display may still turn off."""
    if os.name != "nt":
        return
    try:
        flags = ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if enabled else 0)
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        return


class RateMeter:
    """Recent throughput over a sliding window, so ETA follows current speed."""

    def __init__(self, window_seconds: float = 90.0, min_span_seconds: float = 5.0):
        self.window_seconds = window_seconds
        self.min_span_seconds = min_span_seconds
        self.samples: deque[tuple[float, float]] = deque()

    def add(self, value: float, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if self.samples and now - self.samples[-1][0] < 0.5:
            self.samples[-1] = (self.samples[-1][0], float(value))
            return
        self.samples.append((now, float(value)))
        while len(self.samples) > 2 and now - self.samples[1][0] >= self.window_seconds:
            self.samples.popleft()

    def rate(self) -> float | None:
        if len(self.samples) < 2:
            return None
        (start_time, start_value), (end_time, end_value) = self.samples[0], self.samples[-1]
        span = end_time - start_time
        if span < self.min_span_seconds:
            return None
        return max(0.0, (end_value - start_value) / span)


def format_bytes(num: int | float) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} PB"


def discover_windows_drive_details(include_network: bool = False) -> list[dict[str, str]]:
    drives: list[dict[str, str]] = []
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for index in range(26):
            if bitmask & (1 << index):
                letter = chr(65 + index)
                root = f"{letter}:\\"
                drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)
                allowed = drive_type in (DRIVE_REMOVABLE, DRIVE_FIXED)
                if include_network and drive_type == DRIVE_REMOTE:
                    allowed = True
                if allowed:
                    drives.append(
                        {
                            "drive": letter,
                            "root": root,
                            "type": DRIVE_TYPE_NAMES.get(drive_type, "unknown"),
                        }
                    )
    except Exception:
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = f"{letter}:\\"
            if Path(root).exists():
                drives.append({"drive": letter, "root": root, "type": "unknown"})
    return drives


def discover_windows_drives(include_network: bool = False) -> list[str]:
    return [detail["root"] for detail in discover_windows_drive_details(include_network)]


def make_digest(algorithm: str = "sha256"):
    try:
        return hashlib.new(algorithm)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}") from exc


def partial_hash_file(
    path: str,
    size: int,
    chunk_size: int,
    algorithm: str = "sha256",
    stop_callback: Callable[[], None] | None = None,
    expected: os.stat_result | None = None,
) -> str:
    if chunk_size <= 0:
        raise ValueError("Partial hash chunk size must be greater than zero")
    digest = make_digest(algorithm)
    with open(path, "rb") as handle:
        opened = checked_handle_version(handle.fileno(), expected) if expected is not None else None
        if size <= chunk_size * 3:
            ranges = [(0, size)]
        else:
            middle = (size // 2) - (chunk_size // 2)
            ranges = [(0, chunk_size), (middle, chunk_size), (size - chunk_size, chunk_size)]
        for offset, length in ranges:
            if stop_callback:
                stop_callback()
            if offset:
                handle.seek(offset)
            sample = handle.read(length)
            if len(sample) != length:
                raise FileChangedDuringScan("File could not be sampled in full.")
            digest.update(sample)
        if opened is not None and not same_file_version(opened, os.fstat(handle.fileno())):
            raise FileChangedDuringScan("File changed during sampling.")
    digest.update(str(size).encode("ascii"))
    return digest.hexdigest()


def full_hash_file(
    path: str,
    chunk_size: int = 1024 * 1024 * 4,
    progress_callback: Callable[[int], None] | None = None,
    stop_callback: Callable[[], None] | None = None,
    progress_bytes: int = 16 * 1024 * 1024,
    progress_seconds: float = 5.0,
    algorithm: str = "sha256",
    expected: os.stat_result | None = None,
) -> str:
    if chunk_size <= 0:
        raise ValueError("Full hash chunk size must be greater than zero")
    digest = make_digest(algorithm)
    bytes_read = 0
    next_emit = max(chunk_size, int(progress_bytes))
    last_emit = time.monotonic()
    with open(path, "rb") as handle:
        opened = checked_handle_version(handle.fileno(), expected) if expected is not None else None
        while True:
            if stop_callback:
                stop_callback()
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            bytes_read += len(chunk)
            if progress_callback and (
                bytes_read >= next_emit or time.monotonic() - last_emit >= max(0.1, progress_seconds)
            ):
                progress_callback(bytes_read)
                next_emit += max(chunk_size, int(progress_bytes))
                last_emit = time.monotonic()
        if opened is not None and (
            bytes_read != opened.st_size or not same_file_version(opened, os.fstat(handle.fileno()))
        ):
            raise FileChangedDuringScan("File changed or could not be read in full.")
    return digest.hexdigest()


def normalize_path_text(path: str) -> str:
    text = str(path)
    if text.startswith("\\\\?\\UNC\\"):
        return "\\\\" + text[8:]
    if text.startswith("\\\\?\\"):
        return text[4:]
    return text


def path_for_io(path: str) -> str:
    text = normalize_path_text(path)
    if os.name != "nt" or text.startswith("\\\\?\\"):
        return text
    if text.startswith("\\\\"):
        return "\\\\?\\UNC\\" + text.lstrip("\\")
    if len(text) >= 240:
        return "\\\\?\\" + text
    return text


def file_identity(info: os.stat_result) -> str | None:
    # Windows DirEntry.stat may omit the file index. Never trust a cache hit without it.
    if not info.st_ino:
        return None
    return f"{info.st_dev}:{info.st_ino}:{info.st_ctime_ns}"


def regular_local_file(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return stat_mode.S_ISREG(info.st_mode) and not attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)


def _same_file_metadata(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        regular_local_file(after)
        and os.path.samestat(before, after)
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
    )


def same_file_version(before: os.stat_result, after: os.stat_result) -> bool:
    """Compare two path stats or two handle stats, including their change timestamps."""
    return _same_file_metadata(before, after) and before.st_ctime_ns == after.st_ctime_ns


def checked_handle_version(fd: int, expected: os.stat_result) -> os.stat_result:
    opened = os.fstat(fd)
    # CPython 3.12 on Windows exposes creation time in stat().st_ctime_ns
    # and change time in fstat().st_ctime_ns. Compare creation times across
    # APIs, then compare change times on the same handle after reading.
    if os.name == "nt" and hasattr(expected, "st_birthtime_ns"):
        matches = _same_file_metadata(expected, opened) and expected.st_birthtime_ns == opened.st_birthtime_ns
    else:
        matches = same_file_version(expected, opened)
    if not matches:
        raise FileChangedDuringScan("Opened file differs from the expected file.")
    return opened


class StorageScanner:
    def __init__(
        self,
        config: dict,
        cache: StorageCache | None,
        progress_callback: ProgressCallback | None = None,
    ):
        self.config = config
        self.cache = cache
        self.progress_callback = progress_callback
        self.progress_path = Path(config["progress_path"])
        self.errors = 0
        self.groups_found = 0
        self.estimated_space_involved = 0
        self.total_root_used_bytes = 0
        self.files_discovered = 0
        self.files_indexed = 0
        self.files_skipped = 0
        self.files_hashed = 0
        self.partial_hash_candidates = 0
        self.full_hash_candidates = 0
        self.cache_hits = 0
        self.reuse_hashes = True
        self.current_file = ""
        self.last_error_path = ""
        self.last_error_phase = ""
        self.last_error_message = ""
        self.largest_skipped_size = 0
        self.pending_errors: list[tuple[int, str, str, str, str, str]] = []
        self.started_monotonic = 0.0
        self.started_at = ""
        self.last_emit_monotonic = 0.0
        self.last_db_progress_monotonic = 0.0
        self.last_db_phase = ""
        self.visited_directories: set[tuple[int, int] | str] = set()
        self.skip_events_recorded = 0
        self.skip_events_suppressed = 0
        self.recovery_note = ""
        self.resumed_from_scan_id: int | None = None
        self.stats: dict = {"files_scanned": 0, "bytes_scanned": 0}
        self.step_phase = ""
        self.step_total = 0
        self.step_done = 0
        self.step_rate = RateMeter()
        self.inflight_bytes = 0
        self.inflight_lock = threading.Lock()
        self.active_files: dict[str, str] = {}
        self.live_hash_counts: dict[tuple[int, str], int] = {}
        self.live_hardlinks: set[str] = set()
        self.last_stop_check_monotonic = 0.0

    def scan(
        self,
        mode: str = "test",
        roots: list[str] | None = None,
        recovery: str = "auto",
    ) -> dict:
        if self.cache is None:
            raise ValueError("A storage cache is required to run a scan.")
        issue = scan_state_error(self.config)
        if issue:
            raise ValueError(issue)
        ensure_app_dirs(self.config)
        self.reset_runtime_state()
        roots = self.resolve_roots(mode, roots)
        self.total_root_used_bytes = self.estimate_roots_used(roots)
        source_state_start = snapshot_roots(roots)
        recovery_plan = (
            assess_recovery(self.cache, mode, roots, current_state=source_state_start)
            if recovery != "restart" else None
        )
        self.reuse_hashes = recovery_plan is not None and not recovery_plan.source_changed
        if recovery == "resume" and (
            recovery_plan is None or recovery_plan.action != RecoveryAction.RESUME
        ):
            raise RuntimeError("No compatible incomplete scan can be resumed. Use recovery=restart.")
        resumed_from = (
            recovery_plan.scan_id
            if recovery_plan is not None and recovery_plan.action == RecoveryAction.RESUME
            else None
        )
        recovery_note = recovery_plan.message if recovery_plan is not None else "New validation scan requested."
        self.recovery_note = recovery_note
        self.resumed_from_scan_id = resumed_from
        scan_id = self.cache.start_scan(
            mode,
            roots,
            source_state=source_state_start,
            resumed_from_scan_id=resumed_from,
            recovery_note=recovery_note,
        )
        stats = {
            "scan_id": scan_id,
            "mode": mode,
            "files_scanned": 0,
            "bytes_scanned": 0,
            "duplicate_groups": 0,
            "duplicate_review_bytes": 0,
            "duplicate_involved_bytes": 0,
            "biggest_duplicate_group_bytes": 0,
            "errors": 0,
        }
        self.stats = stats
        if self.config.get("prevent_sleep_during_scan", True):
            keep_system_awake(True)
        try:
            return self._run_scan(scan_id, mode, roots, stats, source_state_start)
        finally:
            if self.config.get("prevent_sleep_during_scan", True):
                keep_system_awake(False)

    def _run_scan(
        self, scan_id: int, mode: str, roots: list[str], stats: dict, source_state_start: dict
    ) -> dict:
        self.begin_step("indexing", self.total_root_used_bytes)
        try:
            self.emit(
                scan_id,
                mode,
                "discovering",
                current_drive="",
                current_folder="",
                files_scanned=0,
                bytes_scanned=0,
                root_used_bytes=self.total_root_used_bytes,
            )
            for root in roots:
                self.raise_if_stopped()
                self.walk_root(root, scan_id, stats)
                self.safe_commit(scan_id, "indexing")
            self.raise_if_stopped()
            self.hash_candidates(scan_id, mode, stats)
            self.step_phase = ""
            self.emit(
                scan_id,
                mode,
                "writing_summaries",
                files_scanned=stats["files_scanned"],
                bytes_scanned=stats["bytes_scanned"],
                duplicate_groups_found=self.groups_found,
                estimated_space_involved=self.estimated_space_involved,
                progress_ratio=0.99,
            )
            duplicate_stats = self.cache.duplicate_stats(scan_id)
            stats.update(duplicate_stats)
            self.groups_found = int(duplicate_stats["duplicate_groups"])
            self.estimated_space_involved = int(duplicate_stats["duplicate_involved_bytes"])
            try:
                self.cache.optimize()
            except sqlite3.Error as exc:
                self.record_error(scan_id, self.current_file, "database", type(exc).__name__, str(exc))
            source_state_end = snapshot_roots(roots)
            # Recovery already checks scans with errors. Do not label a silent
            # drive swap as a clean finish or reuse its work on the next scan.
            if not self.errors and not source_states_match(source_state_start, source_state_end):
                self.record_error(
                    scan_id, " | ".join(roots), "writing_summaries", "SourceChangedDuringScan",
                    "A source root changed or became unavailable. Run a fresh scan.",
                    skipped_file=False,
                )
            status = "complete_with_errors" if self.errors else "complete"
            stats.update(self.runtime_stats(stats))
            self.cache.finish_scan(scan_id, stats, status, source_state=source_state_end)
            self.emit(scan_id, mode, status, **self.progress_stats(stats), progress_ratio=1.0)
            return stats
        except KeyboardInterrupt:
            stats.update(self.runtime_stats(stats))
            stats["stopped"] = True
            stats["cancelled"] = True
            self.cache.finish_scan(scan_id, stats, "cancelled", source_state=snapshot_roots(roots))
            self.emit(scan_id, mode, "cancelled", **self.progress_stats(stats), progress_ratio=1.0)
            raise
        except ScanStopped:
            stats.update(self.runtime_stats(stats))
            stats["stopped"] = True
            stats["cancelled"] = True
            duplicate_stats = self.cache.duplicate_stats(scan_id)
            stats.update(duplicate_stats)
            self.cache.finish_scan(scan_id, stats, "cancelled", source_state=snapshot_roots(roots))
            self.emit(scan_id, mode, "cancelled", **self.progress_stats(stats), progress_ratio=1.0)
            return stats
        except Exception as exc:
            self.record_error(scan_id, self.current_file, "fatal", type(exc).__name__, str(exc))
            stats.update(self.runtime_stats(stats))
            self.cache.finish_scan(scan_id, stats, "failed", source_state=snapshot_roots(roots))
            self.emit(scan_id, mode, "failed", error=str(exc), **self.progress_stats(stats), progress_ratio=1.0)
            raise

    def reset_runtime_state(self) -> None:
        self.errors = 0
        self.groups_found = 0
        self.estimated_space_involved = 0
        self.files_discovered = 0
        self.files_indexed = 0
        self.files_skipped = 0
        self.files_hashed = 0
        self.partial_hash_candidates = 0
        self.full_hash_candidates = 0
        self.cache_hits = 0
        self.current_file = ""
        self.last_error_path = ""
        self.last_error_phase = ""
        self.last_error_message = ""
        self.largest_skipped_size = 0
        self.pending_errors = []
        self.started_monotonic = time.monotonic()
        self.started_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        self.last_emit_monotonic = 0.0
        self.last_db_progress_monotonic = 0.0
        self.last_db_phase = ""
        self.visited_directories = set()
        self.skip_events_recorded = 0
        self.skip_events_suppressed = 0
        self.recovery_note = ""
        self.resumed_from_scan_id = None
        self.stats = {"files_scanned": 0, "bytes_scanned": 0}
        self.step_phase = ""
        self.step_total = 0
        self.step_done = 0
        self.step_rate = RateMeter()
        self.inflight_bytes = 0
        self.active_files = {}
        self.live_hash_counts = {}
        self.live_hardlinks.clear()
        self.last_stop_check_monotonic = 0.0

    def roots_for_mode(self, mode: str) -> list[str]:
        if mode == "test":
            return [str(Path(path)) for path in self.config.get("test_paths", [])]
        if mode == "backup_vs_portable":
            return [
                f"{self.config.get('backup_drive', 'B')}:\\",
                f"{self.config.get('portable_drive', 'P')}:\\",
            ]
        if mode not in {"media_only", "full"}:
            raise ValueError("mode must be test, backup_vs_portable, media_only, or full")
        drives = discover_windows_drives(bool(self.config.get("include_network_drives", False)))
        allowlist = [str(item).rstrip(":\\").upper() for item in self.config.get("drive_allowlist", [])]
        if allowlist:
            drives = [root for root in drives if root.rstrip("\\").rstrip(":").upper() in allowlist]
        return drives

    def resolve_roots(self, mode: str, explicit_roots: list[str] | None = None) -> list[str]:
        if explicit_roots is None:
            return self.roots_for_mode(mode)
        roots: list[str] = []
        seen: set[str] = set()
        for root in explicit_roots:
            text = str(root).strip()
            if not text:
                continue
            key = normalize_path_text(text).casefold().rstrip("\\/")
            if key and key not in seen:
                seen.add(key)
                roots.append(text)
        if not roots:
            raise ValueError("At least one scan root is required")
        return roots

    def skip_dir_reason(self, entry: os.DirEntry) -> str | None:
        name = entry.name.casefold()
        path_text = normalize_path_text(entry.path).casefold()
        if not self.config.get("scan_recycle_bin", False) and name == "$recycle.bin".casefold():
            return "Recycle Bin skipped by config"
        if not self.config.get("include_system_folders", False):
            if name in set(self.config.get("excluded_folder_names", [])):
                return "Excluded folder name"
            for fragment in self.config.get("excluded_path_fragments", []):
                if fragment and fragment in path_text:
                    return "Excluded path fragment"
        for pattern in self.config.get("excluded_path_patterns", []):
            if pattern and fnmatchcase(path_text, str(pattern).casefold()):
                return "Excluded path pattern"
        return None

    def skip_file_reason(self, entry: os.DirEntry, stat_result: os.stat_result) -> str | None:
        name = entry.name.casefold()
        path_text = normalize_path_text(entry.path).casefold()
        if not self.config.get("include_system_folders", False):
            if name in set(self.config.get("excluded_folder_names", [])):
                return "Excluded system file"
            for fragment in self.config.get("excluded_path_fragments", []):
                if fragment and fragment in path_text:
                    return "Excluded path fragment"
        for pattern in self.config.get("excluded_path_patterns", []):
            if pattern and fnmatchcase(path_text, str(pattern).casefold()):
                return "Excluded path pattern"
        attributes = int(getattr(stat_result, "st_file_attributes", 0) or 0)
        if attributes & FILE_ATTRIBUTE_OFFLINE:
            return "Offline cloud placeholder"
        skip_above_mb = int(self.config.get("skip_files_above_mb", 0) or 0)
        if skip_above_mb and int(stat_result.st_size) > skip_above_mb * 1024 * 1024:
            return f"Skipped above configured {skip_above_mb} MB metadata-only limit"
        return None

    def should_scan_file(self, path: str, mode: str) -> bool:
        if mode != "media_only":
            return True
        extension = Path(path).suffix.lower()
        return extension in set(self.config.get("media_only_extensions", []))

    def walk_root(self, root: str, scan_id: int, stats: dict) -> None:
        root_path = Path(root)
        if not root_path.exists():
            self.record_error(scan_id, root, "discovering", "MissingPath", "Path does not exist")
            return
        try:
            root_stat = os.lstat(path_for_io(str(root_path)))
            root_attributes = int(getattr(root_stat, "st_file_attributes", 0) or 0)
            if not self.config.get("follow_symlinks", False) and (
                root_path.is_symlink() or root_attributes & FILE_ATTRIBUTE_REPARSE_POINT
            ):
                self.record_skip(scan_id, root, "discovering", "SkippedReparseRoot", "Root reparse point skipped by config")
                return
        except (OSError, UnicodeError, ValueError) as exc:
            self.record_error(scan_id, root, "discovering", type(exc).__name__, str(exc))
            return
        commit_every = max(1, int(self.config.get("commit_every_files", 250)))
        stack = [str(root_path)]
        while stack:
            self.raise_if_stopped()
            folder = stack.pop()
            try:
                identity = self.directory_identity(folder)
            except (OSError, UnicodeError, ValueError) as exc:
                self.record_error(scan_id, folder, "discovering", type(exc).__name__, str(exc))
                continue
            if identity in self.visited_directories:
                self.record_skip(scan_id, folder, "discovering", "SkippedDirectoryLoop", "Directory target was already visited")
                continue
            self.visited_directories.add(identity)
            current_drive = drive_for_path(folder, self.config)
            self.maybe_emit_heartbeat(scan_id, stats["mode"], "indexing", stats, current_drive, folder)
            try:
                with os.scandir(path_for_io(folder)) as entries:
                    for entry in entries:
                        self.raise_if_stopped()
                        self.maybe_emit_heartbeat(scan_id, stats["mode"], "indexing", stats, current_drive, folder)
                        try:
                            if entry.is_symlink() and not self.config.get("follow_symlinks", False):
                                self.record_skip(scan_id, normalize_path_text(entry.path), "discovering", "SkippedSymlink", "Symlink skipped by config")
                                continue
                            entry_stat = entry.stat(follow_symlinks=False)
                            attributes = int(getattr(entry_stat, "st_file_attributes", 0) or 0)
                            if attributes & FILE_ATTRIBUTE_REPARSE_POINT and not self.config.get("follow_symlinks", False):
                                self.record_skip(scan_id, normalize_path_text(entry.path), "discovering", "SkippedReparsePoint", "Reparse point skipped by config")
                                continue
                            if entry.is_dir(follow_symlinks=bool(self.config.get("follow_symlinks", False))):
                                skip_reason = self.skip_dir_reason(entry)
                                if skip_reason:
                                    self.record_skip(scan_id, normalize_path_text(entry.path), "discovering", "SkippedFolder", skip_reason)
                                    continue
                                stack.append(normalize_path_text(entry.path))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            self.files_discovered += 1
                            self.current_file = normalize_path_text(entry.path)
                            if not self.should_scan_file(entry.path, stats["mode"]):
                                self.record_skip(scan_id, normalize_path_text(entry.path), "indexing", "SkippedExtension", "File extension skipped by scan mode")
                                continue
                            stat = entry_stat
                            skip_reason = self.skip_file_reason(entry, stat)
                            if skip_reason:
                                self.record_skip(
                                    scan_id,
                                    normalize_path_text(entry.path),
                                    "indexing",
                                    "SkippedFile",
                                    skip_reason,
                                    size=int(stat.st_size),
                                )
                                continue
                            path = str(Path(normalize_path_text(entry.path)))
                            hash_algorithm = str(self.config.get("hash_algorithm", "sha256"))
                            sample_bytes = int(self.config.get("partial_hash_bytes", 1024 * 1024))
                            partial_hash = full_hash = None
                            identity = file_identity(stat)
                            if self.reuse_hashes:
                                partial_hash, full_hash, cached_identity = self.cache.cached_hashes(
                                    path, stat.st_size, stat.st_mtime_ns, hash_algorithm, sample_bytes
                                )
                                if (partial_hash or full_hash) and identity is None:
                                    identity = file_identity(os.stat(path_for_io(path), follow_symlinks=False))
                                if identity is None or cached_identity != identity:
                                    partial_hash = full_hash = None
                            if partial_hash or full_hash:
                                self.cache_hits += 1
                            modified_at = datetime.fromtimestamp(
                                stat.st_mtime, tz=timezone.utc
                            ).astimezone().isoformat(timespec="seconds")
                            record = FileRecord(
                                path=path,
                                folder=str(Path(path).parent),
                                drive=drive_for_path(path, self.config),
                                filename=Path(path).name,
                                extension=Path(path).suffix.lower(),
                                size=int(stat.st_size),
                                mtime_ns=int(stat.st_mtime_ns),
                                modified_at=modified_at,
                                partial_hash=partial_hash,
                                full_hash=full_hash,
                                hash_algorithm=hash_algorithm,
                                partial_hash_bytes=sample_bytes,
                                file_identity=identity,
                                hardlink_key=self.hardlink_key(stat),
                                hardlink_count=int(getattr(stat, "st_nlink", 1) or 1),
                            )
                            self.cache.upsert_file(scan_id, record)
                            stats["files_scanned"] += 1
                            self.files_indexed += 1
                            stats["bytes_scanned"] += int(stat.st_size)
                            if stats["files_scanned"] % commit_every == 0:
                                self.safe_commit(scan_id, "indexing")
                        except (OSError, UnicodeError, ValueError, sqlite3.Error) as exc:
                            self.record_error(scan_id, entry.path, "indexing", type(exc).__name__, str(exc))
            except (OSError, UnicodeError, ValueError) as exc:
                self.record_error(scan_id, folder, "discovering", type(exc).__name__, str(exc))

    def hash_candidates(self, scan_id: int, mode: str, stats: dict) -> None:
        chunk_size = int(self.config.get("partial_hash_bytes", 1024 * 1024))
        algorithm = str(self.config.get("hash_algorithm", "sha256"))

        # Step 2: quick check (start, middle, end) of every file that shares its size with another.
        self.partial_hash_candidates = self.cache.candidate_file_count(scan_id)
        self.begin_step("partial_hash", self.partial_hash_candidates)
        self.heartbeat(scan_id, mode, "partial_hash", force=True, current_folder="Quick-checking same-size files")

        def partial_jobs():
            for size in self.cache.iter_candidate_sizes(scan_id):
                for record in self.cache.iter_files_for_size(scan_id, size):
                    yield record

        def on_partial(record: FileRecord, result: tuple) -> None:
            self.step_done += 1
            if not self.apply_validation(scan_id, record, result, "partial_hash"):
                return
            digest = result[3]
            if digest and digest != record.partial_hash:
                self.cache.update_hashes(scan_id, record.path, partial_hash=digest)
                self.files_hashed += 1

        self.run_hash_jobs(
            scan_id,
            mode,
            "partial_hash",
            partial_jobs(),
            lambda record, cancel: self.hash_worker("partial", record, chunk_size, algorithm, cancel),
            on_partial,
        )
        if self.cache_hits:
            # A change of sample size does not itself invalidate expensive full hashes.
            # If new samples contradict a stored group, re-hash remaining candidates.
            self.cache.invalidate_conflicting_hashes(scan_id)
        self.safe_commit(scan_id, "partial_hash")

        # Step 3: full content hash for files whose size and quick check both match.
        full_files, full_bytes = self.cache.full_hash_work(scan_id)
        self.full_hash_candidates = full_files
        self.begin_step("full_hash", full_bytes)
        self.heartbeat(scan_id, mode, "full_hash", force=True, current_folder="Comparing full file contents")
        full_hash_limit_mb = int(self.config.get("full_hash_max_mb", 0) or 0)
        full_hash_limit = full_hash_limit_mb * 1024 * 1024
        allow_large_full_hash = bool(self.config.get("full_hash_large_files", True))
        full_chunk = max(1, int(self.config.get("full_hash_chunk_bytes", 4 * 1024 * 1024)))

        def full_jobs():
            for size in self.cache.iter_candidate_sizes(scan_id):
                for partial_hash in self.cache.iter_candidate_partial_hashes(scan_id, size):
                    for record in self.cache.iter_files_for_partial_hash(scan_id, size, partial_hash):
                        if (
                            not record.full_hash
                            and full_hash_limit
                            and record.size > full_hash_limit
                            and not allow_large_full_hash
                        ):
                            self.step_done += record.size
                            self.record_skip(
                                scan_id,
                                record.path,
                                "full_hash",
                                "SkippedLargeFile",
                                f"Full hash skipped above configured {full_hash_limit_mb} MB limit",
                                size=record.size,
                            )
                            continue
                        yield record

        def on_full(record: FileRecord, result: tuple) -> None:
            if not record.full_hash:
                with self.inflight_lock:
                    self.inflight_bytes -= result[4]
                self.step_done += record.size
            if not self.apply_validation(scan_id, record, result, "full_hash"):
                return
            digest = result[3]
            if digest and digest != record.full_hash:
                self.cache.update_hashes(scan_id, record.path, full_hash=digest)
                self.files_hashed += 1
            if digest and record.hardlink_key not in self.live_hardlinks:
                if record.hardlink_key:
                    self.live_hardlinks.add(record.hardlink_key)
                self.count_live_duplicate(record.size, digest)

        self.run_hash_jobs(
            scan_id,
            mode,
            "full_hash",
            full_jobs(),
            lambda record, cancel: self.hash_worker("full", record, full_chunk, algorithm, cancel),
            on_full,
        )
        if self.cache_hits:
            for digest, size in self.cache.invalidate_conflicting_hashes(scan_id):
                self.record_error(
                    scan_id, str(self.cache.db_path), "full_hash", "ConflictingHashes",
                    f"Conflicting samples for digest {digest}. Group excluded. Run a fresh validation scan.",
                    size=size,
                )
        self.safe_commit(scan_id, "full_hash")

    def hash_worker(
        self,
        kind: str,
        record: FileRecord,
        chunk_size: int,
        algorithm: str,
        cancel: threading.Event,
    ) -> tuple:
        """Runs on a per-drive worker thread. Touches files only, never SQLite."""
        drive_key = str(record.drive or "")
        self.active_files[drive_key] = record.path
        reported = 0

        def check_cancel() -> None:
            if cancel.is_set():
                raise ScanStopped()

        def on_bytes(bytes_read: int) -> None:
            nonlocal reported
            delta = bytes_read - reported
            if delta > 0:
                reported = bytes_read
                with self.inflight_lock:
                    self.inflight_bytes += delta

        try:
            check_cancel()
            try:
                current = os.stat(path_for_io(record.path), follow_symlinks=False)
            except (OSError, UnicodeError, ValueError) as exc:
                return ("missing", exc, None, None, reported)
            if (
                not regular_local_file(current)
                or current.st_size != record.size
                or current.st_mtime_ns != record.mtime_ns
                or (record.file_identity and file_identity(current) != record.file_identity)
            ):
                return ("changed", None, current, None, reported)
            existing = record.partial_hash if kind == "partial" else record.full_hash
            if existing:
                return ("ok", None, current, existing, reported)
            try:
                if kind == "partial":
                    digest = partial_hash_file(
                        path_for_io(record.path),
                        record.size,
                        chunk_size,
                        algorithm=algorithm,
                        stop_callback=check_cancel,
                        expected=current,
                    )
                else:
                    digest = full_hash_file(
                        path_for_io(record.path),
                        chunk_size=chunk_size,
                        progress_callback=on_bytes,
                        stop_callback=check_cancel,
                        progress_bytes=chunk_size,
                        progress_seconds=1.0,
                        algorithm=algorithm,
                        expected=current,
                    )
            except (OSError, UnicodeError, ValueError) as exc:
                return ("error", exc, current, None, reported)
            try:
                after = os.stat(path_for_io(record.path), follow_symlinks=False)
            except (OSError, UnicodeError, ValueError) as exc:
                return ("missing", exc, None, None, reported)
            if not same_file_version(current, after):
                return ("changed", None, after, None, reported)
            on_bytes(record.size)
            return ("ok", None, after, digest, reported)
        finally:
            if self.active_files.get(drive_key) == record.path:
                self.active_files.pop(drive_key, None)

    def apply_validation(self, scan_id: int, record: FileRecord, result: tuple, phase: str) -> bool:
        """Persist only file versions that survived validation and hashing."""
        status, exc, current = result[0], result[1], result[2]
        if status in ("missing", "error"):
            self.record_error(scan_id, record.path, phase, type(exc).__name__, str(exc), size=record.size)
            self.cache.remove_scan_file(scan_id, record.path)
            return False
        if status == "changed":
            self.record_error(
                scan_id,
                record.path,
                phase,
                "FileChangedDuringScan",
                "File type, identity, size or timestamps changed during the scan. This file was omitted.",
                size=record.size,
            )
            self.cache.remove_scan_file(scan_id, record.path)
            return False
        record.hardlink_key = self.hardlink_key(current)
        record.hardlink_count = int(getattr(current, "st_nlink", 1) or 1)
        self.cache.update_identity(
            scan_id, record.path, record.hardlink_key, record.hardlink_count, file_identity(current)
        )
        return True

    def count_live_duplicate(self, size: int, digest: str) -> None:
        key = (int(size), digest)
        count = self.live_hash_counts.get(key, 0) + 1
        self.live_hash_counts[key] = count
        if count == 2:
            self.groups_found += 1
            self.estimated_space_involved += 2 * int(size)
        elif count > 2:
            self.estimated_space_involved += int(size)

    def run_hash_jobs(
        self,
        scan_id: int,
        mode: str,
        phase: str,
        records,
        work: Callable[[FileRecord, threading.Event], tuple],
        on_result: Callable[[FileRecord, tuple], None],
    ) -> None:
        """Hash records with one reader per drive, so two disks work at the same time.

        Results are written to SQLite on this (main) thread only. A heartbeat is sent at
        least every heartbeat_seconds, however small or large the files are.
        """
        parallel = bool(self.config.get("parallel_drive_hashing", True))
        threads_per_drive = max(1, int(self.config.get("hash_threads_per_drive", 1)))
        queue_per_drive = max(2, threads_per_drive * 4)
        commit_every = max(1, int(self.config.get("hash_commit_every_files", 250)))
        wait_seconds = min(1.0, max(0.05, float(self.config.get("heartbeat_seconds", 5)) / 2))
        cancel = threading.Event()
        executors: dict[str, ThreadPoolExecutor] = {}
        in_flight: dict[Future, tuple[FileRecord, str]] = {}
        per_drive: dict[str, int] = {}
        processed = 0

        def drain(timeout: float | None) -> None:
            nonlocal processed
            if in_flight:
                done, _ = wait(list(in_flight), timeout=timeout, return_when=FIRST_COMPLETED)
                for future in done:
                    record, key = in_flight.pop(future)
                    per_drive[key] -= 1
                    result = future.result()
                    self.current_file = record.path
                    on_result(record, result)
                    processed += 1
                    if processed % commit_every == 0:
                        self.safe_commit(scan_id, phase)
            self.raise_if_stopped()
            self.heartbeat(scan_id, mode, phase)

        try:
            for record in records:
                key = str(record.drive or "").upper() if parallel else "all"
                executor = executors.get(key)
                if executor is None:
                    executor = ThreadPoolExecutor(
                        max_workers=threads_per_drive,
                        thread_name_prefix=f"hash-{key or 'drive'}",
                    )
                    executors[key] = executor
                while per_drive.get(key, 0) >= queue_per_drive:
                    drain(wait_seconds)
                in_flight[executor.submit(work, record, cancel)] = (record, key)
                per_drive[key] = per_drive.get(key, 0) + 1
                drain(0)
            while in_flight:
                drain(wait_seconds)
        except BaseException:
            cancel.set()
            for future in in_flight:
                future.cancel()
            raise
        finally:
            for executor in executors.values():
                executor.shutdown(wait=True, cancel_futures=True)
            self.active_files.clear()
            with self.inflight_lock:
                self.inflight_bytes = 0

    def record_error(
        self,
        scan_id: int,
        path: str,
        phase: str,
        error_type: str,
        message: str,
        size: int = 0,
        *,
        skipped_file: bool = True,
    ) -> None:
        self.errors += 1
        if skipped_file:
            self.files_skipped += 1
        self.last_error_path = str(path)
        self.last_error_phase = phase
        self.last_error_message = str(message)
        self.largest_skipped_size = max(self.largest_skipped_size, int(size or 0))
        try:
            self.cache.add_error(scan_id, path, error_type, message, phase=phase)
        except sqlite3.Error:
            self.pending_errors.append((scan_id, str(path), phase, error_type, str(message), "error"))
        if self.errors % 50 == 0:
            self.safe_commit(scan_id, "database")

    def record_skip(
        self,
        scan_id: int,
        path: str,
        phase: str,
        error_type: str,
        message: str,
        size: int = 0,
    ) -> None:
        self.files_skipped += 1
        self.largest_skipped_size = max(self.largest_skipped_size, int(size or 0))
        max_events = max(0, int(self.config.get("max_skip_events", 5000)))
        if self.skip_events_recorded >= max_events:
            self.skip_events_suppressed += 1
            return
        self.skip_events_recorded += 1
        try:
            self.cache.add_error(scan_id, path, error_type, message, phase=phase, severity="skipped")
        except sqlite3.Error:
            self.pending_errors.append((scan_id, str(path), phase, error_type, str(message), "skipped"))

    def flush_pending_errors(self) -> None:
        while self.pending_errors:
            scan_id, path, phase, error_type, message, severity = self.pending_errors[0]
            try:
                self.cache.add_error(scan_id, path, error_type, message, phase=phase, severity=severity)
            except sqlite3.Error:
                return
            self.pending_errors.pop(0)

    def safe_commit(self, scan_id: int, phase: str) -> bool:
        try:
            self.flush_pending_errors()
            self.cache.commit()
            return True
        except sqlite3.Error as exc:
            self.record_error(scan_id, self.current_file, phase, type(exc).__name__, str(exc))
            return False

    def emit(self, scan_id: int, mode: str, phase: str, **fields) -> None:
        payload = {
            "scan_id": scan_id,
            "mode": mode,
            "phase": phase,
            "started_at": fields.pop("started_at", self.started_at),
            "updated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "heartbeat_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "current_drive": fields.pop("current_drive", ""),
            "current_folder": fields.pop("current_folder", ""),
            "current_file": fields.pop("current_file", self.current_file),
            "files_scanned": fields.pop("files_scanned", 0),
            "files_discovered": fields.pop("files_discovered", self.files_discovered),
            "files_indexed": fields.pop("files_indexed", self.files_indexed),
            "files_hashed": fields.pop("files_hashed", self.files_hashed),
            "files_skipped": fields.pop("files_skipped", self.files_skipped),
            "errors": fields.pop("errors", self.errors),
            "last_error_path": fields.pop("last_error_path", self.last_error_path),
            "last_error_phase": fields.pop("last_error_phase", self.last_error_phase),
            "last_error_message": fields.pop("last_error_message", self.last_error_message),
            "bytes_scanned": fields.pop("bytes_scanned", 0),
            "duplicate_groups_found": fields.pop("duplicate_groups_found", 0),
            "estimated_space_involved": fields.pop("estimated_space_involved", 0),
            "progress_ratio": fields.pop("progress_ratio", None),
            "skip_events_suppressed": fields.pop(
                "skip_events_suppressed", self.skip_events_suppressed
            ),
            "recovery_note": fields.pop("recovery_note", self.recovery_note),
            "resumed_from_scan_id": fields.pop(
                "resumed_from_scan_id", self.resumed_from_scan_id
            ),
            "cache_hits": self.cache_hits,
            "partial_hash_candidates": self.partial_hash_candidates,
            "full_hash_candidates": self.full_hash_candidates,
            "duration_seconds": max(0.0, time.monotonic() - self.started_monotonic),
            "active_files": dict(self.active_files),
        }
        if phase in SCAN_STEPS or phase == "discovering":
            payload.update(self.step_fields())
        payload.update(fields)
        write_json(self.progress_path, payload)
        db_interval = max(1.0, float(self.config.get("heartbeat_seconds", 5)))
        now_monotonic = time.monotonic()
        if phase != self.last_db_phase or now_monotonic - self.last_db_progress_monotonic >= db_interval:
            try:
                self.cache.update_scan_progress(scan_id, phase, payload)
                self.last_db_progress_monotonic = now_monotonic
                self.last_db_phase = phase
            except sqlite3.Error as exc:
                if self.last_error_phase != "progress_state":
                    self.errors += 1
                    self.last_error_path = str(self.cache.db_path)
                    self.last_error_phase = "progress_state"
                    self.last_error_message = str(exc)
                    self.pending_errors.append(
                        (
                            scan_id,
                            str(self.cache.db_path),
                            "progress_state",
                            type(exc).__name__,
                            str(exc),
                            "error",
                        )
                    )
        self.last_emit_monotonic = time.monotonic()
        if self.progress_callback:
            try:
                self.progress_callback(payload)
            except Exception:
                pass

    def maybe_emit_heartbeat(
        self,
        scan_id: int,
        mode: str,
        phase: str,
        stats: dict,
        drive: str,
        folder: str,
    ) -> None:
        self.heartbeat(scan_id, mode, phase, current_drive=drive, current_folder=folder)

    def heartbeat(self, scan_id: int, mode: str, phase: str, force: bool = False, **fields) -> None:
        interval = max(1.0, float(self.config.get("heartbeat_seconds", 5)))
        if not force and time.monotonic() - self.last_emit_monotonic < interval:
            return
        if "current_file" not in fields and self.active_files:
            fields["current_file"] = " | ".join(
                f"{drive}: {Path(path).name}" for drive, path in sorted(dict(self.active_files).items())
            )
        if "current_drive" not in fields and self.active_files:
            fields["current_drive"] = ", ".join(sorted(dict(self.active_files)))
        self.emit(
            scan_id,
            mode,
            phase,
            files_scanned=self.stats.get("files_scanned", 0),
            bytes_scanned=self.stats.get("bytes_scanned", 0),
            duplicate_groups_found=self.groups_found,
            estimated_space_involved=self.estimated_space_involved,
            root_used_bytes=self.total_root_used_bytes,
            **fields,
        )

    def begin_step(self, phase: str, total: int) -> None:
        self.step_phase = phase
        self.step_total = max(0, int(total or 0))
        self.step_done = 0
        self.step_rate = RateMeter()
        with self.inflight_lock:
            self.inflight_bytes = 0

    def current_step_done(self) -> int:
        if self.step_phase == "indexing":
            return int(self.stats.get("bytes_scanned") or 0)
        if self.step_phase == "full_hash":
            with self.inflight_lock:
                return self.step_done + max(0, self.inflight_bytes)
        return self.step_done

    def step_fields(self) -> dict:
        if self.step_phase not in SCAN_STEPS:
            return {}
        number, label = SCAN_STEPS[self.step_phase]
        done = self.current_step_done()
        total = self.step_total
        self.step_rate.add(done)
        rate = self.step_rate.rate()
        ratio = None
        eta = None
        if total > 0:
            ratio = max(0.0, min(1.0, done / total))
            if self.step_phase == "indexing":
                # Used space includes system folders the scan skips, so never claim 100%.
                ratio = min(ratio, 0.99)
            remaining = max(0, total - done)
            if remaining == 0:
                eta = 0.0
            elif rate:
                eta = remaining / rate
        elif self.step_phase != "indexing":
            ratio = 1.0
            eta = 0.0
        return {
            "step": number,
            "step_count": SCAN_STEP_COUNT,
            "step_label": label,
            "step_unit": "files" if self.step_phase == "partial_hash" else "bytes",
            "step_done": done,
            "step_total": total,
            "step_rate": rate,
            "eta_seconds": eta,
            "progress_ratio": ratio,
        }

    def progress_stats(self, stats: dict) -> dict:
        data = {key: value for key, value in stats.items() if key not in {"scan_id", "mode"}}
        if "duplicate_groups" in data:
            data["duplicate_groups_found"] = data["duplicate_groups"]
        if "duplicate_involved_bytes" in data:
            data["estimated_space_involved"] = data["duplicate_involved_bytes"]
        data.update(self.runtime_stats(stats))
        return data

    def runtime_stats(self, stats: dict) -> dict:
        elapsed = max(0.001, time.monotonic() - self.started_monotonic)
        files_scanned = int(stats.get("files_scanned") or 0)
        bytes_scanned = int(stats.get("bytes_scanned") or 0)
        return {
            "errors": self.errors,
            "files_discovered": self.files_discovered,
            "files_indexed": self.files_indexed,
            "files_skipped": self.files_skipped,
            "files_hashed": self.files_hashed,
            "partial_hash_candidates": self.partial_hash_candidates,
            "full_hash_candidates": self.full_hash_candidates,
            "cache_hits": self.cache_hits,
            "last_error_path": self.last_error_path,
            "last_error_phase": self.last_error_phase,
            "last_error_message": self.last_error_message,
            "largest_skipped_size": self.largest_skipped_size,
            "skip_events_suppressed": self.skip_events_suppressed,
            "duration_seconds": elapsed,
            "avg_files_per_second": files_scanned / elapsed,
            "avg_megabytes_per_second": (bytes_scanned / (1024 * 1024)) / elapsed,
        }

    def raise_if_stopped(self) -> None:
        now = time.monotonic()
        if self.last_stop_check_monotonic and now - self.last_stop_check_monotonic < 0.25:
            return
        self.last_stop_check_monotonic = now
        if stop_requested(self.config):
            self.cache.commit()
            raise ScanStopped()

    def scan_progress_ratio(self, stats: dict) -> float | None:
        if self.total_root_used_bytes <= 0:
            return None
        ratio = int(stats.get("bytes_scanned") or 0) / self.total_root_used_bytes
        return min(0.55, max(0.0, ratio * 0.55))

    @staticmethod
    def estimate_roots_used(roots: list[str]) -> int:
        total = 0
        seen_anchors: set[str] = set()
        for root in roots:
            try:
                normalized = normalize_path_text(str(root))
                anchor = Path(normalized).anchor
                is_drive_root = bool(anchor) and (
                    normalized.rstrip("\\/").casefold()
                    == anchor.rstrip("\\/").casefold()
                )
                anchor_key = anchor.casefold()
                if not is_drive_root or anchor_key in seen_anchors:
                    continue
                seen_anchors.add(anchor_key)
                total += int(shutil.disk_usage(root).used)
            except OSError:
                continue
        return total

    @staticmethod
    def hardlink_key(stat_result: os.stat_result) -> str | None:
        count = int(getattr(stat_result, "st_nlink", 1) or 1)
        if count <= 1:
            return None
        device = getattr(stat_result, "st_dev", None)
        inode = getattr(stat_result, "st_ino", None)
        if device is None or inode is None:
            return None
        return f"{device}:{inode}"

    @staticmethod
    def directory_identity(path: str) -> tuple[int, int] | str:
        stat_result = os.stat(path_for_io(path), follow_symlinks=True)
        device = int(getattr(stat_result, "st_dev", 0) or 0)
        inode = int(getattr(stat_result, "st_ino", 0) or 0)
        if device or inode:
            return device, inode
        return os.path.realpath(normalize_path_text(path)).casefold()
