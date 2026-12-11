import json
import os
import re
import subprocess
import ctypes
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import load_config
from .paths import FROZEN, PROJECT_ROOT, SOURCE_ROOT, ensure_app_dirs
from .preflight import format_preflight, plain_file, run_preflight, scan_state_error, state_file_safe
from .runtime import cli_command


STOP_REASON = "User requested stop from dashboard."


def now_text() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def read_json(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def write_json(path: str | Path, payload: dict[str, Any], retries: int = 5) -> bool:
    target = Path(path)
    role = "progress_path" if "phase" in payload else "scan_control_path"
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    created = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tmp.open("x", encoding="utf-8") as handle:
            created = True
            json.dump({**payload, "storage_optimiser_state": role}, handle, indent=2)
        for attempt in range(max(1, retries)):
            try:
                if not state_file_safe(target, role):
                    return False
                tmp.replace(target)
                return True
            except PermissionError:
                if attempt + 1 >= max(1, retries):
                    return False
                time.sleep(0.05 * (attempt + 1))
            except OSError:
                return False
        return False
    except (OSError, UnicodeError, TypeError):
        return False
    finally:
        try:
            if created and tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def is_pid_running(pid: int | None) -> bool:
    if not pid:
        return False
    if os.name == "nt":
        process_query_limited_information = 0x1000
        still_active = 259
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited_information, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == still_active
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def scan_status(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or load_config()
    issue = scan_state_error(config)
    if issue:
        return {"status": "blocked", "message": issue}
    control = read_json(config["scan_control_path"])
    progress = read_json(config["progress_path"])
    status = control.get("status") or progress.get("phase") or "idle"
    pid_running = is_pid_running(control.get("pid"))
    # An interrupted worker can die after committing its SQLite row but before
    # replacing the previous worker's terminal progress. Keep that row visible
    # on subsequent dashboard refreshes as well.
    persisted_scan_id = progress.get("scan_id")
    if status == "interrupted" and (control.get("scan_id") or 0) > (persisted_scan_id or 0):
        persisted_scan_id = control["scan_id"]
        progress = {}
    active = {"running", "stopping", "stalled"}
    if (
        not pid_running and (status in active or status == "idle")
        and config.get("database_path") and Path(config["database_path"]).is_file()
    ):
        from .cache import StorageCache

        cache = StorageCache(config["database_path"], read_only=True)
        try:
            running = cache.latest_running_scan_id()
            if running and running > max(persisted_scan_id or 0, cache.latest_scan_id() or 0):
                persisted_scan_id = running
                progress = {}
                status = "running"
        finally:
            cache.close()
    if status in active and not pid_running:
        terminal_phases = {
            "complete",
            "complete_with_errors",
            "cancelled",
            "stopped_by_user",
            "failed",
            "interrupted",
            "stale",
        }
        status = progress.get("phase") if progress.get("phase") in terminal_phases else "interrupted"
        scan_id = persisted_scan_id
        if scan_id:
            from .cache import StorageCache
            from .recovery import reconcile_orphaned_scan

            cache = StorageCache(config["database_path"])
            try:
                reconcile_orphaned_scan(cache, int(scan_id), worker_running=False)
            finally:
                cache.close()
        if status == "interrupted":
            control.update(
                {
                    "status": "interrupted",
                    "scan_id": persisted_scan_id,
                    "updated_at": now_text(),
                    "message": "Scan worker ended before completion. Resume validated cache or start a new validation scan.",
                }
            )
            write_json(config["scan_control_path"], control)
    heartbeat_at = progress.get("heartbeat_at") or progress.get("updated_at") or control.get("updated_at")
    heartbeat_age_seconds = None
    if heartbeat_at:
        try:
            heartbeat_age_seconds = max(
                0.0,
                (datetime.now(timezone.utc).astimezone() - datetime.fromisoformat(str(heartbeat_at))).total_seconds(),
            )
        except (TypeError, ValueError):
            heartbeat_age_seconds = None
    stall_seconds = max(10, int(config.get("progress_stall_seconds", 45)))
    message = control.get("message", "")
    if status == "running" and pid_running and heartbeat_age_seconds is not None and heartbeat_age_seconds > stall_seconds:
        status = "stalled"
        message = f"Scan may be stalled. No heartbeat for {int(heartbeat_age_seconds)} seconds."
    merged = {
        "status": status,
        "pid": control.get("pid"),
        "pid_running": pid_running,
        "scan_id": persisted_scan_id,
        "mode": progress.get("mode") or control.get("mode"),
        "phase": progress.get("phase", ""),
        "started_at": progress.get("started_at") or control.get("started_at"),
        "updated_at": progress.get("updated_at") or control.get("updated_at"),
        "heartbeat_at": heartbeat_at,
        "heartbeat_age_seconds": heartbeat_age_seconds,
        "current_drive": progress.get("current_drive", ""),
        "current_folder": progress.get("current_folder", ""),
        "current_file": progress.get("current_file", ""),
        "files_scanned": progress.get("files_scanned", 0),
        "files_discovered": progress.get("files_discovered", 0),
        "files_indexed": progress.get("files_indexed", 0),
        "files_hashed": progress.get("files_hashed", 0),
        "files_skipped": progress.get("files_skipped", 0),
        "skip_events_suppressed": progress.get("skip_events_suppressed", 0),
        "errors": progress.get("errors", 0),
        "last_error_path": progress.get("last_error_path", ""),
        "last_error_phase": progress.get("last_error_phase", ""),
        "last_error_message": progress.get("last_error_message", ""),
        "partial_hash_candidates": progress.get("partial_hash_candidates", 0),
        "full_hash_candidates": progress.get("full_hash_candidates", 0),
        "cache_hits": progress.get("cache_hits", 0),
        "duration_seconds": progress.get("duration_seconds", 0),
        "avg_files_per_second": progress.get("avg_files_per_second", 0),
        "avg_megabytes_per_second": progress.get("avg_megabytes_per_second", 0),
        "bytes_scanned": progress.get("bytes_scanned", 0),
        "duplicate_groups_found": progress.get("duplicate_groups_found", 0),
        "estimated_space_involved": progress.get("estimated_space_involved", 0),
        "progress_ratio": progress.get("progress_ratio"),
        "message": message,
        "roots": control.get("roots", []),
        "recovery_note": progress.get("recovery_note", ""),
        "resumed_from_scan_id": progress.get("resumed_from_scan_id"),
        "stored_status": progress.get("phase", ""),
        "log_path": control.get("log_path", ""),
        "active_files": progress.get("active_files") or {},
    }
    for key in ("step", "step_count", "step_label", "step_unit", "step_done", "step_total", "step_rate", "eta_seconds"):
        merged[key] = progress.get(key)
    return merged


def worker_log_dir(config: dict[str, Any]) -> Path:
    anchor = config.get("database_path") or config.get("progress_path") or config["scan_control_path"]
    return Path(anchor).parent / "logs"


def _log_header(path: Path) -> bytes:
    return f"Storage Optimisation worker log {path.name}\n".encode("ascii")


def _worker_log(path: Path) -> bool:
    if not re.fullmatch(r"scan-[0-9]{8}-[0-9]{6}-[0-9a-f]{32}\.log", path.name):
        return False
    try:
        if not plain_file(path.lstat()):
            return False
        header = _log_header(path)
        with path.open("rb") as handle:
            return handle.read(len(header)) == header
    except OSError:
        return False


def new_worker_log_path(config: dict[str, Any], keep: int = 20) -> Path:
    log_dir = worker_log_dir(config)
    log_dir.mkdir(parents=True, exist_ok=True)
    old_logs = sorted(old for old in log_dir.glob("scan-*.log") if _worker_log(old))
    for old in old_logs[: max(0, len(old_logs) - (keep - 1))]:
        try:
            if _worker_log(old):
                old.unlink()
        except OSError:
            pass
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return log_dir / f"scan-{stamp}-{uuid.uuid4().hex}.log"


def read_log_tail(path: str | Path | None, max_lines: int = 40, max_bytes: int = 64 * 1024) -> str:
    if not path:
        return ""
    target = Path(path)
    try:
        size = target.stat().st_size
        with open(target, "rb") as handle:
            handle.seek(max(0, size - max_bytes))
            text = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [line for line in text.replace("\r", "\n").split("\n") if line.strip()]
    return "\n".join(lines[-max_lines:])


def launch_detached(command: list[str], log_handle) -> subprocess.Popen:
    """Start the scan worker so it survives the dashboard closing, logging to log_handle."""
    # Source runs need the code folder as cwd for "python -m"; the app home may live elsewhere.
    common = {
        "cwd": str(PROJECT_ROOT if FROZEN else SOURCE_ROOT),
        "stdin": subprocess.DEVNULL,
        "stdout": log_handle,
        "stderr": subprocess.STDOUT,
        "env": {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"},
    }
    if os.name != "nt":
        return subprocess.Popen(command, start_new_session=True, **common)
    detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    for flags in (detached | new_group | breakaway, detached | new_group, no_window):
        try:
            return subprocess.Popen(command, creationflags=flags, **common)
        except OSError:
            continue
    return subprocess.Popen(command, **common)


def start_background_scan(
    mode: str,
    roots: list[str],
    config: dict[str, Any] | None = None,
    recovery: str = "auto",
    full_scan_confirmed: bool = False,
) -> dict[str, Any]:
    config = config or load_config()
    issue = scan_state_error(config)
    if issue:
        return {"status": "blocked", "message": issue}
    ensure_app_dirs(config)
    existing = scan_status(config)
    if existing.get("status") in {"running", "stalled", "stopping"}:
        return existing
    preflight = run_preflight(mode, roots, config)
    if mode == "full" and not full_scan_confirmed:
        payload = {
            "status": "blocked",
            "mode": mode,
            "roots": roots,
            "updated_at": now_text(),
            "message": "Full scan needs explicit confirmation.",
            "preflight": preflight.to_dict(),
        }
        write_json(config["scan_control_path"], payload)
        return payload
    if preflight.blocked:
        payload = {
            "status": "blocked",
            "mode": mode,
            "roots": roots,
            "updated_at": now_text(),
            "message": format_preflight(preflight),
            "preflight": preflight.to_dict(),
        }
        write_json(config["scan_control_path"], payload)
        return payload
    if not clear_stop_request(config):
        payload = {
            "status": "blocked",
            "updated_at": now_text(),
            "message": f"Could not safely clear the stop request at {config['stop_request_path']}. Check the configured path.",
        }
        write_json(config["scan_control_path"], payload)
        return payload
    command = cli_command("scan", "--background-worker", "--mode", mode, "--recovery", recovery)
    if full_scan_confirmed:
        command.append("--confirm-full-scan")
    for root in roots:
        command.extend(["--root", root])
    log_path = new_worker_log_path(config)
    with open(log_path, "xb", buffering=0) as log_handle:
        log_handle.write(_log_header(log_path))
        log_handle.write(f"[{now_text()}] Starting: {subprocess.list2cmdline(command)}\n".encode("utf-8", "replace"))
        process = launch_detached(command, log_handle)
    payload = {
        "status": "running",
        "pid": process.pid,
        "mode": mode,
        "roots": roots,
        "started_at": now_text(),
        "updated_at": now_text(),
        "log_path": str(log_path),
        "message": "Scan running in background. It keeps going if the dashboard is closed.",
    }
    write_json(config["scan_control_path"], payload)
    return payload


def _owned_stop_request(path: Path) -> bool:
    info = path.lstat()
    if not plain_file(info) or info.st_size > 1024:
        return False
    payload = read_json(path)
    if not isinstance(payload, dict) or set(payload) != {"requested_at", "reason"}:
        return False
    try:
        stamp = datetime.fromisoformat(payload["requested_at"])
    except (TypeError, ValueError):
        return False
    return stamp.tzinfo is not None and payload["reason"] == STOP_REASON


def clear_stop_request(config: dict[str, Any]) -> bool:
    """Only remove stop requests written by this app, including earlier versions."""
    path = Path(config["stop_request_path"])
    try:
        if not _owned_stop_request(path):
            return False
        path.unlink()
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def request_stop(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or load_config()
    issue = scan_state_error(config)
    if issue:
        return {"status": "blocked", "message": issue}
    control = read_json(config["scan_control_path"])
    path = Path(config["stop_request_path"])
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("x", encoding="utf-8") as handle:
                json.dump({"requested_at": now_text(), "reason": STOP_REASON}, handle)
        except FileExistsError:
            if not _owned_stop_request(path):
                raise
    except OSError:
        control["message"] = f"Could not safely save a stop request at {path}. Check the configured path."
        control.setdefault("status", "blocked")
        write_json(config["scan_control_path"], control)
        return control
    control.update(
        {
            "status": "stopping",
            "updated_at": now_text(),
            "message": "Stop requested. Scanner will stop after current file/hash operation.",
        }
    )
    write_json(config["scan_control_path"], control)
    return control


def mark_scan_done(config: dict[str, Any], status: str, message: str = "") -> None:
    if scan_state_error(config):
        return
    control = read_json(config["scan_control_path"])
    control.update(
        {
            "status": status,
            "updated_at": now_text(),
            "message": message,
        }
    )
    write_json(config["scan_control_path"], control)
    if status in {
        "complete",
        "complete_with_errors",
        "failed",
        "cancelled",
        "stopped_by_user",
        "interrupted",
        "stale",
    }:
        clear_stop_request(config)


def stop_requested(config: dict[str, Any]) -> bool:
    return Path(config["stop_request_path"]).exists()
