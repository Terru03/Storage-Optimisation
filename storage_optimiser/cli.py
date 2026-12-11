import argparse
import faulthandler
import json
import os
import sqlite3
import sys
import time
import traceback
from contextlib import closing
from datetime import datetime
from pathlib import Path

from .cache import StorageCache
from .config import load_config
from .reports import export_csv_report, export_excel_report
from .preflight import format_preflight, run_preflight, scan_state_error
from .scanner import StorageScanner, format_bytes
from .scan_control import clear_stop_request, mark_scan_done, scan_status


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only storage optimisation tool")
    parser.add_argument("--config", default=None, help="Path to config JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser("scan", help="Run read-only scan")
    scan_parser.add_argument(
        "--mode",
        choices=["test", "backup_vs_portable", "media_only", "full"],
        default="test",
    )
    scan_parser.add_argument(
        "--root",
        dest="roots",
        action="append",
        default=None,
        help="Explicit scan root. Repeat for each selected root.",
    )
    scan_parser.add_argument("--report", action="store_true", help="Export Excel after scan")
    scan_parser.add_argument("--background-worker", action="store_true", help=argparse.SUPPRESS)
    scan_parser.add_argument(
        "--recovery",
        choices=["auto", "resume", "restart"],
        default="auto",
        help="Reuse a compatible incomplete scan, require resume, or start a new validation scan.",
    )
    scan_parser.add_argument(
        "--confirm-full-scan",
        action="store_true",
        help="Confirm that full-drive scan warnings were reviewed.",
    )

    preflight_parser = sub.add_parser("preflight", help="Check scan roots and safety settings without scanning")
    preflight_parser.add_argument(
        "--mode",
        choices=["test", "backup_vs_portable", "media_only", "full"],
        default="test",
    )
    preflight_parser.add_argument("--root", dest="roots", action="append", default=None)
    preflight_parser.add_argument("--json", action="store_true", help="Print machine-readable result")

    status_parser = sub.add_parser("status", help="Show running, interrupted, cancelled, failed, stale, or complete state")
    status_parser.add_argument("--json", action="store_true", help="Print machine-readable status")

    verify_parser = sub.add_parser("verify-group", help="Recheck one duplicate group against current files, read-only")
    verify_parser.add_argument("--scan-id", type=int, required=True, help="Scan ID from the saved results")
    verify_parser.add_argument("--full-hash", required=True, help="Full hexadecimal digest from the duplicate group")
    verify_parser.add_argument("--size", type=int, required=True, help="Size of each file in bytes")

    export_parser = sub.add_parser("export", help="Export Excel and CSV reports")
    export_parser.add_argument("--scan-id", type=int, default=None)
    export_parser.add_argument("--output", default=None)
    export_parser.add_argument("--format", choices=["excel", "csv", "both"], default="excel")
    export_parser.add_argument("--include-all-files", action="store_true", help="Include all_files.csv in CSV export")

    args = parser.parse_args()
    config = load_config(args.config, prepare_test_data=args.command != "verify-group")

    if args.command == "verify-group":
        from .verification import verify_duplicate_group

        digest = args.full_hash.lower()
        if not 0 < args.scan_id < 2**63 or not 0 <= args.size < 2**63:
            verify_parser.error("Specify a positive scan ID and a non-negative file size within SQLite limits.")
        if not digest or len(digest) % 2 or any(char not in "0123456789abcdef" for char in digest):
            verify_parser.error("Supply the complete hexadecimal digest from the duplicate group.")
        db_path = Path(config["database_path"])
        if not db_path.is_file():
            verify_parser.error(f"No scan database found at {db_path}")
        try:
            with closing(StorageCache(db_path, read_only=True)) as cache:
                result = verify_duplicate_group(cache, args.scan_id, digest, args.size)
        except (OSError, sqlite3.Error, ValueError) as exc:
            verify_parser.error(f"Verification failed. {exc}")
        if not result["verified"]:
            print(safe_console_text(f"Unverified. {result['reason']}"), file=sys.stderr)
            raise SystemExit(1)
        print(f"Verified {len(result['paths'])} paths across {result['physical_files']} physical files.")
        for path in result["paths"]:
            print(safe_console_text(str(path)))
        return

    if args.command == "status":
        status = scan_status(config)
        if args.json:
            print(json.dumps(status, indent=2, ensure_ascii=False))
        else:
            print(f"Status: {status.get('status', 'idle')}")
            print(f"Scan ID: {status.get('scan_id') or 'none'}")
            print(f"Mode: {status.get('mode') or 'none'}")
            print(f"Phase: {status.get('phase') or 'none'}")
            print(f"Files: {int(status.get('files_scanned') or 0):,}")
            if status.get("message"):
                print(f"Message: {status['message']}")
            if status.get("recovery_note"):
                print(f"Recovery: {status['recovery_note']}")
        return

    if args.command in {"scan", "preflight"}:
        if args.command == "scan":
            issue = scan_state_error(config)
            if issue:
                scan_parser.error(issue)
        # Root resolution has no database work. Defer opening SQLite until preflight passes.
        scanner = StorageScanner(config, None)
        resolved_roots = scanner.resolve_roots(args.mode, args.roots)
        roots_for_check = args.roots if args.roots is not None else resolved_roots
        preflight = run_preflight(args.mode, roots_for_check, config)
        if args.command == "preflight":
            if args.json:
                print(json.dumps(preflight.to_dict(), indent=2, ensure_ascii=False))
            else:
                print(format_preflight(preflight))
            if preflight.blocked:
                raise SystemExit(2)
            return
        print(format_preflight(preflight))
        if preflight.blocked:
            mark_scan_done(config, "failed", "Preflight blocked scan.")
            raise SystemExit(2)
        if args.mode == "full" and not args.confirm_full_scan:
            if sys.stdin.isatty():
                answer = input("Full scan can take hours. Type YES to continue: ").strip().casefold()
                if answer != "yes":
                    mark_scan_done(config, "cancelled", "Full scan not confirmed.")
                    raise SystemExit(2)
            else:
                mark_scan_done(config, "failed", "Full scan needs --confirm-full-scan in non-interactive use.")
                raise SystemExit("Full scan needs --confirm-full-scan in non-interactive use.")

    if args.command == "scan":
        if not sys.stdout.isatty():
            # Background worker: stderr goes to the scan log, so a hard crash leaves a trace.
            faulthandler.enable()
            print(f"[{datetime.now().isoformat(timespec='seconds')}] Scan worker started, pid {os.getpid()}", flush=True)
        # The dashboard cleared the old marker before launch. A new one belongs to this worker.
        if not args.background_worker and not clear_stop_request(config):
            scan_parser.error(f"Could not safely clear the stop request at {config['stop_request_path']}. Check the configured path.")
        cache = StorageCache(config["database_path"])
        try:
            scanner = StorageScanner(config, cache, progress_callback=print_progress)
            stats = scanner.scan(args.mode, roots=resolved_roots, recovery=args.recovery)
            print()
            print(f"Scan done: {stats['files_scanned']} files, {format_bytes(stats['bytes_scanned'])}.")
            print(f"Duplicate groups: {stats['duplicate_groups']}.")
            print(f"Space to review: {format_bytes(stats['duplicate_review_bytes'])}.")
            if stats.get("cancelled") or stats.get("stopped"):
                phase = "cancelled"
            elif int(stats.get("errors") or 0):
                phase = "complete_with_errors"
            else:
                phase = "complete"
            mark_scan_done(config, phase, f"Scan {phase}.")
        except Exception as exc:
            traceback.print_exc()
            sys.stdout.flush()
            mark_scan_done(config, "failed", f"{type(exc).__name__}: {exc}")
            raise
        except KeyboardInterrupt:
            mark_scan_done(config, "cancelled", "Scan cancelled from terminal.")
            raise
        finally:
            cache.close()
        if args.report:
            output = export_excel_report(args.config)
            print(f"Excel report: {output}")
        return

    if args.command == "export":
        if args.format in {"excel", "both"}:
            output = export_excel_report(args.config, args.output, args.scan_id)
            print(f"Excel report: {output}")
        if args.format in {"csv", "both"}:
            output = export_csv_report(args.config, None, args.scan_id, include_all_files=args.include_all_files)
            print(f"CSV report folder: {output}")


_last_log_line = {"at": 0.0, "phase": ""}


def print_progress(progress: dict) -> None:
    phase = progress.get("phase", "")
    files = progress.get("files_scanned", 0)
    size = format_bytes(progress.get("bytes_scanned", 0))
    groups = progress.get("duplicate_groups_found", progress.get("duplicate_groups", 0))
    current = progress.get("current_folder", "") or progress.get("current_drive", "")
    line = f"{phase}: {files} files, {size}, {groups} duplicate groups"
    step_total = progress.get("step_total") or 0
    if step_total:
        done = progress.get("step_done") or 0
        if progress.get("step_unit") == "files":
            line += f" | step {progress.get('step')}/{progress.get('step_count')}: {int(done):,}/{int(step_total):,} files"
        else:
            line += f" | step {progress.get('step')}/{progress.get('step_count')}: {format_bytes(done)}/{format_bytes(step_total)}"
        eta = progress.get("eta_seconds")
        if isinstance(eta, (int, float)):
            line += f", ~{int(eta // 60)} min left"
    if current:
        line += f" | {current}"
    safe_line = safe_console_text(line[:240])
    if sys.stdout.isatty():
        print(safe_line, end="\r", flush=True)
        return
    # Log file: one plain line per minute or per phase change, not a wall of carriage returns.
    now = time.monotonic()
    if phase != _last_log_line["phase"] or now - _last_log_line["at"] >= 60:
        _last_log_line.update(at=now, phase=phase)
        print(f"[{datetime.now().isoformat(timespec='seconds')}] {safe_line}", flush=True)


def safe_console_text(value: str) -> str:
    encoding = sys.stdout.encoding or "utf-8"
    return value.encode(encoding, errors="replace").decode(encoding, errors="replace")


if __name__ == "__main__":
    main()
