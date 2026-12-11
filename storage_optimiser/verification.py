"""Fresh, read-only checks for a selected duplicate group."""

import os
from typing import TypedDict

from .cache import StorageCache
from .recovery import scan_freshness
from .scanner import file_identity, full_hash_file, path_for_io, regular_local_file, same_file_version


class VerificationResult(TypedDict):
    verified: bool
    reason: str
    paths: list[str]
    physical_files: int


def verify_duplicate_group(
    cache: StorageCache, scan_id: int, full_hash: str, size: int
) -> VerificationResult:
    """Re-read every member. A scan digest identifies the group but cannot prove a current match."""
    def failed(reason: str) -> VerificationResult:
        return {"verified": False, "reason": reason, "paths": [], "physical_files": 0}

    scan = cache.scan_row(scan_id)
    if not scan or scan["status"] not in {"complete", "complete_with_errors"}:
        return failed("Select a finished scan and run a fresh scan if the previous one was interrupted.")
    if scan_freshness(scan)[0] != "current_at_check":
        return failed("The source roots changed or cannot be confirmed. Scan again.")
    members = cache.duplicate_group_members(scan_id, full_hash, size)
    if len(members) < 2:
        return failed("The scan has no matching duplicate group for this digest and size.")

    versions: dict[str, os.stat_result] = {}
    physical: set[tuple[int, int]] = set()
    reference = None
    try:
        for row in members:
            path = row["path"]
            target = path_for_io(path)
            before = os.stat(target, follow_symlinks=False)
            if not regular_local_file(before) or not before.st_ino:
                return failed(f"Cannot establish a regular online file with a stable identity at {path}")
            if (
                before.st_size != size or before.st_mtime_ns != row["mtime_ns"]
                or (row.get("file_identity") and file_identity(before) != row["file_identity"])
            ):
                return failed(f"File metadata changed since the scan at {path}")
            algorithm = row["hash_algorithm"]
            digest = full_hash_file(target, algorithm=algorithm, expected=before)
            if digest != full_hash:
                return failed(f"Content changed since the scan at {path}")
            # A custom scan algorithm may be weak. Compare fresh SHA-256 digests in that case too.
            strong = digest if algorithm == "sha256" else full_hash_file(target, expected=before)
            if reference is not None and strong != reference:
                return failed(f"SHA-256 contents differ at {path}")
            reference = strong
            versions[path] = before
            physical.add((before.st_dev, before.st_ino))

        # An earlier member may have changed while another file was being read.
        for path, before in versions.items():
            if not same_file_version(before, os.stat(path_for_io(path), follow_symlinks=False)):
                return failed(f"File changed during verification at {path}")
    except (OSError, TypeError, ValueError) as exc:
        return failed(f"Could not verify {path}. {exc}")

    if len(physical) < 2:
        return failed("All paths refer to the same physical file.")
    if scan_freshness(scan)[0] != "current_at_check":
        return failed("A source root changed or became unavailable during verification. Scan again.")
    return {
        "verified": True,
        "reason": "All files matched at the time of this check.",
        "paths": list(versions),
        "physical_files": len(physical),
    }
