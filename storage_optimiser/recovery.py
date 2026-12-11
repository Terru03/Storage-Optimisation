import json
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .cache import StorageCache
from .preflight import snapshot_roots


class RecoveryAction(str, Enum):
    NONE = "none"
    RESUME = "resume"
    RESTART_VALIDATE = "restart_validate"


@dataclass(frozen=True)
class RecoveryPlan:
    action: RecoveryAction
    scan_id: int | None
    message: str
    source_changed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "scan_id": self.scan_id,
            "message": self.message,
            "source_changed": self.source_changed,
        }


def decode_state(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        data = json.loads(str(value))
    except (TypeError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _root_identities(state: dict[str, Any]) -> list[tuple[str, str]] | None:
    """Two failed probes must never count as positive evidence of a match."""
    roots = state.get("roots")
    if not isinstance(roots, list) or not roots:
        return None
    identities = []
    for root in roots:
        if not isinstance(root, dict) or root.get("exists") is not True:
            return None
        # Early snapshots omitted accessible. Current probes always report it.
        if root.get("accessible", True) is not True:
            return None
        path, identity = root.get("path"), root.get("identity")
        if not isinstance(path, str) or not path.strip():
            return None
        if not isinstance(identity, str) or not identity.strip() or identity == "missing":
            return None
        identities.append((path.casefold(), identity))
    return identities


def source_states_match(old: dict[str, Any], new: dict[str, Any]) -> bool:
    before = _root_identities(old)
    return before is not None and before == _root_identities(new)


def _check_sources(scan: dict[str, Any], current: dict[str, Any]) -> tuple[str, str]:
    start = decode_state(scan.get("source_state_start"))
    raw_end = scan.get("source_state_end")
    end = decode_state(raw_end)
    # A crashed worker may never have recorded its final snapshot. A completed
    # scan must have both, and a corrupt end record cannot fall back to start.
    finished = scan.get("status") in {"complete", "complete_with_errors"}
    if not start or (not end and (finished or raw_end not in (None, "", "{}", {}))):
        return "unknown", "Source identity records are missing or unreadable. Scan again."
    if end and not source_states_match(start, end):
        return "stale", "A root changed or was unavailable during the scan. Scan again."
    if not source_states_match(start, current):
        return "stale", "One or more roots changed, disappeared or became inaccessible after the scan."
    return "current_at_check", "Root identities match. Results still describe files at scan time."


def reconcile_orphaned_scan(cache: StorageCache, scan_id: int | None, worker_running: bool) -> bool:
    if not scan_id or worker_running:
        return False
    row = cache.scan_row(scan_id)
    if not row or row.get("status") != "running":
        return False
    cache.mark_scan_status(
        scan_id,
        "interrupted",
        "Worker ended before scan completion. Cached file hashes remain available for validated reuse.",
    )
    return True


def assess_recovery(
    cache: StorageCache, mode: str, roots: list[str], *, current_state: dict[str, Any] | None = None
) -> RecoveryPlan:
    row = cache.find_recoverable_scan(mode, roots)
    if not row:
        return RecoveryPlan(RecoveryAction.NONE, None, "No matching incomplete scan found.")
    scan_id = int(row["id"])
    if current_state is None:
        current_state = snapshot_roots(roots)
    if row["status"] != "stale" and _check_sources(row, current_state)[0] == "current_at_check":
        return RecoveryPlan(
            RecoveryAction.RESUME,
            scan_id,
            "Matching incomplete scan found. The scanner will re-list roots, validate file identities and refresh outdated samples.",
        )
    if row["status"] != "stale":
        cache.mark_scan_status(
            scan_id,
            "stale",
            "Incomplete scan source changed or became unavailable. Start a new validation scan.",
        )
    return RecoveryPlan(
        RecoveryAction.RESTART_VALIDATE,
        scan_id,
        "Old scan is stale because source changed. New run must validate roots again before cached hashes can be reused.",
        source_changed=True,
    )


def scan_freshness(scan: dict[str, Any]) -> tuple[str, str]:
    if scan.get("status") == "stale":
        return "stale", "Source changes invalidated this scan. Run a fresh scan."
    try:
        root_paths = json.loads(str(scan.get("root_paths") or "[]"))
    except (TypeError, ValueError, RecursionError):
        root_paths = []
    if not isinstance(root_paths, list) or not root_paths or any(
        not isinstance(path, str) or not path.strip() or "\x00" in path for path in root_paths
    ):
        return "unknown", "Saved root paths are missing or unreadable. Scan again."
    return _check_sources(scan, snapshot_roots(root_paths))
