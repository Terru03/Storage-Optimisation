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
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def source_states_match(old: dict[str, Any], new: dict[str, Any]) -> bool:
    old_roots = old.get("roots") or []
    new_roots = new.get("roots") or []
    if len(old_roots) != len(new_roots):
        return False
    for before, after in zip(old_roots, new_roots):
        if str(before.get("path", "")).casefold() != str(after.get("path", "")).casefold():
            return False
        if bool(before.get("exists")) != bool(after.get("exists")):
            return False
        if bool(before.get("accessible", True)) != bool(after.get("accessible", True)):
            return False
        if str(before.get("identity", "")) != str(after.get("identity", "")):
            return False
    return True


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


def assess_recovery(cache: StorageCache, mode: str, roots: list[str]) -> RecoveryPlan:
    row = cache.find_recoverable_scan(mode, roots)
    if not row:
        return RecoveryPlan(RecoveryAction.NONE, None, "No matching incomplete scan found.")
    scan_id = int(row["id"])
    old_state = decode_state(row.get("source_state_start"))
    current_state = snapshot_roots(roots)
    if row["status"] != "stale" and old_state and source_states_match(old_state, current_state):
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
    roots = decode_state(scan.get("source_state_end")) or decode_state(scan.get("source_state_start"))
    try:
        root_paths = json.loads(str(scan.get("root_paths") or "[]"))
    except (TypeError, ValueError, json.JSONDecodeError):
        root_paths = []
    if not roots or not root_paths:
        return "unknown", "No saved source identity is available."
    current = snapshot_roots([str(item) for item in root_paths])
    if source_states_match(roots, current):
        return "current_at_check", "Root identity matches saved scan state; file results still describe scan time, not deletion proof."
    return "stale", "One or more roots changed, disappeared, or became inaccessible after scan."
