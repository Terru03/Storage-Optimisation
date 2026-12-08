import ctypes
import hashlib
import json
import os
import shutil
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    OK = "OK"
    WARNING = "Warning"
    BLOCKING = "Blocking problem"


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str
    path: str = ""

    def to_dict(self) -> dict[str, str]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(frozen=True)
class PreflightResult:
    mode: str
    roots: tuple[str, ...]
    findings: tuple[Finding, ...]

    @property
    def blocked(self) -> bool:
        return any(item.severity == Severity.BLOCKING for item in self.findings)

    @property
    def warnings(self) -> int:
        return sum(item.severity == Severity.WARNING for item in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "roots": list(self.roots),
            "blocked": self.blocked,
            "warnings": self.warnings,
            "findings": [item.to_dict() for item in self.findings],
        }


def normalize_root(path: str | Path) -> str:
    text = os.path.abspath(os.path.normpath(str(path).strip()))
    if len(text) == 2 and text[1] == ":":
        text += "\\"
    return text


def path_key(path: str | Path) -> str:
    return os.path.normcase(normalize_root(path)).casefold().rstrip("\\/")


def nearest_existing_parent(path: Path) -> Path | None:
    candidate = path
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate if candidate.exists() else None


def drive_type(path: str | Path) -> str:
    text = normalize_root(path)
    if os.name != "nt":
        return "directory"
    anchor = Path(text).anchor
    if not anchor:
        return "directory"
    try:
        value = int(ctypes.windll.kernel32.GetDriveTypeW(anchor))
    except Exception:
        return "unknown"
    return {
        0: "unknown",
        1: "invalid",
        2: "removable",
        3: "fixed",
        4: "network",
        5: "optical",
        6: "ramdisk",
    }.get(value, "unknown")


def is_system_drive_root(path: str | Path) -> bool:
    system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/").casefold()
    text = normalize_root(path).rstrip("\\/").casefold()
    return text == system_drive


def can_list_root(path: Path) -> tuple[bool, str]:
    try:
        with os.scandir(path) as entries:
            next(entries, None)
        return True, ""
    except (OSError, UnicodeError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def output_path_findings(config: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    targets = {
        "database": str(config.get("database_path") or "").strip(),
        "report": str(config.get("report_dir") or "").strip(),
    }
    for label, raw_target in targets.items():
        if not raw_target:
            findings.append(
                Finding(Severity.BLOCKING, f"{label}_path_missing", f"{label.title()} path is not configured.")
            )
            continue
        target = Path(raw_target)
        check = target.parent if label == "database" else target
        parent = nearest_existing_parent(check)
        if parent is None or not parent.is_dir() or not os.access(parent, os.W_OK):
            findings.append(
                Finding(
                    Severity.BLOCKING,
                    f"{label}_not_writable",
                    f"{label.title()} location has no writable parent.",
                    str(target),
                )
            )
        else:
            findings.append(
                Finding(Severity.OK, f"{label}_writable", f"{label.title()} location has writable parent.", str(target))
            )
            try:
                free_bytes = int(shutil.disk_usage(parent).free)
            except OSError:
                free_bytes = 0
            min_free_mb = max(1, int(config.get("min_output_free_mb", 256)))
            if free_bytes and free_bytes < min_free_mb * 1024**2:
                findings.append(
                    Finding(
                        Severity.WARNING,
                        f"{label}_low_space",
                        f"{label.title()} drive has less than {min_free_mb} MB free.",
                        str(target),
                    )
                )
    return findings


def run_preflight(mode: str, roots: list[str], config: dict[str, Any]) -> PreflightResult:
    findings: list[Finding] = []
    raw_roots = [str(root).strip() for root in roots if str(root).strip()]
    if not raw_roots:
        findings.append(Finding(Severity.BLOCKING, "no_roots", "No scan root selected."))
        return PreflightResult(mode, (), tuple([*findings, *output_path_findings(config)]))

    normalized = [normalize_root(root) for root in raw_roots]
    keys = [path_key(root) for root in normalized]
    seen: set[str] = set()
    for root, key in zip(normalized, keys):
        if key in seen:
            findings.append(Finding(Severity.BLOCKING, "duplicate_root", "Same scan root selected more than once.", root))
        seen.add(key)

    unique_pairs = list(dict.fromkeys(zip(keys, normalized)))
    for index, (left_key, left) in enumerate(unique_pairs):
        for right_key, right in unique_pairs[index + 1 :]:
            separator = "\\" if "\\" in left_key or "\\" in right_key else os.sep
            if right_key.startswith(left_key.rstrip("\\/") + separator) or left_key.startswith(
                right_key.rstrip("\\/") + separator
            ):
                findings.append(
                    Finding(Severity.BLOCKING, "nested_root", "Scan roots overlap because one sits inside another.", f"{left} | {right}")
                )

    for root in normalized:
        target = Path(root)
        if not target.exists():
            findings.append(Finding(Severity.BLOCKING, "root_missing", "Scan root does not exist or is offline.", root))
            continue
        if not target.is_dir():
            findings.append(Finding(Severity.BLOCKING, "root_not_directory", "Scan root is not a folder or drive.", root))
            continue
        if target.is_symlink() and not config.get("follow_symlinks", False):
            findings.append(
                Finding(Severity.BLOCKING, "reparse_root", "Scan root is a symlink/reparse path but traversal is disabled.", root)
            )
            continue
        accessible, detail = can_list_root(target)
        if not accessible:
            findings.append(Finding(Severity.BLOCKING, "root_inaccessible", f"Scan root cannot be listed. {detail}", root))
            continue
        kind = drive_type(root)
        findings.append(Finding(Severity.OK, "root_accessible", f"Scan root is accessible ({kind}).", root))
        if kind == "removable":
            findings.append(Finding(Severity.WARNING, "removable_drive", "Removable drive can disconnect during scan.", root))
        elif kind == "network":
            findings.append(Finding(Severity.WARNING, "network_drive", "Network drive can go offline or change during scan.", root))
        if mode == "full" and is_system_drive_root(root):
            findings.append(Finding(Severity.WARNING, "system_drive", "Full scan includes Windows system drive.", root))
        if mode in {"full", "media_only"}:
            try:
                used = int(shutil.disk_usage(root).used)
            except OSError:
                used = 0
            warning_gb = max(1, int(config.get("large_scan_warning_gb", 500)))
            if used >= warning_gb * 1024**3:
                findings.append(
                    Finding(
                        Severity.WARNING,
                        "large_scan",
                        f"Drive has at least {warning_gb} GB in use. Scan may be very long.",
                        root,
                    )
                )

    for enabled, code, message in (
        (config.get("follow_symlinks", False), "follow_symlinks_enabled", "Symlink/reparse traversal is enabled. Loop guards stay active."),
        (config.get("include_system_folders", False), "system_folders_enabled", "System-folder exclusions are disabled."),
        (config.get("scan_recycle_bin", False), "recycle_bin_enabled", "Recycle Bin scanning is enabled."),
    ):
        if enabled:
            findings.append(Finding(Severity.WARNING, code, message))

    algorithm = str(config.get("hash_algorithm", "sha256"))
    try:
        hashlib.new(algorithm)
    except (TypeError, ValueError):
        findings.append(Finding(Severity.BLOCKING, "invalid_hash_algorithm", f"Hash algorithm is not available: {algorithm}"))
    if int(config.get("partial_hash_bytes", 4 * 1024 * 1024) or 0) <= 0:
        findings.append(Finding(Severity.BLOCKING, "invalid_partial_hash_bytes", "partial_hash_bytes must be greater than zero."))
    if int(config.get("full_hash_chunk_bytes", 4 * 1024 * 1024) or 0) <= 0:
        findings.append(Finding(Severity.BLOCKING, "invalid_full_hash_chunk_bytes", "full_hash_chunk_bytes must be greater than zero."))

    if config.get("include_app_generated_files", False):
        output_targets = [str(config.get("database_path") or ""), str(config.get("report_dir") or "")]
        for output_target in output_targets:
            output_key = path_key(output_target) if output_target else ""
            if any(
                output_key == root_key or output_key.startswith(root_key.rstrip("\\/") + os.sep)
                for root_key in keys
                if root_key
            ):
                findings.append(
                    Finding(
                        Severity.BLOCKING,
                        "self_scanning_output",
                        "App output sits inside a scan root while app-generated files are enabled.",
                        output_target,
                    )
                )

    findings.extend(output_path_findings(config))
    if not any(item.severity == Severity.BLOCKING for item in findings):
        findings.append(Finding(Severity.OK, "configuration_valid", "No blocking configuration problem found."))
    return PreflightResult(mode, tuple(normalized), tuple(findings))


def format_preflight(result: PreflightResult) -> str:
    lines = [f"Preflight: {'BLOCKED' if result.blocked else 'ready'}"]
    for item in result.findings:
        suffix = f" | {item.path}" if item.path else ""
        lines.append(f"[{item.severity.value}] {item.message}{suffix}")
    return "\n".join(lines)


def root_state(path: str | Path) -> dict[str, Any]:
    normalized = normalize_root(path)
    target = Path(normalized)
    state: dict[str, Any] = {"path": normalized, "exists": False, "accessible": False, "identity": "missing"}
    try:
        stat = target.stat()
        accessible, _ = can_list_root(target)
        usage = shutil.disk_usage(target)
        identity_data = {
            "device": int(getattr(stat, "st_dev", 0) or 0),
            "inode": int(getattr(stat, "st_ino", 0) or 0),
            "mtime_ns": int(getattr(stat, "st_mtime_ns", 0) or 0),
            "total_bytes": int(usage.total),
        }
        state.update(
            {
                "exists": True,
                "accessible": accessible,
                "drive_type": drive_type(normalized),
                "identity": json.dumps(identity_data, sort_keys=True, separators=(",", ":")),
            }
        )
    except (OSError, UnicodeError, ValueError):
        pass
    return state


def snapshot_roots(roots: list[str]) -> dict[str, Any]:
    return {"roots": [root_state(root) for root in roots]}
