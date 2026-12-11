# Storage Optimisation

A local, read-only Windows storage analyser for finding duplicate files, understanding disk usage, and checking whether files on one drive already exist on another.

Storage Optimisation is deliberately conservative. It scans and reports. It does **not** delete, move, rename, modify, or deduplicate your files automatically.

## What it does

- Scans selected folders, fixed drives, removable drives, and optionally network drives.
- Finds exact duplicate candidates using a staged pipeline: file size, partial hash, then full content hash.
- Reads each drive on its own thread, so two disks (for example a backup and a portable drive) are read at the same time.
- Reuses cached hashes for unchanged files so repeat and resumed scans are significantly faster.
- Compares a configurable portable/work drive against a configurable trusted backup drive.
- Provides a local Streamlit dashboard with drive selection, preflight checks, step-by-step live progress with time remaining, stop controls, diagnostics, filters, and report views.
- Runs scans as a background worker that keeps going if the dashboard is closed, writes a log per scan, and keeps Windows awake while it works.
- Reports largest files and folders, extension usage, old files, duplicate groups, scan errors, and backup/portable comparisons.
- Exports Excel and CSV reports for manual review.
- Keeps going past inaccessible, locked, missing, long-path, offline cloud-placeholder, and hashing-error files and records the issue instead of silently ignoring it.
- Records scan state in SQLite/JSON so stopped, crashed, or interrupted scans can be diagnosed and resumed.
- Can be packaged as a standalone Windows app folder with PyInstaller.

## Safety model

The scanner is designed for inspection first.

It does not:

- delete files;
- move or rename files;
- modify file contents or metadata;
- follow symlinks or reparse points by default;
- scan the Recycle Bin by default;
- scan common Windows/system/cache folders by default.

Application state is written only under the project folder by default:

```text
data\
reports\
```

The packaged app uses `%LOCALAPPDATA%\StorageOptimisation` instead. Set `STORAGE_OPTIMISER_HOME` to use another folder in either mode.

Original scanned files are opened only as needed for metadata and content hashing.

Use separate paths for the database, progress file, scan control and stop request. Reserve the database's `-wal`, `-shm` and `-journal` paths for SQLite. If a check blocks a scan, preserve the existing files and select unused paths or restore a known cache and its matching state files. The app checks older caches and state files against their expected structure before reuse.

## Requirements

- Windows 10 or Windows 11
- Python 3.10+ (tests run on Python 3.12; the packaged build uses Python 3.13)

Python packages:

- Streamlit
- pandas
- openpyxl

## Installation

```bat
git clone https://github.com/Terru03/Storage-Optimisation.git
cd Storage-Optimisation
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Local configuration is optional. To customise drive letters or scanning rules:

```bat
copy config.example.json config.json
```

`config.json` is ignored by Git and should contain machine-specific settings.

## Recommended first run

Start with the bundled synthetic test data:

```bat
run_scan.bat test
```

Then open the dashboard:

```bat
run_dashboard.bat
```

Only move on to real drives after the test scan and dashboard work correctly.

## Dashboard

Run:

```bat
run_dashboard.bat
```

The dashboard provides:

- explicit scan-target selection;
- preflight results before a scan starts;
- live progress per scan step, with amount done, read speed, time left, and duplicates found so far;
- stop controls and resume of interrupted scans;
- drive and scan diagnostics, including the scan worker log when a scan fails;
- duplicate groups;
- portable files not found on the backup drive, and portable files already backed up;
- biggest files and folders;
- drive-space and extension summaries;
- scan-error review and CSV export;
- report export controls.

The scan-target controls decide what is actually scanned. Results filters only change what is displayed.

Scans run in a separate background process. Closing the browser tab or the dashboard does not stop a scan; open the dashboard again to follow it, or use **Stop Scan**.

The dashboard binds to `127.0.0.1` only and has no login. Do not expose it to a network without adding authentication.

File and folder links use local `file:///` links and do not modify the target.

## Scan modes

### Test

```bat
run_scan.bat test
```

Scans the repository's `test_data` folder.

### Backup vs portable

```bat
run_scan.bat backup_vs_portable
```

Scans the two drive letters configured as `backup_drive` and `portable_drive`.

The default example uses:

```text
backup_drive   = B:
portable_drive = P:
```

These are only defaults and can be changed in `config.json`.

### Media only

```bat
run_scan.bat media_only
```

Scans detected drives but indexes only extensions listed in `media_only_extensions`.

### Full

```bat
run_scan.bat full
```

Scans detected fixed and removable drives after applying the configured exclusions and optional drive allowlist.

A full-drive scan can take hours and is I/O intensive, so it needs explicit confirmation: the dashboard shows a confirmation box, the interactive CLI asks you to type `YES`, and non-interactive use needs `--confirm-full-scan`. Keep external drives connected until the scan finishes or is stopped cleanly.

### Explicit roots

The CLI can scan only paths you choose, regardless of the automatic drive mode:

```bat
python -m storage_optimiser.cli scan --mode full --root "D:\Photos" --root "E:\Projects"
```

Repeat `--root` for each path.

## Preflight

The CLI and dashboard run the same checks before a scan:

- each root exists and can be listed;
- duplicate or nested roots;
- fixed, removable, network, or system drive type;
- large drives that will take a long time;
- write access and free space for the database and reports;
- invalid hash or chunk settings;
- symlink, Recycle Bin, and system-folder settings;
- app output located inside a scan root;
- missing or offline drives.

Each finding is `OK`, `Warning` (you may continue after review), or `Blocking problem` (the scan cannot start). Run preflight on its own with:

```bat
python -m storage_optimiser.cli preflight --mode full --root D:\ --json
```

## How duplicate detection works

The scanner avoids full-hashing every file unnecessarily.

1. Index file metadata into SQLite.
2. Group files by identical size.
3. Calculate a partial hash only for same-size candidates (samples from the start, middle, and end of each file).
4. Full-hash only files that still match after the partial hash.
5. Group matching full hashes as exact duplicate candidates.

SHA-256 is the default hashing algorithm. Cache reuse requires the same path, file identity, size, modification time and algorithm. Older caches without file identities are refreshed as files are scanned. Changing `partial_hash_bytes` refreshes the samples. Matching full hashes can still be reused unless the new samples disagree. The scanner checks files again after reading them and omits changed or unreadable candidates. Hardlinks do not count as additional reclaimable space.

Two paths to the same physical file count once, even when they appear under different drive labels. A portable file only counts as backed up when the backup location contains a separate matching file. The dashboard and exports recalculate duplicate totals from saved file records. Run a fresh scan if an older record lacks file identities.

This identifies exact byte-for-byte matches. It does not attempt perceptual photo/video similarity detection.

## Verify a duplicate group before manual cleanup

A scan is a snapshot. An in-place edit that preserves timestamps can escape a metadata check, especially on Windows. On the **Duplicates** tab, select a group and choose **Verify group now**. The check reads every member again, even when the group extends beyond the displayed rows. It compares full digests with the saved result, checks current SHA-256 equality, and confirms at least two distinct physical files. Large groups may take time to read.

For the CLI, use the saved scan ID and the group's full digest and per-file size in bytes from `duplicate_groups.csv`. Replace the example values and `FULL_DIGEST` with your own.

~~~bat
python -m storage_optimiser.cli verify-group --scan-id 7 --full-hash FULL_DIGEST --size 1048576
~~~

Verification returns a non-zero exit code for an unverified group. Missing or changed files, stale sources and interrupted scans require investigation. A successful check records no permanent approval. Keep an independent backup and decide which copies you need. The check never modifies or removes scanned files.

Verification checks all selected roots before and after reading the group. A finished scan needs matching, accessible roots at the start and end of the scan and at both verification checks. If a removable drive disconnected, the root folder changed or the saved records are incomplete, reconnect the original sources and run a fresh scan. A crashed worker can still resume from its initial snapshot when no final snapshot was written and all sources match.

## Progress and long scans

A scan runs in three steps, and the dashboard shows the current one:

1. **Listing files**: progress is data listed against the drives' used space.
2. **Quick-checking same-size files**: progress is files checked.
3. **Comparing full file contents**: progress is bytes read. Its size is known as soon as step 2 ends.

Time remaining is based on recent speed in the current step, so it adapts when the scanner moves between fast and slow drives. The duplicate count shown during step 3 is a live estimate; the final figures come from the stored hashes when the scan ends.

Reading is done with one reader thread per drive, so different disks work in parallel while each disk still reads one file at a time. On a hard drive plus an external SSD this made scans about 1.5x faster. The slowest drive sets the overall pace.

The scanner reports a heartbeat at least every few seconds. If none arrives for `progress_stall_seconds`, the dashboard warns that the scan may be stalled; this usually means a drive is waking up or a damaged file is very slow to read.

## Stop, crash, and recovery

**Stop Scan** asks the worker to stop after the current file or hash chunk. Work done so far is saved and the scan is marked `cancelled`.

If the worker dies, the next status check marks the scan `interrupted`. Starting the same scan again with `--recovery auto` checks the latest matching scan, lists the roots again and validates cached work. If an interrupted scan's source changes, the previous result becomes `stale` and the new scan bypasses cached hashes. Use `--recovery restart` to force fresh hashing of all candidates.

```bat
python -m storage_optimiser.cli status
python -m storage_optimiser.cli scan --mode test --recovery resume
python -m storage_optimiser.cli scan --mode test --recovery restart
```

Each background scan writes a uniquely named log. Rotation keeps the last 20 recognised logs and preserves older, unmarked logs. An unrelated file at the configured stop request path blocks a new scan and remains untouched.

```text
data\logs\scan-YYYYMMDD-HHMMSS-<id>.log
```

The log contains the preflight result, one progress line per minute, and the full error trace if the worker crashes. The dashboard shows its last lines when a scan fails or is interrupted.

## Reports

Excel:

```bat
export_report.bat
```

CSV:

```bat
export_csv.bat
```

Or use the CLI:

```bat
python -m storage_optimiser.cli export --format both
```

CSV export can also include the complete file index:

```bat
python -m storage_optimiser.cli export --format csv --include-all-files
```

Reports are written under `reports\` by default and can include:

- summary statistics, scan status, completeness, and source freshness;
- duplicate groups and duplicate files;
- files on the portable drive also found on the backup drive;
- portable files not found on the backup drive;
- large files;
- old files;
- extension summaries;
- folder-size summaries;
- scan errors and skipped files.

CSV output streams full result tables. Excel uses the entire saved scan to check for separate backup copies, identify duplicates and calculate totals. Each detail sheet then displays up to `report_max_rows_per_sheet` rows (at most 200,000). A backup still counts when its path falls outside the displayed rows. The summary counts each displayed file path once across the file sheets. File names that start like a spreadsheet formula are made inert before export.

Automatic exports use numbered names when a report already exists. Use a new filename for an explicit Excel or error CSV export. A custom CSV report folder must be new or empty and cannot be a symlink or junction. The exporter publishes `summary.csv` last. Treat a folder without it as incomplete and export again to a new folder. On non-Windows systems the output filesystem must support hard links.

## Configuration

Copy `config.example.json` to `config.json` before changing local settings.

Important options include:

| Setting | Purpose |
|---|---|
| `backup_drive` | Drive treated as the trusted backup reference. |
| `portable_drive` | Drive compared against the backup reference. |
| `drive_allowlist` | Restrict automatic drive scans to selected drive letters. |
| `include_network_drives` | Include mapped/network drives in automatic discovery. |
| `include_system_folders` | Allow normally excluded Windows/system folders. |
| `scan_recycle_bin` | Include `$Recycle.Bin`. |
| `follow_symlinks` | Follow symlinks/reparse points. Disabled by default to avoid loops. |
| `media_only_extensions` | Extensions indexed by `media_only` mode. |
| `partial_hash_bytes` | Size of each sample read during partial hashing. |
| `hash_algorithm` | Content-hash algorithm, default `sha256`. |
| `full_hash_max_mb` | Optional size limit for full hashing. `0` means no size limit. |
| `full_hash_large_files` | Whether files above the optional full-hash limit may still be hashed. |
| `skip_files_above_mb` | Optional metadata/indexing skip threshold. `0` disables it. |
| `parallel_drive_hashing` | Read different drives at the same time. Default `true`. |
| `hash_threads_per_drive` | Reader threads per drive. Keep `1` for hard drives; `2` can help on fast SSDs. |
| `prevent_sleep_during_scan` | Ask Windows not to sleep while a scan runs. The screen can still turn off. Default `true`. |
| `heartbeat_seconds` | How often the scanner reports progress. |
| `progress_stall_seconds` | How long without a heartbeat before the dashboard warns about a stall. |
| `max_skip_events` | Cap on stored per-file skip details; totals are always kept. |
| `large_file_threshold_mb` | Threshold used for large-file reporting. |
| `old_file_days` | Age threshold used for old-file reporting. |
| `excluded_folder_names` | Folder names skipped during normal scans. |
| `excluded_path_fragments` | Case-insensitive path fragments skipped during normal scans. |
| `excluded_path_patterns` | Optional case-insensitive wildcard path exclusions. |

Project-generated databases, progress files, logs, reports, and local configuration are excluded from Git by default.

## Scan states and errors

A scan can end as:

- `complete`: finished without recorded scan issues;
- `complete_with_errors`: finished but one or more files/folders could not be processed;
- `cancelled`: stopped cleanly after a stop request;
- `interrupted`: the worker ended without finishing (crash, forced close, or restart);
- `failed`: a fatal scanner error stopped the run;
- `stale`: a source drive changed, so the result is no longer treated as current.

Non-fatal problems are recorded with the affected path, phase, error type, and message. Re-running a scan reuses cached hashes for unchanged files.

## Packaged Windows app

Build a standalone app folder (needs Windows and Python 3.13):

```bat
build_windows.bat
```

The build creates a repo-local `.build-venv`, installs the exact versions in `requirements-build.lock.txt`, runs a clean PyInstaller build, rejects caches, secrets, real config, and local paths in the output, then smoke-tests the packaged scanner, reports, and dashboard. Output:

```text
dist\StorageOptimisation\StorageOptimisation.exe
```

Keep the whole `dist\StorageOptimisation` folder together. Double-clicking the EXE starts the dashboard; the CLI is available as `StorageOptimisation.exe --cli <command>`.

## Tests

The repository includes scanner, hashing, recovery, preflight, report, and packaging tests using temporary/synthetic data. They do not need real backup or portable drives.

Run them with Python's built-in `unittest` runner:

```bat
python -m unittest discover -s tests -p "test_*.py"
```

Packaging smoke test (scans temporary data and builds reports, then removes it):

```bat
python -m storage_optimiser.launcher --smoke-test
```

To generate a larger synthetic test tree:

```bat
python tests\generate_synthetic_dataset.py C:\temp\storage-scan-data --files 10000 --large-mb 64
```

The generator refuses to populate a non-empty output folder.

## Privacy

Storage Optimisation runs locally. There is no account system, telemetry service, cloud database, or automatic upload of filenames or hashes.

The dashboard is served locally by Streamlit on `127.0.0.1`. If you intentionally change Streamlit's network configuration or expose it beyond localhost, you are responsible for securing that deployment.

## Limitations

- Windows is the supported platform.
- A full scan of large disks can take a long time because exact duplicate confirmation requires reading candidate file contents. The slowest drive involved sets the pace.
- Offline/cloud-placeholder files may be skipped until they are available locally.
- Duplicate results are review information, not instructions to delete files.
- The packaged app is built locally with the included script; there is no published installer.

## Licence

Released under the MIT Licence. See `LICENSE`.
