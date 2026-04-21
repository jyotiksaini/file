#!/usr/bin/env python3
"""
File Integrity Monitor (FIM)
============================
A Python-based tool that detects unauthorized or unexpected changes to files
by computing and comparing cryptographic hash values.

Supports:
  - Recursive directory scanning
  - Multiple hash algorithms (MD5, SHA-1, SHA-256)
  - Baseline initialization and change detection
  - Timestamp tracking
  - Console output + optional log/report file export

Usage Examples:
  # Initialize baseline for a directory
  python file_integrity_monitor.py --init --dir /path/to/monitor

  # Check for changes using SHA-256 (default)
  python file_integrity_monitor.py --check --dir /path/to/monitor

  # Use a different algorithm and export a report
  python file_integrity_monitor.py --check --dir /path/to/monitor --algo md5 --report report.txt

  # Specify a custom baseline file location
  python file_integrity_monitor.py --init --dir /path/to/monitor --baseline /tmp/my_baseline.json
"""

import os
import sys
import json
import hashlib
import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path


# ──────────────────────────────────────────────
# Constants
# ──────────────────────────────────────────────

DEFAULT_BASELINE_FILE = "fim_baseline.json"
DEFAULT_ALGORITHM     = "sha256"
SUPPORTED_ALGORITHMS  = ["md5", "sha1", "sha256"]
CHUNK_SIZE            = 65_536   # 64 KB – efficient for large files


# ──────────────────────────────────────────────
# Logging setup
# ──────────────────────────────────────────────

def setup_logger(log_file: str | None = None) -> logging.Logger:
    """
    Configure a logger that writes to stdout and, optionally, to a file.

    Args:
        log_file: Path to an optional log file.

    Returns:
        A configured Logger instance.
    """
    logger = logging.getLogger("FIM")
    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter("%(message)s")

    # Console handler – always present
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    # File handler – only when --report is supplied
    if log_file:
        try:
            fh = logging.FileHandler(log_file, encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except OSError as exc:
            logger.warning(f"[WARN] Could not open log file '{log_file}': {exc}")

    return logger


# ──────────────────────────────────────────────
# Hashing
# ──────────────────────────────────────────────

def compute_hash(filepath: str, algorithm: str = DEFAULT_ALGORITHM) -> str | None:
    """
    Compute the cryptographic hash of a file using chunked reading so that
    even very large files are handled without loading everything into memory.

    Args:
        filepath:  Absolute or relative path to the file.
        algorithm: Hash algorithm name – 'md5', 'sha1', or 'sha256'.

    Returns:
        Hex-digest string, or None if the file cannot be read.
    """
    h = hashlib.new(algorithm)  # Creates the right hash object dynamically

    try:
        with open(filepath, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):   # walrus operator – Python 3.8+
                h.update(chunk)
        return h.hexdigest()
    except PermissionError:
        print(f"  [SKIP] Permission denied: {filepath}", file=sys.stderr)
    except FileNotFoundError:
        print(f"  [SKIP] File not found (race condition?): {filepath}", file=sys.stderr)
    except OSError as exc:
        print(f"  [SKIP] OS error reading '{filepath}': {exc}", file=sys.stderr)

    return None


# ──────────────────────────────────────────────
# Directory scanning
# ──────────────────────────────────────────────

def scan_directory(directory: str, algorithm: str) -> dict:
    """
    Walk a directory tree recursively and compute a hash for every file found.

    Args:
        directory: Root directory to scan.
        algorithm: Hash algorithm to use.

    Returns:
        Dict mapping relative file path → {hash, size, modified_at}.
    """
    snapshot = {}
    root = Path(directory).resolve()

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    for dirpath, _dirs, files in os.walk(root):
        for filename in files:
            abs_path = Path(dirpath) / filename

            # Store paths relative to the scanned root for portability
            try:
                rel_path = str(abs_path.relative_to(root))
            except ValueError:
                rel_path = str(abs_path)  # fallback – should not happen

            file_hash = compute_hash(str(abs_path), algorithm)
            if file_hash is None:
                continue   # Skip unreadable files – already warned above

            try:
                stat = abs_path.stat()
                size      = stat.st_size
                mtime_utc = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
            except OSError:
                size      = -1
                mtime_utc = "unknown"

            snapshot[rel_path] = {
                "hash":        file_hash,
                "size_bytes":  size,
                "modified_at": mtime_utc,
            }

    return snapshot


# ──────────────────────────────────────────────
# Baseline I/O
# ──────────────────────────────────────────────

def save_baseline(snapshot: dict, directory: str, algorithm: str,
                  baseline_path: str) -> None:
    """
    Persist the snapshot dict as a JSON baseline file.

    Args:
        snapshot:      Dict produced by scan_directory().
        directory:     The root directory that was scanned.
        algorithm:     Hash algorithm used.
        baseline_path: Destination JSON file path.
    """
    payload = {
        "meta": {
            "directory":  str(Path(directory).resolve()),
            "algorithm":  algorithm,
            "created_at": datetime.now(tz=timezone.utc).isoformat(),
            "file_count": len(snapshot),
        },
        "files": snapshot,
    }

    try:
        with open(baseline_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
    except OSError as exc:
        raise OSError(f"Cannot write baseline to '{baseline_path}': {exc}") from exc


def load_baseline(baseline_path: str) -> dict:
    """
    Load and validate an existing baseline JSON file.

    Args:
        baseline_path: Path to the JSON baseline.

    Returns:
        The parsed payload dict containing 'meta' and 'files' keys.
    """
    try:
        with open(baseline_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Baseline file not found: '{baseline_path}'. "
            "Run with --init first."
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Baseline file is corrupted or not valid JSON: {exc}") from exc

    # Basic schema validation
    if "files" not in payload or "meta" not in payload:
        raise ValueError("Baseline file is missing required 'files' or 'meta' keys.")

    return payload


# ──────────────────────────────────────────────
# Core commands
# ──────────────────────────────────────────────

def cmd_init(directory: str, algorithm: str, baseline_path: str,
             logger: logging.Logger) -> int:
    """
    Scan the directory, build the baseline, and save it.

    Returns:
        Exit code (0 = success, 1 = failure).
    """
    logger.info("=" * 60)
    logger.info("  FILE INTEGRITY MONITOR — INITIALIZE BASELINE")
    logger.info("=" * 60)
    logger.info(f"  Directory : {Path(directory).resolve()}")
    logger.info(f"  Algorithm : {algorithm.upper()}")
    logger.info(f"  Baseline  : {baseline_path}")
    logger.info("-" * 60)

    try:
        logger.info("Scanning files …")
        snapshot = scan_directory(directory, algorithm)
    except (FileNotFoundError, NotADirectoryError) as exc:
        logger.error(f"[ERROR] {exc}")
        return 1

    try:
        save_baseline(snapshot, directory, algorithm, baseline_path)
    except OSError as exc:
        logger.error(f"[ERROR] {exc}")
        return 1

    logger.info(f"\n  ✔  Baseline created with {len(snapshot)} file(s).")
    logger.info(f"     Saved to: {baseline_path}")
    logger.info("=" * 60)
    return 0


def cmd_check(directory: str, algorithm: str, baseline_path: str,
              logger: logging.Logger) -> int:
    """
    Compare the current state of the directory against the stored baseline.

    Returns:
        Exit code (0 = no changes, 1 = changes detected or error).
    """
    logger.info("=" * 60)
    logger.info("  FILE INTEGRITY MONITOR — CHECK FOR CHANGES")
    logger.info("=" * 60)

    # ── Load baseline ──────────────────────────────────────────
    try:
        payload = load_baseline(baseline_path)
    except (FileNotFoundError, ValueError) as exc:
        logger.error(f"[ERROR] {exc}")
        return 1

    meta     = payload["meta"]
    baseline = payload["files"]

    # Respect the algorithm stored in the baseline unless overridden
    effective_algo = algorithm if algorithm != DEFAULT_ALGORITHM else meta.get("algorithm", DEFAULT_ALGORITHM)
    scan_dir       = directory or meta.get("directory", directory)

    logger.info(f"  Directory : {Path(scan_dir).resolve()}")
    logger.info(f"  Algorithm : {effective_algo.upper()}")
    logger.info(f"  Baseline  : {baseline_path}  (created {meta.get('created_at', 'N/A')})")
    logger.info("-" * 60)

    # ── Scan current state ─────────────────────────────────────
    try:
        logger.info("Scanning current files …\n")
        current = scan_directory(scan_dir, effective_algo)
    except (FileNotFoundError, NotADirectoryError) as exc:
        logger.error(f"[ERROR] {exc}")
        return 1

    # ── Compare ────────────────────────────────────────────────
    baseline_keys = set(baseline.keys())
    current_keys  = set(current.keys())

    modified = []
    new_files = []
    deleted   = []

    # Modified: present in both, but hash differs
    for path in baseline_keys & current_keys:
        if baseline[path]["hash"] != current[path]["hash"]:
            modified.append(path)

    # New: in current but not in baseline
    for path in current_keys - baseline_keys:
        new_files.append(path)

    # Deleted: in baseline but not in current
    for path in baseline_keys - current_keys:
        deleted.append(path)

    # ── Report ─────────────────────────────────────────────────
    total_changes = len(modified) + len(new_files) + len(deleted)

    if total_changes == 0:
        logger.info("  ✔  No changes detected. All files match the baseline.")
    else:
        logger.info(f"  ⚠  {total_changes} change(s) detected!\n")

        if modified:
            logger.info(f"  MODIFIED  ({len(modified)} file(s))")
            logger.info("  " + "-" * 55)
            for path in sorted(modified):
                b = baseline[path]
                c = current[path]
                logger.info(f"    ~ {path}")
                logger.info(f"        Baseline hash : {b['hash']}")
                logger.info(f"        Current hash  : {c['hash']}")
                logger.info(f"        Size          : {b['size_bytes']} B  →  {c['size_bytes']} B")
                logger.info(f"        Last modified : {c['modified_at']}")
            logger.info("")

        if new_files:
            logger.info(f"  NEW FILES ({len(new_files)} file(s))")
            logger.info("  " + "-" * 55)
            for path in sorted(new_files):
                c = current[path]
                logger.info(f"    + {path}")
                logger.info(f"        Hash          : {c['hash']}")
                logger.info(f"        Size          : {c['size_bytes']} B")
                logger.info(f"        Last modified : {c['modified_at']}")
            logger.info("")

        if deleted:
            logger.info(f"  DELETED   ({len(deleted)} file(s))")
            logger.info("  " + "-" * 55)
            for path in sorted(deleted):
                logger.info(f"    - {path}")
            logger.info("")

    # ── Summary footer ─────────────────────────────────────────
    logger.info("-" * 60)
    logger.info(f"  Scanned      : {len(current)} file(s)")
    logger.info(f"  Baseline had : {len(baseline)} file(s)")
    logger.info(f"  Modified     : {len(modified)}")
    logger.info(f"  New          : {len(new_files)}")
    logger.info(f"  Deleted      : {len(deleted)}")
    logger.info(f"  Checked at   : {datetime.now(tz=timezone.utc).isoformat()}")
    logger.info("=" * 60)

    return 1 if total_changes else 0


# ──────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """Define and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="file_integrity_monitor",
        description="Monitor file integrity by tracking cryptographic hashes.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create a baseline for /var/www
  python file_integrity_monitor.py --init --dir /var/www

  # Check for changes (SHA-256 by default)
  python file_integrity_monitor.py --check --dir /var/www

  # Use MD5 and export a report
  python file_integrity_monitor.py --check --dir /var/www --algo md5 --report report.txt

  # Use a custom baseline path
  python file_integrity_monitor.py --init --dir /var/www --baseline /etc/fim/baseline.json
        """,
    )

    # Mutually exclusive primary actions
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--init",
        action="store_true",
        help="Scan the directory and create (or overwrite) the baseline.",
    )
    action.add_argument(
        "--check",
        action="store_true",
        help="Compare the current state against the stored baseline.",
    )

    parser.add_argument(
        "--dir",
        required=True,
        metavar="DIRECTORY",
        help="Directory to scan (required).",
    )
    parser.add_argument(
        "--baseline",
        default=DEFAULT_BASELINE_FILE,
        metavar="FILE",
        help=f"Path to the baseline JSON file (default: {DEFAULT_BASELINE_FILE}).",
    )
    parser.add_argument(
        "--algo",
        choices=SUPPORTED_ALGORITHMS,
        default=DEFAULT_ALGORITHM,
        metavar="ALGO",
        help=f"Hash algorithm: {', '.join(SUPPORTED_ALGORITHMS)} (default: {DEFAULT_ALGORITHM}).",
    )
    parser.add_argument(
        "--report",
        default=None,
        metavar="FILE",
        help="Optional path to write the full report as a plain-text log file.",
    )

    return parser


def main() -> int:
    parser = build_parser()
    args   = parser.parse_args()

    logger = setup_logger(log_file=args.report)

    if args.init:
        return cmd_init(
            directory     = args.dir,
            algorithm     = args.algo,
            baseline_path = args.baseline,
            logger        = logger,
        )
    elif args.check:
        return cmd_check(
            directory     = args.dir,
            algorithm     = args.algo,
            baseline_path = args.baseline,
            logger        = logger,
        )

    return 0   # Should never reach here due to mutually_exclusive_group


if __name__ == "__main__":
    sys.exit(main())
