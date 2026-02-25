#!/usr/bin/env python3
"""
Check running process executables against the VirusTotal database.
Signed executables are skipped by default.  macOS only.

Usage:
    echo "your-virustotal-api-key" > .vtkey
    python3 checkproc.py
    python3 checkproc.py --check-signed
    python3 checkproc.py --pid 1234 5678
    python3 checkproc.py --path /usr/local/bin/suspicious
    python3 checkproc.py --network-only
    python3 checkproc.py --submit --yes
    python3 checkproc.py --kill --yes
    python3 checkproc.py -q
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import signal
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone

import psutil
import requests

VT_API_URL = "https://www.virustotal.com/api/v3/files"
DEFAULT_RATE_LIMIT_DELAY = 15
DEFAULT_HTTP_TIMEOUT = 30
MAX_VT_RETRIES = 5
MAX_UPLOAD_SIZE = 32 * 1024 * 1024
CRYPTEX_PREFIX = "/System/Volumes/Preboot/Cryptexes/"

# ANSI color helpers — disabled when stdout is not a terminal
_USE_COLOR = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
RED = "\033[91m" if _USE_COLOR else ""
GREEN = "\033[92m" if _USE_COLOR else ""
YELLOW = "\033[93m" if _USE_COLOR else ""
RESET = "\033[0m" if _USE_COLOR else ""


# ---------------------------------------------------------------------------
# API key
# ---------------------------------------------------------------------------

def get_api_key(keyfile: str) -> str:
    try:
        with open(keyfile) as f:
            key = f.read().strip()
    except FileNotFoundError:
        print(f"Error: Key file not found: {keyfile}", file=sys.stderr)
        print(f"  echo 'your-api-key' > {keyfile}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"Error: Cannot read key file: {keyfile}", file=sys.stderr)
        sys.exit(1)
    if not key:
        print(f"Error: Key file is empty: {keyfile}", file=sys.stderr)
        sys.exit(1)
    try:
        mode = os.stat(keyfile).st_mode & 0o777
        if mode & 0o077:
            print(f"Warning: {keyfile} is accessible by others (mode {oct(mode)}). "
                  f"Consider: chmod 600 {keyfile}", file=sys.stderr)
    except OSError:
        pass
    return key


# ---------------------------------------------------------------------------
# SQLite cache
# ---------------------------------------------------------------------------

class CacheDB:
    SCHEMA = (
        "CREATE TABLE IF NOT EXISTS vt_cache("
        "sha256 TEXT PRIMARY KEY, "
        "engines_total INT, "
        "engines_flagged INT, "
        "checked_at TEXT)"
    )

    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, timeout=5)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(self.SCHEMA)
        self.conn.commit()

    def lookup(self, sha256: str, max_age_hours: float | None = None) -> sqlite3.Row | None:
        row = self.conn.execute(
            "SELECT * FROM vt_cache WHERE sha256 = ?", (sha256,)
        ).fetchone()
        if row is None:
            return None
        if max_age_hours is not None:
            checked_at = row["checked_at"]
            if not checked_at:
                return None
            age = datetime.now(timezone.utc) - datetime.fromisoformat(checked_at)
            if age.total_seconds() > max_age_hours * 3600:
                return None
        return row

    def store(self, sha256: str, total: int, flagged: int) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT OR REPLACE INTO vt_cache(sha256, engines_total, engines_flagged, checked_at) "
            "VALUES (?, ?, ?, ?)",
            (sha256, total, flagged, now),
        )
        self.conn.commit()

    def delete(self, sha256: str) -> None:
        self.conn.execute("DELETE FROM vt_cache WHERE sha256 = ?", (sha256,))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256_of_file(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 16):
                h.update(chunk)
    except (PermissionError, OSError) as e:
        print(e, file=sys.stderr)
        return None
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Code signature verification
# ---------------------------------------------------------------------------

def verify_codesign(path: str) -> bool:
    """Return True if the binary has a valid code signature."""
    try:
        result = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", path],
            capture_output=True, timeout=10,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


# ---------------------------------------------------------------------------
# Process enumeration
# ---------------------------------------------------------------------------

def get_network_pids() -> set[int]:
    pids = set()
    for conn in psutil.net_connections(kind="inet"):
        if conn.pid:
            pids.add(conn.pid)
    return pids


def collect_processes(
    network_only: bool = False,
    filter_pids: set[int] | None = None,
    filter_paths: set[str] | None = None,
    skip_cryptex: bool = False,
) -> dict[str, list[tuple[int, str]]]:
    """Return dict mapping executable path -> list of (pid, name)."""
    net_pids = get_network_pids() if network_only else None
    exes: dict[str, list[tuple[int, str]]] = {}
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            if network_only and info["pid"] not in net_pids:
                continue
            if filter_pids is not None and info["pid"] not in filter_pids:
                continue
            exe = info.get("exe")
            if not exe or not os.path.isfile(exe):
                continue
            if skip_cryptex and exe.startswith(CRYPTEX_PREFIX):
                continue
            real_exe = os.path.realpath(exe)
            if filter_paths is not None and real_exe not in filter_paths and exe not in filter_paths:
                continue
            exes.setdefault(real_exe, []).append((info["pid"], info["name"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return exes


# ---------------------------------------------------------------------------
# VirusTotal API
# ---------------------------------------------------------------------------

def query_virustotal(
    sha256: str, api_key: str, timeout: int = DEFAULT_HTTP_TIMEOUT,
) -> tuple[int, int] | str | None:
    """Query VT for a hash.

    Returns:
        (malicious_count, engines_total) on success,
        "not_found" if the hash is not in VT (404),
        None on error (retries exhausted).
    """
    for attempt in range(1, MAX_VT_RETRIES + 1):
        try:
            resp = requests.get(
                f"{VT_API_URL}/{sha256}",
                headers={"x-apikey": api_key},
                timeout=timeout,
            )
        except requests.exceptions.ConnectionError:
            print(f"  [connection error "
                  f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
            if attempt == MAX_VT_RETRIES:
                return None
            time.sleep(5 * attempt)
            continue
        except requests.exceptions.Timeout:
            print(f"  [request timed out after {timeout}s "
                  f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
            if attempt == MAX_VT_RETRIES:
                return None
            time.sleep(5 * attempt)
            continue
        if resp.status_code == 404:
            return "not_found"
        if resp.status_code == 429:
            if attempt == MAX_VT_RETRIES:
                print(f"  [rate limited — giving up after {MAX_VT_RETRIES} retries]",
                      file=sys.stderr)
                return None
            print(f"  [rate limited — waiting 60s "
                  f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
            time.sleep(60)
            continue
        if resp.status_code in (401, 403):
            print(f"  [HTTP {resp.status_code} — bad or unauthorized API key]",
                  file=sys.stderr)
            return None
        if resp.status_code >= 500:
            print(f"  [HTTP {resp.status_code} "
                  f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
            if attempt == MAX_VT_RETRIES:
                return None
            time.sleep(5 * attempt)
            continue
        if resp.status_code >= 400:
            print(f"  [HTTP {resp.status_code}]", file=sys.stderr)
            return None
        try:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        except (KeyError, ValueError) as e:
            print(f"  [unexpected VT response: {e}]", file=sys.stderr)
            return None
        return stats["malicious"], sum(stats.values())
    return None


def submit_to_virustotal(
    path: str, api_key: str, timeout: int = DEFAULT_HTTP_TIMEOUT,
) -> str | None:
    """Upload a file to VT for scanning. Returns analysis ID or None."""
    try:
        file_size = os.path.getsize(path)
    except OSError as e:
        print(f"  [upload skipped: {e}]", file=sys.stderr)
        return None

    if file_size > MAX_UPLOAD_SIZE:
        print(f"  [upload skipped: file too large "
              f"({file_size / 1024 / 1024:.1f} MB > 32 MB)]", file=sys.stderr)
        return None

    for attempt in range(1, MAX_VT_RETRIES + 1):
        try:
            with open(path, "rb") as f:
                resp = requests.post(
                    VT_API_URL,
                    headers={"x-apikey": api_key},
                    files={"file": (os.path.basename(path), f)},
                    timeout=timeout,
                )
            if resp.status_code == 429:
                if attempt == MAX_VT_RETRIES:
                    print(f"  [upload rate limited — giving up after "
                          f"{MAX_VT_RETRIES} retries]", file=sys.stderr)
                    return None
                print(f"  [upload rate limited — waiting 60s "
                      f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
                time.sleep(60)
                continue
            if resp.status_code >= 500:
                print(f"  [upload HTTP {resp.status_code} "
                      f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
                if attempt == MAX_VT_RETRIES:
                    return None
                time.sleep(5 * attempt)
                continue
            if resp.status_code >= 400:
                print(f"  [upload failed: HTTP {resp.status_code}]", file=sys.stderr)
                return None
            return resp.json()["data"]["id"]
        except (requests.exceptions.ConnectionError,
                requests.exceptions.Timeout) as e:
            print(f"  [upload failed: {e} "
                  f"(attempt {attempt}/{MAX_VT_RETRIES})]", file=sys.stderr)
            if attempt == MAX_VT_RETRIES:
                return None
            time.sleep(5 * attempt)
            continue
        except (OSError, KeyError) as e:
            print(f"  [upload failed: {e}]", file=sys.stderr)
            return None
    return None


# ---------------------------------------------------------------------------
# Kill helpers
# ---------------------------------------------------------------------------

def kill_process(pid: int) -> str:
    """Kill a process with SIGTERM then SIGKILL. Returns status string."""
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return "gone"
    except PermissionError:
        return "denied"

    time.sleep(3)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "killed"
    except PermissionError:
        pass  # still alive but owned by another user, try SIGKILL

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return "killed"
    except PermissionError:
        return "denied"

    time.sleep(1)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "killed"
    except PermissionError:
        pass

    return "stuck"


# ---------------------------------------------------------------------------
# iMessage
# ---------------------------------------------------------------------------

def send_imessage(contact: str, message: str) -> bool:
    """Send a message via iMessage using osascript via stdin. Returns True on success."""
    script = (
        'on run argv\n'
        '  set msg to item 1 of argv\n'
        '  set cntct to item 2 of argv\n'
        '  tell application "Messages" to send msg '
        'to buddy cntct of (1st account whose service type = iMessage)\n'
        'end run\n'
    )
    try:
        result = subprocess.run(
            ["osascript", "-", message, contact],
            input=script, capture_output=True, text=True, timeout=30,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

def confirm_upload(path: str, auto_yes: bool) -> bool:
    if auto_yes:
        return True
    try:
        answer = input(f"  Submit {path} to VirusTotal? [y/N] ")
        return answer.strip().lower() == "y"
    except EOFError:
        return False


def confirm_kill(path: str, proc_count: int, auto_yes: bool) -> bool:
    if auto_yes:
        return True
    try:
        answer = input(
            f"  Kill {proc_count} {_plural(proc_count, 'process', 'processes')} for {path}? [y/N] "
        )
        return answer.strip().lower() == "y"
    except EOFError:
        return False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_keyfile = os.path.join(script_dir, ".vtkey")
    default_db = os.path.join(script_dir, ".checkproc.sqlite")

    parser = argparse.ArgumentParser(
        description="Check unsigned running processes against VirusTotal."
    )
    parser.add_argument(
        "--keyfile", default=default_keyfile,
        help=f"Path to file containing VT API key (default: {default_keyfile})",
    )
    parser.add_argument(
        "--check-signed", action="store_true",
        help="Also check signed executables against VirusTotal",
    )
    parser.add_argument(
        "--db", default=default_db,
        help=f"Path to SQLite cache (default: {default_db})",
    )
    parser.add_argument(
        "--network-only", action="store_true",
        help="Only scan processes with active network connections (use sudo for all)",
    )
    parser.add_argument(
        "--pid", type=int, nargs="+", metavar="PID",
        help="Only scan the specified process ID(s)",
    )
    parser.add_argument(
        "--path", nargs="+", metavar="PATH",
        help="Scan the specified executable path(s)",
    )
    parser.add_argument(
        "--skip-cryptex", action="store_true",
        help="Skip executables under /System/Volumes/Preboot/Cryptexes/",
    )
    parser.add_argument(
        "--timeout", type=int, default=DEFAULT_HTTP_TIMEOUT, metavar="SECS",
        help=f"HTTP timeout for VT requests (default: {DEFAULT_HTTP_TIMEOUT})",
    )
    parser.add_argument(
        "--rate-limit", type=int, default=DEFAULT_RATE_LIMIT_DELAY, metavar="SECS",
        help=f"Delay between VT requests (default: {DEFAULT_RATE_LIMIT_DELAY})",
    )
    parser.add_argument(
        "--max-age", type=float, default=None, metavar="HOURS",
        help="Re-check cached entries older than this many hours",
    )
    parser.add_argument(
        "-f", "--force", action="store_true",
        help="Ignore cache and re-check all binaries",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="Only print output when detections are found",
    )
    parser.add_argument(
        "--submit", action="store_true",
        help="Prompt to upload binaries not found in the VT database",
    )
    parser.add_argument(
        "-y", "--yes", action="store_true",
        help="Skip confirmation prompts (used with --submit and/or --kill)",
    )
    parser.add_argument(
        "--kill", action="store_true",
        help="Kill processes whose executables are flagged as malicious",
    )
    parser.add_argument(
        "--imsg", metavar="CONTACT",
        help="Send detections via iMessage to CONTACT (phone or email)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output results as JSON (implies --quiet)",
    )

    return parser.parse_args()


# ---------------------------------------------------------------------------
# Pluralization helper
# ---------------------------------------------------------------------------

def _plural(n: int, singular: str, plural: str | None = None) -> str:
    if plural is None:
        plural = singular + "s"
    return singular if n == 1 else plural


# ---------------------------------------------------------------------------
# Scan loop
# ---------------------------------------------------------------------------

def scan_executables(
    args: argparse.Namespace,
    exes: dict[str, list[tuple[int, str]]],
    cache: CacheDB,
    log: Callable[[str], None],
) -> tuple[
    list[tuple[str, str, int, int, list[tuple[int, str]]]],
    list[str],
    int, int, int,
]:
    """Scan each executable: check signature, cache, and VT.

    Returns (flagged, not_found_paths, cached_count, queried_count, submitted_count).
    """
    api_key: str | None = None
    flagged: list[tuple[str, str, int, int, list[tuple[int, str]]]] = []
    not_found_paths: list[str] = []
    cached_count = 0
    queried_count = 0
    submitted_count = 0
    api_calls = 0

    for i, (exe_path, procs) in enumerate(sorted(exes.items()), 1):
        pids_str = ", ".join(str(p) for p, _ in procs) if procs else "(not running)"
        log(f"[{i}/{len(exes)}] {exe_path}")
        log(f"  PIDs:    {pids_str}")

        # Hash
        sha256 = sha256_of_file(exe_path)
        if sha256 is None:
            log("  Result:  SKIP (unreadable)")
            log()
            continue

        log(f"  SHA-256: {sha256}")

        # Signature check
        signed = verify_codesign(exe_path)
        if signed:
            log(f"  Signed:  {GREEN}Valid{RESET}")
            if not args.check_signed:
                log(f"  Result:  Skipped (trusted signature)")
                log()
                continue
        else:
            log(f"  Signed:  {YELLOW}No valid signature{RESET}")

        # Cache lookup (unless --force)
        if not args.force:
            row = cache.lookup(sha256, max_age_hours=args.max_age)
            if row is not None:
                engines_flagged = row["engines_flagged"]
                engines_total = row["engines_total"]
                if engines_flagged > 0:
                    log(f"  Result:  {RED}{engines_flagged}/{engines_total} "
                        f"engines flagged [CACHED]{RESET}")
                    flagged.append((exe_path, sha256, engines_flagged, engines_total, procs))
                else:
                    log(f"  Result:  {GREEN}0/{engines_total} clean [CACHED]{RESET}")
                cached_count += 1
                log()
                continue

        # Query VirusTotal
        if api_key is None:
            api_key = get_api_key(args.keyfile)
        if api_calls > 0:
            time.sleep(args.rate_limit)
        api_calls += 1
        queried_count += 1

        result = query_virustotal(sha256, api_key, timeout=args.timeout)

        if result is None:
            log(f"  Result:  {YELLOW}VT query failed (retries exhausted){RESET}")
        elif result == "not_found":
            log(f"  Result:  {YELLOW}Not found in VirusTotal database{RESET}")
            not_found_paths.append(exe_path)

            if args.submit and confirm_upload(exe_path, args.yes):
                time.sleep(args.rate_limit)
                api_calls += 1
                analysis_id = submit_to_virustotal(
                    exe_path, api_key, timeout=args.timeout,
                )
                if analysis_id:
                    submitted_count += 1
                    log(f"  Submitted: https://www.virustotal.com/gui/file-analysis/{analysis_id}")
                    cache.delete(sha256)
        else:
            vt_flagged, vt_total = result
            cache.store(sha256, vt_total, vt_flagged)
            if vt_flagged > 0:
                log(f"  Result:  {RED}{vt_flagged}/{vt_total} engines flagged [FLAGGED]{RESET}")
                flagged.append((exe_path, sha256, vt_flagged, vt_total, procs))
            else:
                log(f"  Result:  {GREEN}0/{vt_total} clean{RESET}")

        log()

    return flagged, not_found_paths, cached_count, queried_count, submitted_count


# ---------------------------------------------------------------------------
# Report output
# ---------------------------------------------------------------------------

def print_report(
    args: argparse.Namespace,
    exes: dict[str, list[tuple[int, str]]],
    flagged: list[tuple[str, str, int, int, list[tuple[int, str]]]],
    not_found_paths: list[str],
    cached_count: int,
    queried_count: int,
    submitted_count: int,
    log: Callable[[str], None],
) -> None:
    """Print JSON or human-readable report, handle --kill and --imsg."""
    # JSON output
    if args.json:
        json_result = {
            "detections": [
                {
                    "path": exe_path,
                    "sha256": sha256,
                    "engines_flagged": mal,
                    "engines_total": total,
                    "processes": [{"pid": pid, "name": name} for pid, name in procs],
                    "vt_link": f"https://www.virustotal.com/gui/file/{sha256}",
                }
                for exe_path, sha256, mal, total, procs in flagged
            ],
            "not_found": not_found_paths,
            "summary": {
                "cached": cached_count,
                "queried": queried_count,
                "submitted": submitted_count,
                "total_executables": len(exes),
            },
        }
        print(json.dumps(json_result, indent=2))
        return

    # Summary
    log("=" * 72)
    summary_parts = []
    if cached_count:
        summary_parts.append(f"{cached_count} from cache")
    if queried_count:
        summary_parts.append(f"{queried_count} checked against VT")
    if summary_parts:
        log("  " + ", ".join(summary_parts))

    log(f"\n  {len(flagged)} {_plural(len(flagged), 'detection')}")
    if not_found_paths:
        log(f"  {len(not_found_paths)} not in VirusTotal database")
    if submitted_count:
        log(f"  {submitted_count} submitted to VirusTotal")

    # Hints
    hints = []
    if cached_count:
        hints.append("Rerun with --force to re-check cached results.")
    if not_found_paths and not args.submit:
        hints.append("Rerun with --submit to upload unknown binaries to VirusTotal.")
    if flagged and not args.kill and any(procs for _, _, _, _, procs in flagged):
        hints.append("Rerun with --kill to terminate flagged processes.")
    if hints:
        log()
        for hint in hints:
            log(f"  {hint}")

    log()

    # Detections report (always printed, even in --quiet mode)
    if flagged:
        n = len(flagged)
        print(f"{RED}⚠  {n} {_plural(n, 'executable')} flagged as malicious:{RESET}\n")
        for exe_path, sha256, mal, total, procs in flagged:
            names = ", ".join(f"{name} (PID {pid})" for pid, name in procs)
            print(f"  {exe_path}")
            print(f"    Detections: {mal}/{total}")
            if names:
                print(f"    Processes:  {names}")
            print(f"    VT link:   https://www.virustotal.com/gui/file/{sha256}")
            print()

        # Kill
        if args.kill:
            killed_count = 0
            failed_count = 0
            gone_count = 0
            stuck_count = 0
            for exe_path, sha256, mal, total, procs in flagged:
                if not procs:
                    continue
                if not confirm_kill(exe_path, len(procs), args.yes):
                    continue
                for pid, name in procs:
                    status = kill_process(pid)
                    if status == "killed":
                        killed_count += 1
                    elif status == "gone":
                        gone_count += 1
                    elif status == "denied":
                        failed_count += 1
                    elif status == "stuck":
                        stuck_count += 1
            if killed_count:
                print(f"  Killed {killed_count} {_plural(killed_count, 'process', 'processes')}.")
            if gone_count:
                print(f"  {gone_count} {_plural(gone_count, 'process', 'processes')} already exited.")
            if failed_count:
                print(f"  Failed to kill {failed_count} {_plural(failed_count, 'process', 'processes')} (try sudo).")
            if stuck_count:
                print(f"  {stuck_count} {_plural(stuck_count, 'process', 'processes')} did not terminate.")

        # iMessage
        if args.imsg:
            summary_lines = []
            for exe_path, sha256, mal, total, procs in flagged:
                summary_lines.append(f"{exe_path}: {mal}/{total}")
            message = f"checkproc: {len(flagged)} {_plural(len(flagged), 'detection')} — " + "; ".join(summary_lines)
            ok = send_imessage(args.imsg, message)
            if ok:
                log(f"  iMessage sent to {args.imsg}")
            else:
                print(f"  Failed to send iMessage to {args.imsg}", file=sys.stderr)
    else:
        log("No malicious executables detected.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    args = parse_args()
    if args.json:
        args.quiet = True

    if args.network_only and os.geteuid() != 0:
        print(f"Error: --network-only requires root privileges to see all connections.",
              file=sys.stderr)
        print(f"  sudo {shlex.join(sys.argv)}", file=sys.stderr)
        sys.exit(1)

    quiet = args.quiet

    def log(msg: str = "") -> None:
        if not quiet:
            print(msg)

    # Open cache
    cache = CacheDB(args.db)

    try:
        # Collect processes
        filter_pids = set(args.pid) if args.pid else None
        filter_paths = {os.path.realpath(p) for p in args.path} if args.path else None

        if filter_pids or filter_paths:
            scope = "filtered"
        elif args.network_only:
            scope = "network-connected"
        else:
            scope = "running"

        log(f"Collecting {scope} processes...")
        exes = collect_processes(
            network_only=args.network_only,
            filter_pids=filter_pids,
            filter_paths=filter_paths,
            skip_cryptex=args.skip_cryptex,
        )

        # Warn about --pid values that didn't match
        if filter_pids:
            found_pids: set[int] = set()
            for procs in exes.values():
                for pid, _ in procs:
                    found_pids.add(pid)
            for pid in sorted(filter_pids - found_pids):
                print(f"Warning: PID {pid} not found among running processes",
                      file=sys.stderr)

        # --path: add non-running binaries
        if filter_paths:
            for path in sorted(filter_paths - set(exes)):
                if os.path.isfile(path):
                    exes[path] = []
                else:
                    print(f"Warning: Path not found: {path}", file=sys.stderr)

        log(f"Found {len(exes)} unique executable(s).\n")
        log("Checking signatures and querying VirusTotal...")
        log("-" * 72)

        flagged, not_found_paths, cached_count, queried_count, submitted_count = \
            scan_executables(args, exes, cache, log)

        print_report(
            args, exes, flagged, not_found_paths,
            cached_count, queried_count, submitted_count, log,
        )

    finally:
        cache.close()

    sys.exit(1 if flagged else 0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
