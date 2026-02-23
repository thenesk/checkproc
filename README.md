# checkproc

Check unsigned running processes against VirusTotal database. macOS only. Written with Claude.

Enumerates running processes, verifies code signatures via `codesign`, and queries VirusTotal. Validly signed binaries are skipped by default. Requires Python 3.10+.

## Setup

1. Get a free API key from [VirusTotal](https://www.virustotal.com/).

2. Install dependent python modules into local venv:

```bash
./install.sh
```

3. Save your API key:

```bash
echo 'your-api-key' > .vtkey
```

## Usage

```bash
./checkproc.sh                    # scan all running processes
sudo ./checkproc.sh               # full scan with root access
sudo ./checkproc.sh --network-only # only processes with network connections
./checkproc.sh --pid 1234 5678    # specific PID(s)
./checkproc.sh --path path/to/suspicious  # specific binary (even if not running)
./checkproc.sh --skip-cryptex     # skip Preboot Cryptex binaries
./checkproc.sh --check-signed     # also check signed binaries against VT
./checkproc.sh --force            # query VT even if in cache
./checkproc.sh --max-age 24       # re-check cached entries older than 24 hours
./checkproc.sh --submit           # prompt to upload unknown binaries to VT
./checkproc.sh --submit --yes     # upload unknown binaries without prompting
./checkproc.sh --kill             # prompt to kill flagged processes
./checkproc.sh --kill --yes       # kill flagged processes without prompting
./checkproc.sh -q                 # quiet mode, only output detections
./checkproc.sh --json             # machine-readable JSON output
./checkproc.sh --imsg +15551234567  # send detections via iMessage
```

Example — full scan skipping Cryptex binaries, re-checking stale cache entries, killing flagged processes, and submitting unknowns without prompting:
```bash
./checkproc.sh --skip-cryptex --max-age 24 --kill --submit --yes
```

## Options

| Flag | Description |
|---|---|
| `--keyfile PATH` | Path to VT API key file (default: `.vtkey`) |
| `--check-signed` | Also check signed executables against VT |
| `--db PATH` | Path to SQLite cache (default: `.checkproc.sqlite`) |
| `--network-only` | Only scan processes with active network connections (use `sudo` to see all) |
| `--pid PID [...]` | Only scan specific process ID(s) |
| `--path PATH [...]` | Scan specific executable(s) (including non-running binaries) |
| `--skip-cryptex` | Skip executables under `/System/Volumes/Preboot/Cryptexes/` |
| `--timeout SECS` | HTTP timeout for VT requests (default: 30) |
| `--rate-limit SECS` | Delay between VT requests (default: 15) |
| `--max-age HOURS` | Re-check cached entries older than this many hours |
| `-f`, `--force` | Ignore cache and re-check all binaries |
| `-q`, `--quiet` | Only print output when detections are found |
| `--json` | Output results as JSON (implies `--quiet`) |
| `--submit` | Prompt to upload binaries not found in the VT database |
| `-y`, `--yes` | Skip confirmation prompts (used with `--submit` and/or `--kill`) |
| `--kill` | Kill processes whose executables are flagged as malicious |
| `--imsg CONTACT` | Send any detections to CONTACT via iMessage |

## Cache

VT results are cached in a local SQLite database (`.checkproc.sqlite` by default) keyed by SHA-256 hash. This avoids redundant API calls across runs. Use `--force` to bypass the cache, or `--max-age HOURS` to re-query stale entries.

## Kill safety

`--kill` sends SIGTERM first, waits 3 seconds, then sends SIGKILL if the process is still alive. May require `sudo` to kill processes owned by other users.

## iMessage notifications

`--imsg CONTACT` sends a summary of detections via iMessage using `osascript`. CONTACT can be a phone number (`+1XXXXXXXXXX`) or an iMessage-associated email address.

## Exit codes

- `0` -- no detections
- `1` -- one or more executables flagged as malicious

## Tests

```bash
./run_tests.sh        # run all tests
./run_tests.sh -v     # verbose output
```

## Rate limits

The free VirusTotal API allows 4 requests per minute. checkproc waits 15 seconds by default between requests to satisfy the free rate limit.
