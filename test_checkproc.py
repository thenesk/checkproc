"""Tests for checkproc.py — all external dependencies mocked."""

from __future__ import annotations

import json
import os
import signal
import sqlite3
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch, call

import psutil
import pytest
import requests

import checkproc


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

FAKE_EXE = "/usr/bin/fakecmd"
FAKE_HASH = "ab" * 32  # 64-char hex string

VT_CLEAN = {
    "data": {"attributes": {"last_analysis_stats": {
        "malicious": 0, "undetected": 70, "harmless": 0,
        "suspicious": 0, "timeout": 0, "failure": 0,
        "confirmed-timeout": 0, "type-unsupported": 0,
    }}}
}

VT_FLAGGED = {
    "data": {"attributes": {"last_analysis_stats": {
        "malicious": 5, "undetected": 65, "harmless": 0,
        "suspicious": 0, "timeout": 0, "failure": 0,
        "confirmed-timeout": 0, "type-unsupported": 0,
    }}}
}


def make_vt_response(status_code=200, json_data=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data or VT_CLEAN
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.exceptions.HTTPError()
    return resp


@pytest.fixture
def tmp_keyfile(tmp_path):
    kf = tmp_path / ".vtkey"
    kf.write_text("test-api-key-1234\n")
    return str(kf)


@pytest.fixture
def tmp_cache(tmp_path):
    db_path = str(tmp_path / ".checkproc.sqlite")
    cache = checkproc.CacheDB(db_path)
    yield db_path, cache
    cache.close()


@pytest.fixture
def fake_unsigned_exe(tmp_path):
    exe = tmp_path / "unsigned_binary"
    exe.write_bytes(b"fake executable content")
    return str(exe)


def run_main(argv, monkeypatch):
    """Run checkproc.main() with the given argv, catching SystemExit."""
    monkeypatch.setattr("sys.argv", ["checkproc"] + argv)
    with pytest.raises(SystemExit) as exc_info:
        checkproc.main()
    return exc_info.value.code


# ---------------------------------------------------------------------------
# Cache tests
# ---------------------------------------------------------------------------

class TestCacheDB:
    def test_store_and_lookup(self, tmp_cache):
        _, cache = tmp_cache
        cache.store("abc123", 70, 0)
        row = cache.lookup("abc123")
        assert row is not None
        assert row["engines_total"] == 70
        assert row["engines_flagged"] == 0

    def test_lookup_miss(self, tmp_cache):
        _, cache = tmp_cache
        assert cache.lookup("nonexistent") is None

    def test_delete(self, tmp_cache):
        _, cache = tmp_cache
        cache.store("abc123", 70, 3)
        cache.delete("abc123")
        assert cache.lookup("abc123") is None

    def test_max_age_fresh(self, tmp_cache):
        _, cache = tmp_cache
        cache.store("abc123", 70, 0)
        row = cache.lookup("abc123", max_age_hours=24)
        assert row is not None

    def test_max_age_stale(self, tmp_cache):
        _, cache = tmp_cache
        cache.store("abc123", 70, 0)
        # Manually backdate the checked_at
        old_time = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
        cache.conn.execute(
            "UPDATE vt_cache SET checked_at = ? WHERE sha256 = ?",
            (old_time, "abc123"),
        )
        cache.conn.commit()
        row = cache.lookup("abc123", max_age_hours=24)
        assert row is None

    def test_force_bypass(self, tmp_cache, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        """--force should skip cache lookups."""
        db_path, cache = tmp_cache
        cache.store(FAKE_HASH, 70, 0)

        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        vt_called = []
        def fake_vt(*a, **kw):
            vt_called.append(True)
            return (0, 70)
        monkeypatch.setattr("checkproc.query_virustotal", fake_vt)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", db_path, "--force",
        ], monkeypatch)
        assert code == 0
        assert len(vt_called) == 1


# ---------------------------------------------------------------------------
# Codesign tests
# ---------------------------------------------------------------------------

class TestCodesign:
    def test_signed_binary_skipped(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "signed_app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: True)
        mock_vt = MagicMock()
        monkeypatch.setattr("checkproc.query_virustotal", mock_vt)

        code = run_main(["--keyfile", tmp_keyfile, "--db", ":memory:"], monkeypatch)
        assert code == 0
        mock_vt.assert_not_called()

    def test_check_signed_queries_vt(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "signed_app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: True)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--check-signed",
        ], monkeypatch)
        assert code == 0

    def test_unsigned_binary_checked(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        vt_called = []
        def fake_vt(*a, **kw):
            vt_called.append(True)
            return (0, 70)
        monkeypatch.setattr("checkproc.query_virustotal", fake_vt)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
        ], monkeypatch)
        assert code == 0
        assert len(vt_called) == 1

    def test_verify_codesign_returns_false_on_subprocess_error(self, monkeypatch):
        monkeypatch.setattr("subprocess.run", MagicMock(
            return_value=MagicMock(returncode=1)
        ))
        assert checkproc.verify_codesign("/some/path") is False

    def test_verify_codesign_returns_true_on_success(self, monkeypatch):
        monkeypatch.setattr("subprocess.run", MagicMock(
            return_value=MagicMock(returncode=0)
        ))
        assert checkproc.verify_codesign("/some/path") is True


# ---------------------------------------------------------------------------
# VT API tests
# ---------------------------------------------------------------------------

class TestQueryVirustotal:
    def test_clean_file(self, monkeypatch):
        monkeypatch.setattr("requests.get",
                            MagicMock(return_value=make_vt_response(200, VT_CLEAN)))
        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result == (0, 70)

    def test_flagged_file(self, monkeypatch):
        monkeypatch.setattr("requests.get",
                            MagicMock(return_value=make_vt_response(200, VT_FLAGGED)))
        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result == (5, 70)

    def test_404_returns_not_found(self, monkeypatch):
        monkeypatch.setattr("requests.get",
                            MagicMock(return_value=make_vt_response(404)))
        assert checkproc.query_virustotal(FAKE_HASH, "key") == "not_found"

    def test_rate_limit_retries(self, monkeypatch):
        responses = [make_vt_response(429), make_vt_response(200, VT_CLEAN)]
        mock_get = MagicMock(side_effect=responses)
        monkeypatch.setattr("requests.get", mock_get)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result == (0, 70)
        assert mock_get.call_count == 2

    def test_connection_error_retries(self, monkeypatch):
        mock_get = MagicMock(side_effect=requests.exceptions.ConnectionError())
        monkeypatch.setattr("requests.get", mock_get)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == checkproc.MAX_VT_RETRIES
        # Backoff sleeps: 5, 10, 15, 20 (no sleep after last attempt)
        assert sleep_args == [5 * i for i in range(1, checkproc.MAX_VT_RETRIES)]

    def test_timeout_error_retries_with_backoff(self, monkeypatch):
        mock_get = MagicMock(side_effect=requests.exceptions.Timeout())
        monkeypatch.setattr("requests.get", mock_get)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == checkproc.MAX_VT_RETRIES
        assert sleep_args == [5 * i for i in range(1, checkproc.MAX_VT_RETRIES)]

    def test_server_error_retries_then_gives_up(self, monkeypatch):
        mock_get = MagicMock(return_value=make_vt_response(500))
        monkeypatch.setattr("requests.get", mock_get)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == checkproc.MAX_VT_RETRIES
        assert sleep_args == [5 * i for i in range(1, checkproc.MAX_VT_RETRIES)]

    def test_server_error_then_success(self, monkeypatch):
        responses = [make_vt_response(500), make_vt_response(200, VT_CLEAN)]
        mock_get = MagicMock(side_effect=responses)
        monkeypatch.setattr("requests.get", mock_get)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result == (0, 70)
        assert mock_get.call_count == 2

    def test_401_no_retry(self, monkeypatch):
        mock_get = MagicMock(return_value=make_vt_response(401))
        monkeypatch.setattr("requests.get", mock_get)

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == 1

    def test_403_no_retry(self, monkeypatch):
        mock_get = MagicMock(return_value=make_vt_response(403))
        monkeypatch.setattr("requests.get", mock_get)

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == 1

    def test_other_4xx_no_retry(self, monkeypatch):
        mock_get = MagicMock(return_value=make_vt_response(400))
        monkeypatch.setattr("requests.get", mock_get)

        result = checkproc.query_virustotal(FAKE_HASH, "key")
        assert result is None
        assert mock_get.call_count == 1

    def test_timeout_passed_to_requests(self, monkeypatch):
        mock_get = MagicMock(return_value=make_vt_response(200, VT_CLEAN))
        monkeypatch.setattr("requests.get", mock_get)

        result = checkproc.query_virustotal(FAKE_HASH, "key", timeout=10)
        assert result == (0, 70)
        _, kwargs = mock_get.call_args
        assert kwargs["timeout"] == 10

    def test_malformed_json_returns_none(self, monkeypatch):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"data": {"attributes": {}}}
        monkeypatch.setattr("requests.get", MagicMock(return_value=resp))

        assert checkproc.query_virustotal(FAKE_HASH, "key") is None

    def test_invalid_json_returns_none(self, monkeypatch):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.side_effect = ValueError("bad json")
        monkeypatch.setattr("requests.get", MagicMock(return_value=resp))

        assert checkproc.query_virustotal(FAKE_HASH, "key") is None


# ---------------------------------------------------------------------------
# Process enumeration tests
# ---------------------------------------------------------------------------

class TestProcessEnumeration:
    def test_basic_listing(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main(["--keyfile", tmp_keyfile, "--db", ":memory:"], monkeypatch)
        assert code == 0

    def test_pid_filtering(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        def fake_collect(filter_pids=None, **kw):
            if filter_pids and 100 in filter_pids:
                return {fake_unsigned_exe: [(100, "target")]}
            return {}

        monkeypatch.setattr("checkproc.collect_processes", fake_collect)
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--pid", "100",
        ], monkeypatch)
        assert code == 0

    def test_network_only_filtering(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        net_exe = fake_unsigned_exe
        local_exe = "/usr/bin/local_only"

        def fake_collect(network_only=False, **kw):
            if network_only:
                return {net_exe: [(100, "networked")]}
            return {
                net_exe: [(100, "networked")],
                local_exe: [(200, "local")],
            }

        monkeypatch.setattr("checkproc.collect_processes", fake_collect)
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("os.geteuid", lambda: 0)
        vt_calls = []
        def fake_vt(*a, **kw):
            vt_calls.append(True)
            return (0, 70)
        monkeypatch.setattr("checkproc.query_virustotal", fake_vt)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--network-only",
        ], monkeypatch)
        assert code == 0
        assert len(vt_calls) == 1

    def test_warns_on_missing_pid(self, tmp_keyfile, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {})

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--pid", "99999",
        ], monkeypatch)
        assert code == 0
        assert "PID 99999 not found" in capsys.readouterr().err

    def test_path_adds_non_running_binary(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        real_exe = os.path.realpath(fake_unsigned_exe)
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {})
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        vt_called = []
        def fake_vt(*a, **kw):
            vt_called.append(True)
            return (0, 70)
        monkeypatch.setattr("checkproc.query_virustotal", fake_vt)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
            "--path", fake_unsigned_exe,
        ], monkeypatch)
        assert code == 0
        assert len(vt_called) == 1

    def test_warns_on_missing_path(self, tmp_keyfile, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {})

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
            "--path", "/nonexistent/binary",
        ], monkeypatch)
        assert code == 0
        assert "Path not found" in capsys.readouterr().err

    def test_filter_paths_passed_to_collect(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        """--path should pass filter_paths through to collect_processes."""
        real_exe = os.path.realpath(fake_unsigned_exe)
        collected_kw = {}
        def fake_collect(**kw):
            collected_kw.update(kw)
            return {real_exe: [(100, "app")]}
        monkeypatch.setattr("checkproc.collect_processes", fake_collect)
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
            "--path", fake_unsigned_exe,
        ], monkeypatch)
        assert code == 0
        assert collected_kw["filter_paths"] == {real_exe}

    def test_filter_paths_matches_unresolved_exe(self, tmp_path, monkeypatch):
        """--path symlink: if exe differs from realpath, match the original exe too."""
        real_exe = str(tmp_path / "real_binary")
        symlink_exe = str(tmp_path / "link_binary")
        # Create files so os.path.isfile works
        with open(real_exe, "w") as f:
            f.write("x")
        os.symlink(real_exe, symlink_exe)

        # Process reports symlink as exe; filter_paths contains only the symlink
        fake_proc = MagicMock()
        fake_proc.info = {"pid": 42, "name": "app", "exe": symlink_exe}
        monkeypatch.setattr("psutil.process_iter", lambda attrs: [fake_proc])
        monkeypatch.setattr("checkproc.get_network_pids", lambda: set())

        result = checkproc.collect_processes(filter_paths={symlink_exe})
        # The real_exe key should be present because exe (symlink) matched
        assert real_exe in result
        assert result[real_exe] == [(42, "app")]

    def test_skip_cryptex(self, tmp_keyfile, monkeypatch):
        cryptex_exe = "/System/Volumes/Preboot/Cryptexes/OS/usr/bin/something"
        normal_exe = "/usr/bin/normal"

        def fake_collect(skip_cryptex=False, **kw):
            all_exes = {
                cryptex_exe: [(100, "cryptex_app")],
                normal_exe: [(200, "normal_app")],
            }
            if skip_cryptex:
                return {e: p for e, p in all_exes.items()
                        if not e.startswith(checkproc.CRYPTEX_PREFIX)}
            return all_exes

        monkeypatch.setattr("checkproc.collect_processes", fake_collect)
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        vt_calls = []
        def fake_vt(*a, **kw):
            vt_calls.append(True)
            return (0, 70)
        monkeypatch.setattr("checkproc.query_virustotal", fake_vt)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--skip-cryptex",
        ], monkeypatch)
        assert code == 0
        assert len(vt_calls) == 1


# ---------------------------------------------------------------------------
# Kill tests
# ---------------------------------------------------------------------------

class TestKill:
    def _setup_flagged(self, monkeypatch, fake_unsigned_exe, tmp_keyfile):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "malware"), (200, "malware2")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (5, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

    def test_kill_with_yes(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.kill_process", lambda pid: "killed")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill", "--yes",
        ], monkeypatch)
        assert code == 1

    def test_kill_prompts_and_skips(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.confirm_kill", lambda path, count, auto: False)
        kill_mock = MagicMock()
        monkeypatch.setattr("checkproc.kill_process", kill_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill",
        ], monkeypatch)
        assert code == 1
        kill_mock.assert_not_called()

    def test_kill_sigterm_then_sigkill(self, monkeypatch):
        """kill_process should send SIGTERM, check, then SIGKILL if still alive."""
        signals_sent = []
        def fake_os_kill(pid, sig):
            signals_sent.append((pid, sig))
            # signal 0 check says still alive, final check says dead
            if sig == 0 and len([s for s in signals_sent if s[1] == 0]) >= 2:
                raise ProcessLookupError()
        monkeypatch.setattr("os.kill", fake_os_kill)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.kill_process(42)
        assert result == "killed"
        assert (42, signal.SIGTERM) in signals_sent
        assert (42, 0) in signals_sent
        assert (42, signal.SIGKILL) in signals_sent

    def test_kill_sigterm_sufficient(self, monkeypatch):
        """kill_process returns 'killed' if SIGTERM is enough."""
        signals_sent = []
        def fake_os_kill(pid, sig):
            signals_sent.append((pid, sig))
            if sig == 0:
                raise ProcessLookupError()
        monkeypatch.setattr("os.kill", fake_os_kill)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.kill_process(42)
        assert result == "killed"
        assert signals_sent == [(42, signal.SIGTERM), (42, 0)]

    def test_kill_process_already_gone(self, monkeypatch):
        def fake_os_kill(pid, sig):
            raise ProcessLookupError()
        monkeypatch.setattr("os.kill", fake_os_kill)

        result = checkproc.kill_process(42)
        assert result == "gone"

    def test_kill_process_permission_denied(self, monkeypatch):
        def fake_os_kill(pid, sig):
            raise PermissionError()
        monkeypatch.setattr("os.kill", fake_os_kill)

        result = checkproc.kill_process(42)
        assert result == "denied"

    def test_kill_process_stuck(self, monkeypatch):
        """kill_process returns 'stuck' if process survives SIGKILL."""
        def fake_os_kill(pid, sig):
            pass  # everything succeeds, process never dies
        monkeypatch.setattr("os.kill", fake_os_kill)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.kill_process(42)
        assert result == "stuck"

    def test_kill_shows_count(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.kill_process", lambda pid: "killed")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill", "--yes",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "Killed 2 processes." in out

    def test_kill_handles_gone(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.kill_process", lambda pid: "gone")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill", "--yes",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "2 processes already exited" in out

    def test_kill_handles_denied(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.kill_process", lambda pid: "denied")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill", "--yes",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "Failed to kill 2 processes (try sudo)" in out

    def test_no_kill_without_flag(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        kill_mock = MagicMock()
        monkeypatch.setattr("checkproc.kill_process", kill_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
        ], monkeypatch)
        assert code == 1
        kill_mock.assert_not_called()

    def test_kill_hint_when_flagged(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "Rerun with --kill" in out

    def test_no_kill_hint_when_active(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        self._setup_flagged(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.kill_process", lambda pid: "killed")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--kill", "--yes",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "Rerun with --kill" not in out


# ---------------------------------------------------------------------------
# Submit tests
# ---------------------------------------------------------------------------

class TestSubmit:
    def _setup_not_found(self, monkeypatch, fake_unsigned_exe, tmp_keyfile):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: "not_found")
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)
        monkeypatch.setattr("time.sleep", lambda s: None)

    def test_submit_uploads_on_confirm(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_not_found(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.confirm_upload", lambda p, y: True)
        upload_mock = MagicMock(return_value="analysis-123")
        monkeypatch.setattr("checkproc.submit_to_virustotal", upload_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--submit",
        ], monkeypatch)
        assert code == 0
        upload_mock.assert_called_once()

    def test_submit_skips_on_decline(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_not_found(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        monkeypatch.setattr("checkproc.confirm_upload", lambda p, y: False)
        upload_mock = MagicMock()
        monkeypatch.setattr("checkproc.submit_to_virustotal", upload_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--submit",
        ], monkeypatch)
        assert code == 0
        upload_mock.assert_not_called()

    def test_no_upload_without_submit_flag(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        self._setup_not_found(monkeypatch, fake_unsigned_exe, tmp_keyfile)
        upload_mock = MagicMock()
        monkeypatch.setattr("checkproc.submit_to_virustotal", upload_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
        ], monkeypatch)
        assert code == 0
        upload_mock.assert_not_called()

    def test_submit_deletes_cache_entry(self, tmp_cache, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        db_path, cache = tmp_cache
        cache.store(FAKE_HASH, 70, 0)

        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: "not_found")
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)
        monkeypatch.setattr("time.sleep", lambda s: None)
        monkeypatch.setattr("checkproc.submit_to_virustotal",
                            lambda *a, **kw: "analysis-123")

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", db_path,
            "--submit", "--yes", "--force",
        ], monkeypatch)
        assert code == 0
        assert cache.lookup(FAKE_HASH) is None

    def test_submit_to_virustotal_success(self, fake_unsigned_exe, monkeypatch):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"data": {"id": "analysis-123"}}
        monkeypatch.setattr("requests.post", MagicMock(return_value=resp))

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result == "analysis-123"

    def test_submit_to_virustotal_http_error(self, fake_unsigned_exe, monkeypatch):
        resp = MagicMock()
        resp.status_code = 500
        monkeypatch.setattr("requests.post", MagicMock(return_value=resp))

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result is None

    def test_submit_to_virustotal_too_large(self, tmp_path, monkeypatch):
        big_file = tmp_path / "big"
        big_file.write_bytes(b"\0")
        monkeypatch.setattr("os.path.getsize", lambda p: 33 * 1024 * 1024)

        result = checkproc.submit_to_virustotal(str(big_file), "key")
        assert result is None

    def test_submit_to_virustotal_connection_error(self, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("requests.post",
                            MagicMock(side_effect=requests.exceptions.ConnectionError()))
        monkeypatch.setattr("time.sleep", lambda s: None)
        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result is None

    def test_submit_retries_on_connection_error(self, fake_unsigned_exe, monkeypatch):
        responses = [
            requests.exceptions.ConnectionError(),
            MagicMock(status_code=200, json=MagicMock(return_value={"data": {"id": "a-1"}})),
        ]
        mock_post = MagicMock(side_effect=responses)
        monkeypatch.setattr("requests.post", mock_post)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result == "a-1"
        assert mock_post.call_count == 2
        assert sleep_args == [5]

    def test_submit_retries_on_server_error(self, fake_unsigned_exe, monkeypatch):
        resp_500 = MagicMock()
        resp_500.status_code = 500
        resp_ok = MagicMock()
        resp_ok.status_code = 200
        resp_ok.json.return_value = {"data": {"id": "a-2"}}
        mock_post = MagicMock(side_effect=[resp_500, resp_ok])
        monkeypatch.setattr("requests.post", mock_post)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result == "a-2"
        assert mock_post.call_count == 2
        assert sleep_args == [5]

    def test_submit_gives_up_after_max_retries(self, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("requests.post",
                            MagicMock(side_effect=requests.exceptions.Timeout()))
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result is None

    def test_submit_no_retry_on_4xx(self, fake_unsigned_exe, monkeypatch):
        resp = MagicMock()
        resp.status_code = 403
        mock_post = MagicMock(return_value=resp)
        monkeypatch.setattr("requests.post", mock_post)

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result is None
        assert mock_post.call_count == 1

    def test_submit_rate_limit_retries(self, fake_unsigned_exe, monkeypatch):
        resp_429 = MagicMock()
        resp_429.status_code = 429
        resp_ok = MagicMock()
        resp_ok.status_code = 200
        resp_ok.json.return_value = {"data": {"id": "a-3"}}
        mock_post = MagicMock(side_effect=[resp_429, resp_ok])
        monkeypatch.setattr("requests.post", mock_post)
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result == "a-3"
        assert mock_post.call_count == 2
        assert 60 in sleep_args

    def test_submit_rate_limit_gives_up(self, fake_unsigned_exe, monkeypatch):
        resp_429 = MagicMock()
        resp_429.status_code = 429
        mock_post = MagicMock(return_value=resp_429)
        monkeypatch.setattr("requests.post", mock_post)
        monkeypatch.setattr("time.sleep", lambda s: None)

        result = checkproc.submit_to_virustotal(fake_unsigned_exe, "key")
        assert result is None
        assert mock_post.call_count == checkproc.MAX_VT_RETRIES

    def test_vt_error_skips_submit(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        """When VT query returns None (error), should not offer --submit."""
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: None)
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)
        upload_mock = MagicMock()
        monkeypatch.setattr("checkproc.submit_to_virustotal", upload_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--submit", "--yes",
        ], monkeypatch)
        assert code == 0
        upload_mock.assert_not_called()
        out = capsys.readouterr().out
        assert "VT query failed" in out


# ---------------------------------------------------------------------------
# Argument parsing tests
# ---------------------------------------------------------------------------

class TestArgParsing:
    def test_yes_does_not_imply_submit(self, monkeypatch):
        """--yes is a modifier only, does not imply --submit."""
        monkeypatch.setattr("sys.argv", ["checkproc", "--yes"])
        args = checkproc.parse_args()
        assert args.yes is True
        assert args.submit is False

    def test_yes_with_submit(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["checkproc", "--submit", "--yes"])
        args = checkproc.parse_args()
        assert args.yes is True
        assert args.submit is True

    def test_yes_with_kill(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["checkproc", "--kill", "--yes"])
        args = checkproc.parse_args()
        assert args.yes is True
        assert args.kill is True

    def test_imsg_flag(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["checkproc", "--imsg", "+15551234567"])
        args = checkproc.parse_args()
        assert args.imsg == "+15551234567"

    def test_force_short_flag(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["checkproc", "-f"])
        args = checkproc.parse_args()
        assert args.force is True


# ---------------------------------------------------------------------------
# Output tests
# ---------------------------------------------------------------------------

class TestOutput:
    def test_quiet_suppresses_clean(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "-q",
        ], monkeypatch)
        assert code == 0
        assert capsys.readouterr().out == ""

    def test_quiet_shows_detections(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "malware")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (5, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--quiet",
        ], monkeypatch)
        assert code == 1
        out = capsys.readouterr().out
        assert "flagged as malicious" in out
        assert fake_unsigned_exe in out


# ---------------------------------------------------------------------------
# Exit code tests
# ---------------------------------------------------------------------------

class TestExitCode:
    def test_exit_0_when_clean(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main(["--keyfile", tmp_keyfile, "--db", ":memory:"], monkeypatch)
        assert code == 0

    def test_exit_1_when_flagged(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "malware")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (5, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main(["--keyfile", tmp_keyfile, "--db", ":memory:"], monkeypatch)
        assert code == 1


# ---------------------------------------------------------------------------
# iMessage tests
# ---------------------------------------------------------------------------

class TestIMessage:
    def test_send_imessage_calls_osascript(self, monkeypatch):
        mock_run = MagicMock(return_value=MagicMock(returncode=0))
        monkeypatch.setattr("subprocess.run", mock_run)

        result = checkproc.send_imessage("+15551234567", "test message")
        assert result is True
        args = mock_run.call_args[0][0]
        assert args[0] == "osascript"
        assert args[1] == "-"
        assert args[2] == "test message"
        assert args[3] == "+15551234567"
        kwargs = mock_run.call_args[1]
        assert "on run argv" in kwargs["input"]

    def test_send_imessage_passes_unsafe_chars_as_argv(self, monkeypatch):
        """Quotes and backslashes in message/contact are passed as argv, not in script."""
        mock_run = MagicMock(return_value=MagicMock(returncode=0))
        monkeypatch.setattr("subprocess.run", mock_run)

        checkproc.send_imessage('user"evil', 'msg"inject')
        args = mock_run.call_args[0][0]
        assert args[2] == 'msg"inject'
        assert args[3] == 'user"evil'
        # Script itself should not contain user data
        kwargs = mock_run.call_args[1]
        assert 'msg"inject' not in kwargs["input"]
        assert 'user"evil' not in kwargs["input"]

    def test_send_imessage_failure(self, monkeypatch):
        mock_run = MagicMock(return_value=MagicMock(returncode=1))
        monkeypatch.setattr("subprocess.run", mock_run)

        result = checkproc.send_imessage("+15551234567", "test message")
        assert result is False

    def test_imsg_called_on_detections(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "malware")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (5, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)
        imsg_calls = []
        monkeypatch.setattr("checkproc.send_imessage",
                            lambda c, m: imsg_calls.append((c, m)) or True)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
            "--imsg", "+15551234567",
        ], monkeypatch)
        assert code == 1
        assert len(imsg_calls) == 1
        assert imsg_calls[0][0] == "+15551234567"
        assert "1 detection" in imsg_calls[0][1]

    def test_imsg_not_called_when_clean(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)
        imsg_mock = MagicMock()
        monkeypatch.setattr("checkproc.send_imessage", imsg_mock)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:",
            "--imsg", "+15551234567",
        ], monkeypatch)
        assert code == 0
        imsg_mock.assert_not_called()


# ---------------------------------------------------------------------------
# Keyfile tests
# ---------------------------------------------------------------------------

class TestKeyfile:
    def test_reads_custom_keyfile(self, tmp_keyfile):
        key = checkproc.get_api_key(tmp_keyfile)
        assert key == "test-api-key-1234"

    def test_missing_keyfile_exits(self, tmp_path):
        with pytest.raises(SystemExit):
            checkproc.get_api_key(str(tmp_path / "nonexistent"))

    def test_empty_keyfile_exits(self, tmp_path):
        kf = tmp_path / ".vtkey"
        kf.write_text("  \n")
        with pytest.raises(SystemExit):
            checkproc.get_api_key(str(kf))

    def test_warns_on_loose_permissions(self, tmp_path, capsys):
        kf = tmp_path / ".vtkey"
        kf.write_text("test-key\n")
        os.chmod(str(kf), 0o644)
        checkproc.get_api_key(str(kf))
        assert "accessible by others" in capsys.readouterr().err

    def test_no_warning_on_strict_permissions(self, tmp_path, capsys):
        kf = tmp_path / ".vtkey"
        kf.write_text("test-key\n")
        os.chmod(str(kf), 0o600)
        checkproc.get_api_key(str(kf))
        assert "accessible by others" not in capsys.readouterr().err

    def test_keyfile_not_needed_when_all_signed(self, tmp_path, fake_unsigned_exe, monkeypatch):
        db_path = str(tmp_path / "test.sqlite")
        bad_keyfile = str(tmp_path / "nonexistent_key")

        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "signed")]
        })
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: True)
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)

        code = run_main(["--keyfile", bad_keyfile, "--db", db_path], monkeypatch)
        assert code == 0


# ---------------------------------------------------------------------------
# Confirm helpers
# ---------------------------------------------------------------------------

class TestConfirmUpload:
    def test_auto_yes(self):
        assert checkproc.confirm_upload("/some/path", auto_yes=True) is True

    def test_user_confirms(self, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt: "y")
        assert checkproc.confirm_upload("/some/path", auto_yes=False) is True

    def test_user_declines(self, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt: "n")
        assert checkproc.confirm_upload("/some/path", auto_yes=False) is False

    def test_eof_declines(self, monkeypatch):
        monkeypatch.setattr("builtins.input", MagicMock(side_effect=EOFError))
        assert checkproc.confirm_upload("/some/path", auto_yes=False) is False


class TestConfirmKill:
    def test_auto_yes(self):
        assert checkproc.confirm_kill("/some/path", 2, auto_yes=True) is True

    def test_user_confirms(self, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt: "y")
        assert checkproc.confirm_kill("/some/path", 2, auto_yes=False) is True

    def test_user_declines(self, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda prompt: "n")
        assert checkproc.confirm_kill("/some/path", 2, auto_yes=False) is False

    def test_eof_declines(self, monkeypatch):
        monkeypatch.setattr("builtins.input", MagicMock(side_effect=EOFError))
        assert checkproc.confirm_kill("/some/path", 2, auto_yes=False) is False


# ---------------------------------------------------------------------------
# Rate limit test
# ---------------------------------------------------------------------------

class TestRateLimit:
    def test_rate_limit_controls_delay(self, tmp_keyfile, fake_unsigned_exe, monkeypatch):
        sleep_args = []
        monkeypatch.setattr("time.sleep", lambda s: sleep_args.append(s))
        exe2 = fake_unsigned_exe + "2"
        hash2 = "cd" * 32
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app1")],
            exe2: [(200, "app2")],
        })
        monkeypatch.setattr("checkproc.sha256_of_file",
                            lambda p: FAKE_HASH if p == fake_unsigned_exe else hash2)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--rate-limit", "7",
        ], monkeypatch)
        assert code == 0
        assert 7 in sleep_args


# ---------------------------------------------------------------------------
# JSON output tests
# ---------------------------------------------------------------------------

class TestJsonOutput:
    def test_json_clean(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (0, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--json",
        ], monkeypatch)
        assert code == 0
        data = json.loads(capsys.readouterr().out)
        assert data["detections"] == []
        assert data["summary"]["queried"] == 1
        assert data["summary"]["total_executables"] == 1

    def test_json_flagged(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "malware")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: (5, 70))
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--json",
        ], monkeypatch)
        assert code == 1
        data = json.loads(capsys.readouterr().out)
        assert len(data["detections"]) == 1
        det = data["detections"][0]
        assert det["path"] == fake_unsigned_exe
        assert det["sha256"] == FAKE_HASH
        assert det["engines_flagged"] == 5
        assert det["engines_total"] == 70
        assert det["processes"] == [{"pid": 100, "name": "malware"}]
        assert "virustotal.com" in det["vt_link"]

    def test_json_not_found(self, tmp_keyfile, fake_unsigned_exe, monkeypatch, capsys):
        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)
        monkeypatch.setattr("checkproc.query_virustotal", lambda *a, **kw: "not_found")
        monkeypatch.setattr("checkproc.DEFAULT_RATE_LIMIT_DELAY", 0)

        code = run_main([
            "--keyfile", tmp_keyfile, "--db", ":memory:", "--json",
        ], monkeypatch)
        assert code == 0
        data = json.loads(capsys.readouterr().out)
        assert fake_unsigned_exe in data["not_found"]

    def test_json_implies_quiet(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["checkproc", "--json"])
        args = checkproc.parse_args()
        assert args.json is True


# ---------------------------------------------------------------------------
# Cache close safety test
# ---------------------------------------------------------------------------

class TestCacheClose:
    def test_cache_closed_on_api_key_error(self, tmp_path, fake_unsigned_exe, monkeypatch):
        """Cache should be closed even if get_api_key calls sys.exit."""
        db_path = str(tmp_path / "test.sqlite")
        bad_keyfile = str(tmp_path / "nonexistent_key")

        monkeypatch.setattr("checkproc.collect_processes", lambda **kw: {
            fake_unsigned_exe: [(100, "app")]
        })
        monkeypatch.setattr("checkproc.sha256_of_file", lambda p: FAKE_HASH)
        monkeypatch.setattr("checkproc.verify_codesign", lambda p: False)

        close_calls = []
        original_close = checkproc.CacheDB.close
        def tracking_close(self):
            close_calls.append(True)
            original_close(self)
        monkeypatch.setattr("checkproc.CacheDB.close", tracking_close)

        code = run_main([
            "--keyfile", bad_keyfile, "--db", db_path,
        ], monkeypatch)
        assert code == 1
        assert len(close_calls) == 1
