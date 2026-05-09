import os
import signal
import sys
import time

from repo_safety_scanner.scanner import run_command


def test_run_command_captures_successful_process():
    result = run_command([sys.executable, "-c", "print('ok')"], timeout_seconds=5)

    assert result.status == "ok"
    assert result.exit_code == 0
    assert result.stdout.strip() == "ok"
    assert result.stderr == ""
    assert result.duration_ms >= 0


def test_run_command_returns_timed_out_without_hanging():
    result = run_command(
        [sys.executable, "-c", "import time; time.sleep(2)"],
        timeout_seconds=0.1,
    )

    assert result.status == "timed_out"
    assert result.exit_code is None
    assert result.duration_ms < 2000


def test_run_command_kills_descendant_processes_on_timeout(tmp_path):
    pidfile = tmp_path / "child.pid"
    result = run_command(
        [
            sys.executable,
            "-c",
            "import pathlib, subprocess, sys, time; "
            f"pidfile = pathlib.Path({str(pidfile)!r}); "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "pidfile.write_text(str(p.pid), encoding='utf-8'); "
            "time.sleep(30)",
        ],
        timeout_seconds=0.2,
    )

    assert result.status == "timed_out"
    child_pid = int(pidfile.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        os.kill(child_pid, signal.SIGKILL)
        raise AssertionError(f"descendant process {child_pid} survived timeout cleanup")
