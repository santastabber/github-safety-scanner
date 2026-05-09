from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class CommandResult:
    status: str
    exit_code: Optional[int]
    duration_ms: int
    stdout: str
    stderr: str
    error: Optional[str] = None


def build_clone_command(repo_url: str, repo_dir: Path) -> list[str]:
    return [
        "git",
        "-c",
        "core.symlinks=false",
        "clone",
        "--depth=1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        repo_url,
        str(repo_dir),
    ]


def build_scanner_commands(repo_dir: Path, artifact_dir: Path) -> dict[str, list[str]]:
    repo = str(repo_dir)
    return {
        "trivy": [
            "trivy",
            "fs",
            "--format",
            "json",
            "--scanners",
            "vuln,secret,misconfig",
            "--skip-db-update=false",
            "--output",
            str(artifact_dir / "trivy.json"),
            repo,
        ],
        "gitleaks": [
            "gitleaks",
            "detect",
            "--source",
            repo,
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            str(artifact_dir / "gitleaks.json"),
            "--exit-code",
            "0",
        ],
        "semgrep": [
            "semgrep",
            "scan",
            "--config",
            "p/default",
            "--json",
            "--output",
            str(artifact_dir / "semgrep.json"),
            repo,
        ],
        "osv": [
            "osv-scanner",
            "scan",
            "--recursive",
            "--format",
            "json",
            "--output",
            str(artifact_dir / "osv-scanner.json"),
            repo,
        ],
        "syft": ["syft", repo, "-o", f"syft-json={artifact_dir / 'syft.json'}"],
        "grype": [
            "grype",
            f"sbom:{artifact_dir / 'syft.json'}",
            "-o",
            "json",
            "--file",
            str(artifact_dir / "grype.json"),
        ],
    }


def run_command(command: list[str], timeout_seconds: float, cwd: Optional[Path] = None) -> CommandResult:
    started = time.monotonic()
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd) if cwd else None,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout, stderr = process.communicate(timeout=timeout_seconds)
        returncode = process.returncode
        status = "ok" if returncode == 0 else "failed"
        return CommandResult(
            status=status,
            exit_code=returncode,
            duration_ms=int((time.monotonic() - started) * 1000),
            stdout=stdout[-4000:],
            stderr=stderr[-4000:],
            error=None if status == "ok" else stderr[-1000:] or stdout[-1000:],
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            killed_stdout, killed_stderr = process.communicate()
            stdout = killed_stdout or stdout
            stderr = killed_stderr or stderr
        return CommandResult(
            status="timed_out",
            exit_code=None,
            duration_ms=int((time.monotonic() - started) * 1000),
            stdout=stdout[-4000:],
            stderr=stderr[-4000:],
            error=f"command timed out after {timeout_seconds} seconds",
        )
    except OSError as exc:
        return CommandResult(
            status="failed",
            exit_code=None,
            duration_ms=int((time.monotonic() - started) * 1000),
            stdout="",
            stderr="",
            error=str(exc),
        )
