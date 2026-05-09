from __future__ import annotations

import asyncio
import shutil
import time
from pathlib import Path
from typing import Callable

from repo_safety_scanner.config import Settings
from repo_safety_scanner.db import (
    get_next_queued_scan,
    get_scan,
    insert_scanner_run,
    list_scanner_runs,
    update_scan,
    utc_now,
)
from repo_safety_scanner.reports import normalize_report, write_reports
from repo_safety_scanner.scanner import (
    CommandResult,
    build_clone_command,
    build_scanner_commands,
    run_command,
)

Runner = Callable[[list[str], float, Path | None], CommandResult]


def _clean(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def process_scan(settings: Settings, scan_id: str, runner: Runner = run_command) -> None:
    deadline = time.monotonic() + settings.max_scan_seconds
    scan = get_scan(settings.db_path, scan_id)
    scan_workspace = settings.scan_tmp_dir / scan.id
    repo_dir = scan_workspace / "repo"
    artifact_dir = settings.artifact_root / scan.id
    _clean(scan_workspace)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    scan_workspace.mkdir(parents=True, exist_ok=True)

    try:
        update_scan(
            settings.db_path,
            scan.id,
            status="running",
            started_at=utc_now(),
            artifact_dir=str(artifact_dir),
        )
        clone_result = runner(build_clone_command(scan.repo_url, repo_dir), _remaining_budget(deadline, settings.max_clone_seconds), None)
        if clone_result.status != "ok":
            update_scan(
                settings.db_path,
                scan.id,
                status="timed_out" if clone_result.status == "timed_out" else "failed",
                finished_at=utc_now(),
                error=clone_result.error or clone_result.stderr or "clone failed",
            )
            return

        commands = build_scanner_commands(repo_dir, artifact_dir)
        for scanner_name, command in commands.items():
            if scanner_name == "osv" and not _has_osv_package_sources(repo_dir):
                insert_scanner_run(
                    settings.db_path,
                    scan.id,
                    scanner=scanner_name,
                    status="ok",
                    exit_code=0,
                    duration_ms=0,
                    artifact_path=None,
                    error="skipped: no OSV-supported package manifest found",
                )
                continue
            remaining = _remaining_budget(deadline, settings.max_scanner_seconds)
            result = runner(command, remaining, scan_workspace)
            artifact_path = _artifact_path(scanner_name, artifact_dir)
            insert_scanner_run(
                settings.db_path,
                scan.id,
                scanner=scanner_name,
                status=result.status,
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                artifact_path=str(artifact_path) if artifact_path.exists() else None,
                error=result.error or result.stderr or None,
            )
            if result.status == "timed_out" or time.monotonic() >= deadline:
                runs = list_scanner_runs(settings.db_path, scan.id)
                summary = normalize_report(scan.id, scan.repo_url, "timed_out", runs)
                write_reports(artifact_dir, summary)
                update_scan(
                    settings.db_path,
                    scan.id,
                    status="timed_out",
                    finished_at=utc_now(),
                    artifact_dir=str(artifact_dir),
                    error=result.error or "overall scan timed out",
                    summary_json=summary,
                )
                return

        runs = list_scanner_runs(settings.db_path, scan.id)
        summary = normalize_report(scan.id, scan.repo_url, "completed", runs)
        write_reports(artifact_dir, summary)
        update_scan(
            settings.db_path,
            scan.id,
            status="completed",
            finished_at=utc_now(),
            artifact_dir=str(artifact_dir),
            summary_json=summary,
        )
    finally:
        _clean(scan_workspace)


def _artifact_path(scanner_name: str, artifact_dir: Path) -> Path:
    filenames = {"osv": "osv-scanner.json"}
    return artifact_dir / filenames.get(scanner_name, f"{scanner_name}.json")


def _has_osv_package_sources(repo_dir: Path) -> bool:
    manifest_names = {
        "go.mod",
        "package-lock.json",
        "package.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pyproject.toml",
        "requirements.txt",
        "yarn.lock",
    }
    return any(path.name in manifest_names for path in repo_dir.rglob("*"))


def _remaining_budget(deadline: float, per_command_limit: int) -> float:
    return max(0.001, min(float(per_command_limit), deadline - time.monotonic()))


async def worker_loop(settings: Settings, poll_seconds: float = 2.0) -> None:
    settings.app_data_dir.mkdir(parents=True, exist_ok=True)
    settings.artifact_root.mkdir(parents=True, exist_ok=True)
    settings.scan_tmp_dir.mkdir(parents=True, exist_ok=True)
    while True:
        scan = get_next_queued_scan(settings.db_path)
        if scan:
            await asyncio.to_thread(process_scan, settings, scan.id)
        await asyncio.sleep(poll_seconds)
