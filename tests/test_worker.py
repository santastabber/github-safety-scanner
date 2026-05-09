from pathlib import Path

from repo_safety_scanner.config import Settings
from repo_safety_scanner.db import create_scan, get_scan, init_db, list_scanner_runs
from repo_safety_scanner.scanner import CommandResult
from repo_safety_scanner.validation import GitHubRepo
from repo_safety_scanner.worker import process_scan


def test_process_scan_completes_and_cleans_workspace_with_monkeypatched_runner(tmp_path, monkeypatch):
    settings = Settings(app_data_dir=tmp_path / "data", scan_tmp_dir=tmp_path / "tmp")
    init_db(settings.db_path)
    scan = create_scan(settings.db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))

    def fake_run(command, timeout_seconds, cwd=None):
        if command[0] == "git":
            repo = Path(command[-1])
            repo.mkdir(parents=True)
            (repo / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
        elif "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("{}", encoding="utf-8")
        elif command[0] == "gitleaks":
            Path(command[command.index("--report-path") + 1]).write_text("[]", encoding="utf-8")
        elif command[0] == "syft":
            Path(str(command[-1]).split("=", 1)[1]).write_text('{"artifacts":[]}', encoding="utf-8")
        elif command[0] == "grype":
            Path(command[command.index("--file") + 1]).write_text('{"matches":[]}', encoding="utf-8")
        return CommandResult("ok", 0, 1, "", "")

    process_scan(settings, scan.id, runner=fake_run)

    stored = get_scan(settings.db_path, scan.id)
    assert stored.status == "completed"
    assert Path(stored.artifact_dir, "report.md").exists()
    assert Path(stored.artifact_dir, "report.html").exists()
    assert not (settings.scan_tmp_dir / scan.id).exists()
    assert {run.status for run in list_scanner_runs(settings.db_path, scan.id)} == {"ok"}


def test_clone_failure_marks_scan_failed_and_cleans_workspace(tmp_path):
    settings = Settings(app_data_dir=tmp_path / "data", scan_tmp_dir=tmp_path / "tmp")
    init_db(settings.db_path)
    scan = create_scan(settings.db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))

    def fail_clone(command, timeout_seconds, cwd=None):
        return CommandResult("failed", 128, 1, "", "clone failed", "clone failed")

    process_scan(settings, scan.id, runner=fail_clone)

    stored = get_scan(settings.db_path, scan.id)
    assert stored.status == "failed"
    assert "clone failed" in stored.error
    assert not (settings.scan_tmp_dir / scan.id).exists()


def test_process_scan_marks_scan_timed_out_when_overall_deadline_is_exhausted(tmp_path):
    settings = Settings(app_data_dir=tmp_path / "data", scan_tmp_dir=tmp_path / "tmp", max_scan_seconds=1)
    init_db(settings.db_path)
    scan = create_scan(settings.db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))

    def exhaust_deadline(command, timeout_seconds, cwd=None):
        if command[0] == "git":
            repo = Path(command[-1])
            repo.mkdir(parents=True)
            (repo / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
            return CommandResult("ok", 0, 1, "", "")
        return CommandResult("timed_out", None, 1000, "", "", "overall scan timed out")

    process_scan(settings, scan.id, runner=exhaust_deadline)

    stored = get_scan(settings.db_path, scan.id)
    runs = list_scanner_runs(settings.db_path, scan.id)
    assert stored.status == "timed_out"
    assert "timed out" in stored.error
    assert [run.status for run in runs] == ["timed_out"]
    assert not (settings.scan_tmp_dir / scan.id).exists()


def test_scanner_failure_is_recorded_but_report_is_produced(tmp_path):
    settings = Settings(app_data_dir=tmp_path / "data", scan_tmp_dir=tmp_path / "tmp")
    init_db(settings.db_path)
    scan = create_scan(settings.db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))

    def one_scanner_fails(command, timeout_seconds, cwd=None):
        if command[0] == "git":
            repo = Path(command[-1])
            repo.mkdir(parents=True)
            (repo / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
            return CommandResult("ok", 0, 1, "", "")
        if command[0] == "trivy":
            return CommandResult("failed", 1, 1, "", "missing trivy", "missing trivy")
        if "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("{}", encoding="utf-8")
        elif command[0] == "gitleaks":
            Path(command[command.index("--report-path") + 1]).write_text("[]", encoding="utf-8")
        elif command[0] == "syft":
            Path(str(command[-1]).split("=", 1)[1]).write_text('{"artifacts":[]}', encoding="utf-8")
        elif command[0] == "grype":
            Path(command[command.index("--file") + 1]).write_text('{"matches":[]}', encoding="utf-8")
        return CommandResult("ok", 0, 1, "", "")

    process_scan(settings, scan.id, runner=one_scanner_fails)

    stored = get_scan(settings.db_path, scan.id)
    runs = {run.scanner: run for run in list_scanner_runs(settings.db_path, scan.id)}
    assert stored.status == "completed"
    assert runs["trivy"].status == "failed"
    assert Path(stored.artifact_dir, "report.md").exists()
    assert not (settings.scan_tmp_dir / scan.id).exists()
