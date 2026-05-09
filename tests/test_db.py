import json
import sqlite3

from repo_safety_scanner.db import (
    create_scan,
    get_scan,
    init_db,
    insert_scanner_run,
    list_scanner_runs,
    update_scan,
)
from repo_safety_scanner.validation import GitHubRepo


def test_init_db_creates_scans_and_scanner_runs_tables(tmp_path):
    db_path = tmp_path / "scans.db"

    init_db(db_path)

    with sqlite3.connect(db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute("select name from sqlite_master where type='table'")
        }
    assert {"scans", "scanner_runs"}.issubset(tables)


def test_create_scan_stores_queued_scan(tmp_path):
    db_path = tmp_path / "scans.db"
    init_db(db_path)

    scan = create_scan(db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))

    stored = get_scan(db_path, scan.id)
    assert stored.id == scan.id
    assert stored.repo_url == "https://github.com/owner/repo"
    assert stored.owner == "owner"
    assert stored.repo == "repo"
    assert stored.status == "queued"
    assert stored.created_at.endswith("Z")


def test_update_scan_and_insert_scanner_run(tmp_path):
    db_path = tmp_path / "scans.db"
    init_db(db_path)
    scan = create_scan(db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))
    summary = {"scanner_statuses": {"trivy": "ok"}}

    update_scan(
        db_path,
        scan.id,
        status="completed",
        artifact_dir="/artifacts/scan",
        summary_json=summary,
    )
    insert_scanner_run(
        db_path,
        scan.id,
        scanner="trivy",
        status="ok",
        exit_code=0,
        duration_ms=12,
        artifact_path="/artifacts/scan/trivy.json",
        error=None,
    )

    stored = get_scan(db_path, scan.id)
    runs = list_scanner_runs(db_path, scan.id)
    assert stored.status == "completed"
    assert json.loads(stored.summary_json) == summary
    assert runs[0].scanner == "trivy"
    assert runs[0].status == "ok"
    assert runs[0].exit_code == 0
