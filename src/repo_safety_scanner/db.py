from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from repo_safety_scanner.models import Scan, ScannerRun
from repo_safety_scanner.validation import GitHubRepo


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.executescript(
            """
            create table if not exists scans (
              id text primary key,
              repo_url text not null,
              owner text not null,
              repo text not null,
              status text not null,
              created_at text not null,
              started_at text,
              finished_at text,
              error text,
              artifact_dir text,
              summary_json text
            );
            create table if not exists scanner_runs (
              id integer primary key autoincrement,
              scan_id text not null references scans(id),
              scanner text not null,
              status text not null,
              exit_code integer,
              duration_ms integer not null,
              artifact_path text,
              error text
            );
            """
        )


def _scan_from_row(row: sqlite3.Row) -> Scan:
    return Scan(**dict(row))


def _scanner_run_from_row(row: sqlite3.Row) -> ScannerRun:
    return ScannerRun(**dict(row))


def create_scan(db_path: Path | str, repo: GitHubRepo) -> Scan:
    scan_id = str(uuid.uuid4())
    now = utc_now()
    with connect(db_path) as conn:
        conn.execute(
            "insert into scans (id, repo_url, owner, repo, status, created_at) values (?, ?, ?, ?, ?, ?)",
            (scan_id, repo.url, repo.owner, repo.repo, "queued", now),
        )
    return get_scan(db_path, scan_id)


def get_scan(db_path: Path | str, scan_id: str) -> Scan:
    with connect(db_path) as conn:
        row = conn.execute("select * from scans where id = ?", (scan_id,)).fetchone()
    if row is None:
        raise KeyError(f"scan not found: {scan_id}")
    return _scan_from_row(row)


def get_next_queued_scan(db_path: Path | str) -> Optional[Scan]:
    with connect(db_path) as conn:
        row = conn.execute(
            "select * from scans where status = 'queued' order by created_at asc limit 1"
        ).fetchone()
    return _scan_from_row(row) if row else None


def update_scan(db_path: Path | str, scan_id: str, **fields: Any) -> Scan:
    if "summary_json" in fields and isinstance(fields["summary_json"], (dict, list)):
        fields["summary_json"] = json.dumps(fields["summary_json"], sort_keys=True)
    if not fields:
        return get_scan(db_path, scan_id)
    assignments = ", ".join(f"{name} = ?" for name in fields)
    values = list(fields.values()) + [scan_id]
    with connect(db_path) as conn:
        conn.execute(f"update scans set {assignments} where id = ?", values)
    return get_scan(db_path, scan_id)


def insert_scanner_run(
    db_path: Path | str,
    scan_id: str,
    scanner: str,
    status: str,
    exit_code: Optional[int],
    duration_ms: int,
    artifact_path: Optional[str],
    error: Optional[str],
) -> ScannerRun:
    with connect(db_path) as conn:
        cursor = conn.execute(
            """
            insert into scanner_runs
              (scan_id, scanner, status, exit_code, duration_ms, artifact_path, error)
            values (?, ?, ?, ?, ?, ?, ?)
            """,
            (scan_id, scanner, status, exit_code, duration_ms, artifact_path, error),
        )
        row_id = cursor.lastrowid
        row = conn.execute("select * from scanner_runs where id = ?", (row_id,)).fetchone()
    return _scanner_run_from_row(row)


def list_scanner_runs(db_path: Path | str, scan_id: str) -> list[ScannerRun]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "select * from scanner_runs where scan_id = ? order by id asc", (scan_id,)
        ).fetchall()
    return [_scanner_run_from_row(row) for row in rows]
