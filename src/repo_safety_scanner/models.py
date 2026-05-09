from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Scan:
    id: str
    repo_url: str
    owner: str
    repo: str
    status: str
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    error: Optional[str] = None
    artifact_dir: Optional[str] = None
    summary_json: Optional[str] = None


@dataclass(frozen=True)
class ScannerRun:
    id: int
    scan_id: str
    scanner: str
    status: str
    exit_code: Optional[int]
    duration_ms: int
    artifact_path: Optional[str]
    error: Optional[str]
