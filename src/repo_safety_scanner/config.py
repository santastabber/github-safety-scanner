from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_data_dir: Path = Path(os.environ.get("APP_DATA_DIR", "/app/data"))
    scan_tmp_dir: Path = Path(os.environ.get("SCAN_TMP_DIR", "/tmp/repo-safety-scanner/scans"))
    max_scan_seconds: int = int(os.environ.get("MAX_SCAN_SECONDS", "900"))
    max_clone_seconds: int = int(os.environ.get("MAX_CLONE_SECONDS", "120"))
    max_scanner_seconds: int = int(os.environ.get("MAX_SCANNER_SECONDS", "300"))
    start_worker: bool = os.environ.get("START_WORKER", "1") != "0"

    @property
    def db_path(self) -> Path:
        return self.app_data_dir / "scans.db"

    def ensure_runtime_dirs(self) -> None:
        """Create writable runtime/cache directories used by scanner CLIs."""
        self.app_data_dir.mkdir(parents=True, exist_ok=True)
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        self.scan_tmp_dir.mkdir(parents=True, exist_ok=True)
        for key in (
            "HOME",
            "XDG_CACHE_HOME",
            "SEMGREP_LOG_FILE",
            "SEMGREP_SETTINGS_FILE",
            "SEMGREP_VERSION_CACHE_PATH",
            "TRIVY_CACHE_DIR",
            "GRYPE_DB_CACHE_DIR",
        ):
            raw = os.environ.get(key)
            if not raw:
                continue
            path = Path(raw)
            target = path.parent if path.suffix else path
            target.mkdir(parents=True, exist_ok=True)

    @property
    def artifact_root(self) -> Path:
        return self.app_data_dir / "artifacts"
