from repo_safety_scanner.config import Settings


def test_ensure_runtime_dirs_creates_scanner_cache_locations(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("SEMGREP_LOG_FILE", str(tmp_path / "semgrep" / "semgrep.log"))
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "semgrep" / "settings.yml"))
    monkeypatch.setenv("SEMGREP_VERSION_CACHE_PATH", str(tmp_path / "semgrep" / "version-cache.txt"))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy-cache"))
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "grype" / "db"))

    settings = Settings(app_data_dir=tmp_path / "data", scan_tmp_dir=tmp_path / "scans")
    settings.ensure_runtime_dirs()

    assert (tmp_path / "home").is_dir()
    assert (tmp_path / "cache").is_dir()
    assert (tmp_path / "semgrep").is_dir()
    assert (tmp_path / "trivy-cache").is_dir()
    assert (tmp_path / "grype" / "db").is_dir()
    assert settings.artifact_root.is_dir()
    assert settings.scan_tmp_dir.is_dir()
