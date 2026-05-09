from fastapi.testclient import TestClient

from repo_safety_scanner.app import create_app
from repo_safety_scanner.config import Settings
from repo_safety_scanner.db import create_scan, init_db
from repo_safety_scanner.validation import GitHubRepo


def make_client(tmp_path):
    settings = Settings(
        app_data_dir=tmp_path / "data",
        scan_tmp_dir=tmp_path / "tmp",
        start_worker=False,
    )
    app = create_app(settings)
    return TestClient(app), settings


def test_get_index_returns_polished_safety_form(tmp_path):
    client, _ = make_client(tmp_path)

    response = client.get("/")

    assert response.status_code == 200
    assert "Repository URL" in response.text
    assert "<form" in response.text
    assert "hero" in response.text
    assert "safety-promise" in response.text
    assert "scanner-chip" in response.text
    assert "Repository code is cloned for analysis, not executed" in response.text


def test_invalid_url_submission_returns_400_with_escaped_error(tmp_path):
    client, _ = make_client(tmp_path)

    response = client.post("/scans", data={"repo_url": "https://evil.com/<script>/repo"})

    assert response.status_code == 400
    assert "Only github.com" in response.text or "Only https" in response.text
    assert "<script>" not in response.text


def test_valid_url_creates_scan_and_redirects(tmp_path):
    client, _ = make_client(tmp_path)

    response = client.post("/scans", data={"repo_url": "https://github.com/owner/repo"}, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/scans/")
    scan_page = client.get(response.headers["location"])
    assert scan_page.status_code == 200
    assert "https://github.com/owner/repo" in scan_page.text
    assert "scan-hero" in scan_page.text
    assert "status-chip status-queued" in scan_page.text
    assert "Refresh this page" in scan_page.text
    assert "scanner-table" in scan_page.text


def test_markdown_download_returns_report_after_it_exists(tmp_path):
    client, settings = make_client(tmp_path)
    init_db(settings.db_path)
    scan = create_scan(settings.db_path, GitHubRepo("https://github.com/owner/repo", "owner", "repo"))
    artifact_dir = settings.artifact_root / scan.id
    artifact_dir.mkdir(parents=True)
    (artifact_dir / "report.md").write_text("# report", encoding="utf-8")
    from repo_safety_scanner.db import update_scan

    update_scan(settings.db_path, scan.id, artifact_dir=str(artifact_dir), status="completed")

    response = client.get(f"/scans/{scan.id}/report.md")

    assert response.status_code == 200
    assert response.text == "# report"
    assert response.headers["content-type"].startswith(("text/markdown", "text/plain"))
