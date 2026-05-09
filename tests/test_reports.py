from repo_safety_scanner.reports import normalize_report, render_html_report, render_markdown_report


def test_normalize_report_counts_scanner_totals_and_statuses(tmp_path):
    artifacts = tmp_path
    (artifacts / "trivy.json").write_text('{"Results":[{"Vulnerabilities":[{"Severity":"HIGH"},{"Severity":"CRITICAL"}]}]}')
    (artifacts / "gitleaks.json").write_text('[{"RuleID":"secret"}]')
    (artifacts / "semgrep.json").write_text('{"results":[{},{}],"errors":[{}]}')
    (artifacts / "osv-scanner.json").write_text('{"results":[{"packages":[{"vulnerabilities":[{},{}]}]}]}')
    (artifacts / "syft.json").write_text('{"artifacts":[{}, {}, {}]}')
    (artifacts / "grype.json").write_text('{"matches":[{"vulnerability":{"severity":"Medium"}}]}')
    scanner_runs = [
        {"scanner": name, "status": "ok", "artifact_path": str(path)}
        for name, path in {
            "trivy": artifacts / "trivy.json",
            "gitleaks": artifacts / "gitleaks.json",
            "semgrep": artifacts / "semgrep.json",
            "osv": artifacts / "osv-scanner.json",
            "syft": artifacts / "syft.json",
            "grype": artifacts / "grype.json",
        }.items()
    ]

    summary = normalize_report(
        scan_id="scan-1",
        repo_url="https://github.com/owner/repo",
        status="completed",
        scanner_runs=scanner_runs,
    )

    assert summary["scanner_totals"]["trivy"]["critical"] == 1
    assert summary["scanner_totals"]["trivy"]["high"] == 1
    assert summary["scanner_totals"]["gitleaks"]["secrets"] == 1
    assert summary["scanner_totals"]["semgrep"] == {"errors": 1, "findings": 2}
    assert summary["scanner_totals"]["osv"] == {"vulnerabilities": 2}
    assert summary["scanner_totals"]["syft"] == {"packages": 3}
    assert summary["scanner_totals"]["grype"]["medium"] == 1
    assert summary["scanner_statuses"]["trivy"] == "ok"


def test_normalize_report_marks_failed_or_invalid_scanner(tmp_path):
    bad_json = tmp_path / "trivy.json"
    bad_json.write_text("not json")

    summary = normalize_report(
        scan_id="scan-1",
        repo_url="https://github.com/owner/repo",
        status="completed",
        scanner_runs=[{"scanner": "trivy", "status": "ok", "artifact_path": str(bad_json)}],
    )

    assert summary["scanner_statuses"]["trivy"] == "failed"
    assert summary["scanner_totals"]["trivy"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0,
    }


def test_markdown_report_is_deterministic_and_lists_artifacts():
    summary = {
        "repo_url": "https://github.com/owner/repo",
        "scan_id": "scan-1",
        "status": "completed",
        "scanner_totals": {"trivy": {"critical": 0, "high": 1}},
        "scanner_statuses": {"trivy": "ok"},
        "top_findings": [],
    }

    markdown = render_markdown_report(summary, ["trivy.json", "report.html"])

    assert "# Repo Safety Scan Report" in markdown
    assert "https://github.com/owner/repo" in markdown
    assert "| trivy | ok | critical: 0, high: 1 |" in markdown
    assert "- report.html" in markdown
    assert "- trivy.json" in markdown


def test_html_report_uses_dashboard_layout_and_escapes_untrusted_text():
    summary = {
        "repo_url": "https://github.com/owner/<script>",
        "scan_id": "scan-<b>1</b>",
        "status": "completed<script>",
        "scanner_totals": {"trivy": {"critical": 0, "high": 1}},
        "scanner_statuses": {"trivy": "ok<script>"},
        "top_findings": [],
    }

    html = render_html_report(summary, ["trivy<script>.json", "report.html"])

    assert "security-shell" in html
    assert "summary-grid" in html
    assert "scanner-table" in html
    assert "artifact-list" in html
    assert "Repo code was not executed" in html
    assert "&lt;script&gt;" in html
    assert "<script>" not in html
