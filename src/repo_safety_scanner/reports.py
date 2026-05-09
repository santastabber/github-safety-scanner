from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Iterable, Mapping

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
SCANNERS = ("trivy", "gitleaks", "semgrep", "osv", "syft", "grype")


def severity_totals() -> dict[str, int]:
    return {severity: 0 for severity in SEVERITIES}


def _load_json(path: str | None) -> Any:
    if not path:
        raise ValueError("missing artifact path")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _severity(value: Any) -> str:
    text = str(value or "unknown").lower()
    return text if text in SEVERITIES else "unknown"


def _trivy_totals(data: Mapping[str, Any]) -> dict[str, int]:
    totals = severity_totals()
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            totals[_severity(vuln.get("Severity"))] += 1
    return totals


def _gitleaks_totals(data: Any) -> dict[str, int]:
    return {"secrets": len(data) if isinstance(data, list) else len(data.get("findings", []))}


def _semgrep_totals(data: Mapping[str, Any]) -> dict[str, int]:
    return {"errors": len(data.get("errors", []) or []), "findings": len(data.get("results", []) or [])}


def _osv_totals(data: Mapping[str, Any]) -> dict[str, int]:
    count = 0
    for result in data.get("results", []) or []:
        for package in result.get("packages", []) or []:
            count += len(package.get("vulnerabilities", []) or [])
    return {"vulnerabilities": count}


def _syft_totals(data: Mapping[str, Any]) -> dict[str, int]:
    return {"packages": len(data.get("artifacts", []) or [])}


def _grype_totals(data: Mapping[str, Any]) -> dict[str, int]:
    totals = severity_totals()
    for match in data.get("matches", []) or []:
        totals[_severity((match.get("vulnerability") or {}).get("severity"))] += 1
    return totals


PARSERS = {
    "trivy": _trivy_totals,
    "gitleaks": _gitleaks_totals,
    "semgrep": _semgrep_totals,
    "osv": _osv_totals,
    "syft": _syft_totals,
    "grype": _grype_totals,
}


EMPTY_TOTALS = {
    "trivy": severity_totals,
    "gitleaks": lambda: {"secrets": 0},
    "semgrep": lambda: {"errors": 0, "findings": 0},
    "osv": lambda: {"vulnerabilities": 0},
    "syft": lambda: {"packages": 0},
    "grype": severity_totals,
}


def normalize_report(
    scan_id: str,
    repo_url: str,
    status: str,
    scanner_runs: Iterable[Mapping[str, Any] | Any],
) -> dict[str, Any]:
    totals = {scanner: EMPTY_TOTALS[scanner]() for scanner in SCANNERS}
    statuses = {scanner: "not_run" for scanner in SCANNERS}

    for run in scanner_runs:
        run_dict = run if isinstance(run, Mapping) else run.__dict__
        scanner = run_dict["scanner"]
        if scanner not in PARSERS:
            continue
        statuses[scanner] = run_dict.get("status", "failed")
        if statuses[scanner] != "ok":
            continue
        try:
            data = _load_json(run_dict.get("artifact_path"))
            totals[scanner] = PARSERS[scanner](data)
        except Exception:
            statuses[scanner] = "failed"
            totals[scanner] = EMPTY_TOTALS[scanner]()

    return {
        "repo_url": repo_url,
        "scan_id": scan_id,
        "status": status,
        "scanner_totals": totals,
        "scanner_statuses": statuses,
        "top_findings": [],
    }


def _format_totals(values: Mapping[str, Any]) -> str:
    return ", ".join(f"{key}: {values[key]}" for key in sorted(values))


def render_markdown_report(summary: Mapping[str, Any], artifact_names: Iterable[str]) -> str:
    lines = [
        "# Repo Safety Scan Report",
        "",
        f"- Scan ID: {summary['scan_id']}",
        f"- Repository: {summary['repo_url']}",
        f"- Status: {summary['status']}",
        "",
        "## Scanner summary",
        "",
        "| Scanner | Status | Totals |",
        "|---|---|---|",
    ]
    for scanner in sorted(summary["scanner_totals"]):
        scanner_status = summary["scanner_statuses"].get(scanner, "not_run")
        lines.append(
            f"| {scanner} | {scanner_status} | {_format_totals(summary['scanner_totals'][scanner])} |"
        )
    lines.extend(["", "## Artifacts", ""])
    for name in sorted(artifact_names):
        lines.append(f"- {name}")
    lines.append("")
    return "\n".join(lines)


def _scanner_status_class(status: str) -> str:
    safe_statuses = {"ok", "completed", "running", "queued", "failed", "not_run"}
    return status if status in safe_statuses else "unknown"


def render_html_report(summary: Mapping[str, Any], artifact_names: Iterable[str]) -> str:
    escaped_scan_id = html.escape(str(summary["scan_id"]))
    escaped_repo_url = html.escape(str(summary["repo_url"]))
    escaped_status = html.escape(str(summary["status"]))
    scanner_rows = []
    for scanner in sorted(summary["scanner_totals"]):
        raw_status = str(summary["scanner_statuses"].get(scanner, "not_run"))
        scanner_rows.append(
            "<tr>"
            f"<td><strong>{html.escape(scanner)}</strong></td>"
            f"<td><span class=\"status-chip status-{_scanner_status_class(raw_status)}\">{html.escape(raw_status)}</span></td>"
            f"<td>{html.escape(_format_totals(summary['scanner_totals'][scanner]))}</td>"
            "</tr>"
        )
    artifacts = "".join(
        f"<li><span class=\"artifact-dot\"></span>{html.escape(name)}</li>" for name in sorted(artifact_names)
    ) or "<li>No artifacts were recorded.</li>"
    return f"""<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<title>Repo Safety Scan Report</title>
<style>
:root {{ color-scheme: dark; --bg: #070b13; --panel: #101b2e; --panel-soft: #13233c; --border: rgba(148, 163, 184, 0.24); --text: #e5eefb; --muted: #9fb0c8; --accent: #38bdf8; --success: #34d399; --danger: #fb7185; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, \"Segoe UI\", sans-serif; color: var(--text); background: radial-gradient(circle at top left, rgba(56,189,248,.18), transparent 34rem), linear-gradient(135deg, #050815, #0a1020); }}
.security-shell {{ width: min(1120px, calc(100% - 32px)); margin: 0 auto; padding: 38px 0 56px; }}
.report-hero, .summary-card, .table-card, .artifacts-card {{ border: 1px solid var(--border); border-radius: 24px; background: linear-gradient(180deg, rgba(15,23,42,.94), rgba(15,23,42,.72)); box-shadow: 0 24px 70px rgba(0,0,0,.36); }}
.report-hero {{ padding: 30px; margin-bottom: 20px; }}
.eyebrow {{ margin: 0 0 .65rem; color: var(--accent); text-transform: uppercase; letter-spacing: .14em; font-size: .74rem; font-weight: 800; }}
h1 {{ margin: 0; font-size: clamp(2rem, 6vw, 4rem); letter-spacing: -.055em; }}
.promise {{ color: #cbd5e1; margin-bottom: 0; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin: 20px 0; }}
.summary-card {{ padding: 18px; }}
.label {{ display: block; margin-bottom: .55rem; color: var(--muted); text-transform: uppercase; letter-spacing: .11em; font-size: .72rem; }}
.summary-card strong {{ overflow-wrap: anywhere; }}
.table-card, .artifacts-card {{ margin-top: 20px; overflow: hidden; }}
.section-heading {{ padding: 20px 22px; border-bottom: 1px solid var(--border); }}
h2 {{ margin: 0; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ padding: 1rem; text-align: left; border-bottom: 1px solid rgba(148, 163, 184, .16); }}
th {{ color: #bfdbfe; background: rgba(15,23,42,.78); font-size: .78rem; text-transform: uppercase; letter-spacing: .08em; }}
.status-chip {{ display: inline-flex; border-radius: 999px; padding: .38rem .66rem; font-weight: 900; font-size: .76rem; text-transform: uppercase; letter-spacing: .055em; border: 1px solid rgba(148,163,184,.3); background: rgba(148,163,184,.14); color: #e2e8f0; }}
.status-ok, .status-completed {{ color: #bbf7d0; background: rgba(34,197,94,.14); border-color: rgba(34,197,94,.35); }}
.status-running, .status-queued {{ color: #bae6fd; background: rgba(56,189,248,.14); border-color: rgba(56,189,248,.36); }}
.status-failed {{ color: #fecdd3; background: rgba(244,63,94,.16); border-color: rgba(244,63,94,.4); }}
.artifact-list {{ display: grid; gap: .7rem; padding: 22px; margin: 0; list-style: none; }}
.artifact-list li {{ display: flex; gap: .65rem; align-items: center; color: #dbeafe; }}
.artifact-dot {{ width: .55rem; height: .55rem; border-radius: 999px; background: var(--accent); box-shadow: 0 0 18px rgba(56,189,248,.55); }}
@media (max-width: 760px) {{ .summary-grid {{ grid-template-columns: 1fr; }} th, td {{ padding: .78rem; }} }}
</style>
</head>
<body>
<main class=\"security-shell\">
<section class=\"report-hero\">
<p class=\"eyebrow\">Static security report</p>
<h1>Repo Safety Scan Report</h1>
<p class=\"promise\">Repo code was not executed; scanners analyzed files and manifests in isolated containers.</p>
</section>
<section class=\"summary-grid\" aria-label=\"Scan summary\">
<article class=\"summary-card\"><span class=\"label\">Scan ID</span><strong>{escaped_scan_id}</strong></article>
<article class=\"summary-card\"><span class=\"label\">Repository</span><strong>{escaped_repo_url}</strong></article>
<article class=\"summary-card\"><span class=\"label\">Status</span><strong>{escaped_status}</strong></article>
</section>
<section class=\"table-card\">
<div class=\"section-heading\"><h2>Scanner summary</h2></div>
<table class=\"scanner-table\"><thead><tr><th>Scanner</th><th>Status</th><th>Totals</th></tr></thead><tbody>{''.join(scanner_rows)}</tbody></table>
</section>
<section class=\"artifacts-card\">
<div class=\"section-heading\"><h2>Artifacts</h2></div>
<ul class=\"artifact-list\">{artifacts}</ul>
</section>
</main>
</body>
</html>
"""


def write_reports(artifact_dir: Path, summary: Mapping[str, Any]) -> tuple[Path, Path]:
    artifact_names = [path.name for path in artifact_dir.iterdir() if path.is_file()]
    md_path = artifact_dir / "report.md"
    html_path = artifact_dir / "report.html"
    md_path.write_text(render_markdown_report(summary, artifact_names + ["report.md", "report.html"]), encoding="utf-8")
    html_path.write_text(render_html_report(summary, artifact_names + ["report.md", "report.html"]), encoding="utf-8")
    return md_path, html_path
