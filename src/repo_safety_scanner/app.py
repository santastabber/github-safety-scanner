from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from repo_safety_scanner.config import Settings
from repo_safety_scanner.db import create_scan, get_scan, init_db, list_scanner_runs
from repo_safety_scanner.validation import ValidationError, validate_github_url
from repo_safety_scanner.worker import worker_loop

PACKAGE_DIR = Path(__file__).parent

def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    settings.ensure_runtime_dirs()
    init_db(settings.db_path)

    app = FastAPI(title="Repo Safety Scanner")
    app.state.settings = settings
    templates = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(PACKAGE_DIR / "static")), name="static")

    @app.on_event("startup")
    async def start_worker() -> None:
        if settings.start_worker:
            app.state.worker_task = asyncio.create_task(worker_loop(settings))

    @app.on_event("shutdown")
    async def stop_worker() -> None:
        task = getattr(app.state, "worker_task", None)
        if task:
            task.cancel()

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return templates.TemplateResponse(request, "index.html", {})

    @app.post("/scans")
    async def submit_scan(request: Request, repo_url: str = Form(...)):
        try:
            repo = validate_github_url(repo_url)
        except ValidationError as exc:
            return templates.TemplateResponse(
                request,
                "index.html",
                {"error": str(exc), "repo_url": repo_url},
                status_code=400,
            )
        scan = create_scan(settings.db_path, repo)
        return RedirectResponse(f"/scans/{scan.id}", status_code=303)

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    async def scan_page(request: Request, scan_id: str):
        try:
            scan = get_scan(settings.db_path, scan_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="scan not found")
        runs = list_scanner_runs(settings.db_path, scan_id)
        summary = json.loads(scan.summary_json) if scan.summary_json else None
        return templates.TemplateResponse(
            request,
            "scan.html",
            {"scan": scan, "runs": runs, "summary": summary},
        )

    @app.get("/scans/{scan_id}/report.md")
    async def markdown_report(scan_id: str):
        path = _artifact_file(settings, scan_id, "report.md")
        return FileResponse(path, media_type="text/markdown", filename="report.md")

    @app.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
    async def html_report(scan_id: str):
        path = _artifact_file(settings, scan_id, "report.html")
        return HTMLResponse(path.read_text(encoding="utf-8"))

    @app.get("/scans/{scan_id}/artifacts/{name}")
    async def raw_artifact(scan_id: str, name: str):
        if "/" in name or "\\" in name or not name.endswith(".json"):
            raise HTTPException(status_code=404, detail="artifact not found")
        path = _artifact_file(settings, scan_id, name)
        return FileResponse(path, media_type="application/json", filename=name)

    return app


def _artifact_file(settings: Settings, scan_id: str, name: str) -> Path:
    scan = get_scan(settings.db_path, scan_id)
    if not scan.artifact_dir:
        raise HTTPException(status_code=404, detail="artifact not found")
    artifact_root = settings.artifact_root.resolve()
    path = (Path(scan.artifact_dir) / name).resolve()
    if artifact_root not in path.parents or not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="artifact not found")
    return path


app = None


def get_app() -> FastAPI:
    global app
    if app is None:
        app = create_app()
    return app


# Uvicorn entrypoint: repo_safety_scanner.app:get_app --factory
