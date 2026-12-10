"""
Forensic Triage - Evidence Dashboard (FastAPI).

Dashboard sluzy do przegladania paczek dowodowych utworzonych przez kolektor:
weryfikuje ich integralnosc (tym samym kodem PowerShell co kolektor), pokazuje ustalenia,
wspolna os czasu i tabele artefaktow. Nie wykonuje zadnej tresci z paczki.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import load_settings
from .storage import CHUNK, CaseStore, StorageError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("dashboard")

BASE_DIR = Path(__file__).resolve().parent
settings = load_settings()
store = CaseStore(settings)
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Import paczek z katalogu inbox w tle - serwer odpowiada od razu
    threading.Thread(target=_scan_inbox_safely, name="inbox-scan", daemon=True).start()
    yield


def _scan_inbox_safely() -> None:
    try:
        imported = store.scan_inbox()
        log.info("Inbox: zaimportowano/odnaleziono %d paczek", len(imported))
    except Exception:  # noqa: BLE001 - blad skanowania nie moze zabic serwera
        log.exception("Blad skanowania inbox")


app = FastAPI(title="Forensic Triage Dashboard", version="1.0.0", lifespan=lifespan, docs_url="/api/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    # Dane z artefaktow (URL-e, tytuly stron) sa kontrolowane przez atakujacego - CSP bez skryptow inline
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ---------------------------------------------------------------- strony

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"cases": store.list_cases()})


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_page(request: Request, case_id: str):
    try:
        meta = store.get_meta(case_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Nie znaleziono sprawy")
    return templates.TemplateResponse(request, "case.html", {"meta": meta})


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


# ---------------------------------------------------------------- API

@app.get("/api/cases")
def api_cases():
    return store.list_cases()


@app.post("/api/cases", status_code=201)
def api_upload(file: UploadFile = File(...), sidecar: Optional[UploadFile] = File(None)):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Oczekiwano pliku .zip")

    tmp_dir = Path(tempfile.mkdtemp(dir=settings.data_dir))
    try:
        package = tmp_dir / "upload.zip"
        _save_limited(file, package, settings.max_upload_bytes)
        sidecar_path = None
        if sidecar is not None and sidecar.filename:
            sidecar_path = tmp_dir / "upload.zip.sha256"
            _save_limited(sidecar, sidecar_path, 4096)
        return store.import_package(package, file.filename or "package.zip", sidecar_path)
    except StorageError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _save_limited(upload: UploadFile, target: Path, limit: int) -> None:
    """Zapis strumieniowy z limitem - nie wczytujemy calego pliku do pamieci."""
    written = 0
    with target.open("wb") as out:
        for block in iter(lambda: upload.file.read(CHUNK), b""):
            written += len(block)
            if written > limit:
                raise HTTPException(status_code=413, detail=f"Plik przekracza limit {limit // (1024 * 1024) or 1} MB")
            out.write(block)


@app.post("/api/inbox/scan")
def api_scan_inbox():
    return {"imported": len(store.scan_inbox()), "cases": store.list_cases()}


def _case_json(case_id: str, name: str):
    try:
        data = store.get_json(case_id, name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Nie znaleziono sprawy")
    if data is None:
        raise HTTPException(status_code=404, detail="Brak danych")
    return JSONResponse(data)


@app.get("/api/cases/{case_id}/summary")
def api_summary(case_id: str):
    return _case_json(case_id, "summary.json")


@app.get("/api/cases/{case_id}/timeline")
def api_timeline(case_id: str):
    return _case_json(case_id, "timeline.json")


@app.get("/api/cases/{case_id}/verification")
def api_verification(case_id: str):
    return _case_json(case_id, "verification.json")


@app.get("/api/cases/{case_id}/artifacts/{name}")
def api_artifact(case_id: str, name: str):
    try:
        return store.get_artifact(case_id, name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Brak artefaktu")


@app.delete("/api/cases/{case_id}", status_code=204)
def api_delete(case_id: str):
    try:
        store.delete(case_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Nie znaleziono sprawy")
