"""Testy API i magazynu spraw (upload, bezpieczne rozpakowanie, naglowki bezpieczenstwa)."""
from __future__ import annotations

import dataclasses
import zipfile

import pytest
from fastapi.testclient import TestClient

from conftest import make_package


@pytest.fixture()
def client(app_env):
    main_module, _data, _inbox = app_env
    with TestClient(main_module.app) as test_client:
        yield test_client


def upload(client, path, name="Triage_PC01.zip"):
    with path.open("rb") as handle:
        return client.post("/api/cases", files={"file": (name, handle, "application/zip")})


def test_healthz_and_security_headers(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_upload_import_and_read_back(client, tmp_path):
    pkg = make_package(tmp_path / "p.zip", {
        "prefetch": [{"ExecutableName": "MIMIKATZ.EXE", "RunCount": 2, "RiskLevel": "High", "RiskScore": 80, "LastRunTimesUtc": ["2026-12-02T14:02:00Z"]}],
        "usb_devices": [],
    })
    response = upload(client, pkg)
    assert response.status_code == 201, response.text
    meta = response.json()
    assert meta["verdict"] == "VERIFIED"
    assert meta["caseId"] == "T-1"
    assert meta["findings"]["High"] == 1

    case_id = meta["id"]
    summary = client.get(f"/api/cases/{case_id}/summary").json()
    assert summary["kpis"]["prefetch"] == 1
    assert client.get(f"/api/cases/{case_id}/timeline").json()[0]["title"] == "MIMIKATZ.EXE"
    assert client.get(f"/api/cases/{case_id}/artifacts/prefetch").json()[0]["RunCount"] == 2
    assert client.get(f"/cases/{case_id}").status_code == 200
    assert "T-1" in client.get("/").text

    # Ta sama paczka drugi raz = ta sama sprawa (identyfikator z SHA-256)
    assert upload(client, pkg).json()["id"] == case_id
    assert len(client.get("/api/cases").json()) == 1

    assert client.delete(f"/api/cases/{case_id}").status_code == 204
    assert client.get(f"/api/cases/{case_id}/summary").status_code == 404


def test_rejects_non_zip_and_wrong_extension(client, tmp_path):
    fake = tmp_path / "fake.zip"
    fake.write_text("not a zip")
    assert upload(client, fake).status_code == 400
    assert client.post("/api/cases", files={"file": ("evil.exe", b"MZ", "application/octet-stream")}).status_code == 400


def test_upload_size_limit(client, tmp_path):
    big = tmp_path / "big.zip"
    big.write_bytes(b"0" * (6 * 1024 * 1024))  # limit w testach = 5 MB
    assert upload(client, big).status_code == 413


def test_zip_slip_entries_are_never_extracted(client, app_env, tmp_path):
    _main, data, _inbox = app_env
    pkg = make_package(tmp_path / "slip.zip", {"usb_devices": []}, extra={
        "../../escaped.json": b"[]",
        "artifacts/../../escaped2.json": b"[]",
        "artifacts/evil.ps1": b"Write-Host pwned",
    })
    response = upload(client, pkg)
    assert response.status_code == 201
    extracted = data / "cases" / response.json()["id"] / "extracted"
    names = sorted(p.relative_to(extracted).as_posix() for p in extracted.rglob("*") if p.is_file())
    assert names == ["artifacts/usb_devices.json", "case.json", "manifest.json"]
    assert not list(data.rglob("escaped*.json"))


def test_artifact_name_and_case_id_validation(client):
    assert client.get("/api/cases/../../etc/summary").status_code == 404
    assert client.get("/api/cases/0123456789abcdef/artifacts/..%2fcase").status_code == 404
    assert client.get("/cases/not-a-case").status_code == 404


def test_inbox_scan_imports_packages_with_sidecar(client, app_env):
    _main, _data, inbox = app_env
    make_package(inbox / "Triage_A.zip", {"wmi_persistence": []})
    (inbox / "Triage_A.zip.sha256").write_text("00  Triage_A.zip\n")
    (inbox / "broken.zip").write_text("nope")
    result = client.post("/api/inbox/scan").json()
    assert result["imported"] == 1
    assert result["cases"][0]["originalName"] == "Triage_A.zip"


def test_member_size_limit_blocks_zip_bomb(app_env, tmp_path, monkeypatch):
    main_module, _data, _inbox = app_env
    from app.storage import StorageError
    store = main_module.store
    monkeypatch.setattr(store, "settings", dataclasses.replace(store.settings, max_member_bytes=1024))
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("case.json", "{}")
        zf.writestr("artifacts/browser_history.json", "[" + "0," * 50000 + "0]")
    with pytest.raises(StorageError):
        store.import_package(bomb, "bomb.zip")
