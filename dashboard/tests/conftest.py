"""Wspolne fixtures: izolowany katalog danych i atrapa weryfikatora (testy nie zaleza od PowerShella)."""
from __future__ import annotations

import importlib
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def make_package(path: Path, artifacts: dict[str, object], case: dict | None = None, extra: dict[str, bytes] | None = None) -> Path:
    """Buduje archiwum ZIP o strukturze paczki dowodowej (bez prawdziwego podpisu)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"tool": "ForensicTriage", "files": []}))
        zf.writestr("manifest.json.p7s", b"fake-signature")
        zf.writestr("case.json", json.dumps(case or {"caseId": "T-1", "host": {"hostName": "PC01"}, "collection": {"startedUtc": "2026-12-01T08:00:00Z"},
                                                    "artifacts": [{"name": n, "records": len(v) if isinstance(v, list) else 1} for n, v in artifacts.items()]}))
        for name, data in artifacts.items():
            zf.writestr(f"artifacts/{name}.json", json.dumps(data))
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return path


FAKE_VERIFIED = {
    "Verdict": "VERIFIED", "ExitCode": 0, "PackageSha256": "ab" * 32,
    "Signature": {"Valid": True, "Subject": "CN=Test", "Thumbprint": "00" * 20, "Trust": "SelfSigned (chain not validated)"},
    "ArchiveHash": {"Status": "Match"}, "Summary": {"Total": 3, "Ok": 3, "Modified": 0, "Missing": 0, "Unexpected": 0},
    "Files": [], "Problems": [],
}


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """Przeladowuje aplikacje z katalogiem danych w tmp_path i atrapa weryfikatora."""
    data = tmp_path / "data"
    inbox = tmp_path / "inbox"
    data.mkdir()
    inbox.mkdir()
    monkeypatch.setenv("FT_DATA_DIR", str(data))
    monkeypatch.setenv("FT_INBOX_DIR", str(inbox))
    monkeypatch.setenv("FT_MAX_UPLOAD_MB", "5")

    import app.storage as storage_module
    monkeypatch.setattr(storage_module, "verify_package", lambda package, settings: dict(FAKE_VERIFIED))

    import app.main as main_module
    main_module = importlib.reload(main_module)
    # reload main tworzy nowy CaseStore, ale korzysta z podmienionej funkcji w module storage
    return main_module, data, inbox
