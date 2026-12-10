"""
Magazyn spraw: import paczki, weryfikacja, bezpieczne rozpakowanie artefaktow, metadane.

Uklad katalogow:
    /data/cases/<id>/package.zip            - oryginalna paczka (niezmieniana)
    /data/cases/<id>/package.zip.sha256     - plik sidecar, jesli dostarczony
    /data/cases/<id>/verification.json      - wynik Test-EvidencePackage
    /data/cases/<id>/extracted/...          - tylko case.json, manifest.json, artifacts/*.json
    /data/cases/<id>/summary.json, timeline.json - wyniki analizy (cache)
    /data/cases/<id>/meta.json              - metadane do listy spraw
Identyfikator sprawy = pierwsze 16 znakow SHA-256 paczki (ta sama paczka = ta sama sprawa).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import analysis
from .config import Settings
from .verifier import verify_package

log = logging.getLogger(__name__)

CASE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
ALLOWED_MEMBER_RE = re.compile(r"^(case\.json|manifest\.json|artifacts/[a-z0-9_]+\.json)$")
CHUNK = 1024 * 1024


class StorageError(Exception):
    """Blad importu zrozumialy dla uzytkownika (np. zly format pliku)."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)  # zapis atomowy


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default


class CaseStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cases_dir = settings.cases_dir
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # ------------------------------------------------------------ odczyt

    def case_dir(self, case_id: str) -> Path:
        if not CASE_ID_RE.match(case_id or ""):
            raise KeyError(case_id)
        path = self.cases_dir / case_id
        if not (path / "meta.json").is_file():
            raise KeyError(case_id)
        return path

    def list_cases(self) -> list[dict[str, Any]]:
        metas = []
        for child in self.cases_dir.iterdir():
            meta = _read_json(child / "meta.json") if CASE_ID_RE.match(child.name) else None
            if meta:
                metas.append(meta)
        return sorted(metas, key=lambda m: m.get("importedUtc", ""), reverse=True)

    def get_meta(self, case_id: str) -> dict[str, Any]:
        return _read_json(self.case_dir(case_id) / "meta.json", {})

    def get_json(self, case_id: str, name: str) -> Any:
        return _read_json(self.case_dir(case_id) / name)

    def get_artifact(self, case_id: str, name: str) -> list[Any]:
        if not re.match(r"^[a-z0-9_]+$", name):
            raise KeyError(name)
        path = self.case_dir(case_id) / "extracted" / "artifacts" / f"{name}.json"
        if not path.is_file():
            raise KeyError(name)
        data = _read_json(path, [])
        return data if isinstance(data, list) else [data]

    def delete(self, case_id: str) -> None:
        shutil.rmtree(self.case_dir(case_id))

    # ------------------------------------------------------------ import

    def import_package(self, source: Path, original_name: str, sidecar: Optional[Path] = None) -> dict[str, Any]:
        """Importuje paczke (kopiuje, weryfikuje, rozpakowuje artefakty, liczy analize)."""
        if not zipfile.is_zipfile(source):
            raise StorageError("Plik nie jest archiwum ZIP.")

        package_hash = sha256_file(source)
        case_id = package_hash[:16]

        with self._lock:
            target = self.cases_dir / case_id
            if (target / "meta.json").is_file():
                log.info("Paczka %s juz zaimportowana jako %s", original_name, case_id)
                return self.get_meta(case_id)

            staging = self.cases_dir / f".staging-{case_id}"
            shutil.rmtree(staging, ignore_errors=True)
            staging.mkdir(parents=True)
            try:
                package = staging / "package.zip"
                shutil.copyfile(source, package)
                if sidecar is not None and sidecar.is_file():
                    shutil.copyfile(sidecar, staging / "package.zip.sha256")

                verification = verify_package(package, self.settings)
                _write_json(staging / "verification.json", verification)

                extracted = staging / "extracted"
                self._safe_extract(package, extracted)

                summary = analysis.build_summary(extracted, verification)
                _write_json(staging / "summary.json", summary)
                _write_json(staging / "timeline.json", analysis.build_timeline(extracted))

                meta = {
                    "id": case_id,
                    "originalName": Path(original_name).name,
                    "importedUtc": datetime.now(timezone.utc).isoformat(),
                    "sha256": package_hash,
                    "sizeBytes": package.stat().st_size,
                    "verdict": verification.get("Verdict", "ERROR"),
                    "caseId": summary["case"].get("caseId"),
                    "host": summary["case"].get("host"),
                    "collectedUtc": summary["case"].get("startedUtc"),
                    "demo": summary["case"].get("demo", False),
                    "findings": summary["findingCounts"],
                }
                _write_json(staging / "meta.json", meta)
                staging.replace(target)
                return meta
            except Exception:
                shutil.rmtree(staging, ignore_errors=True)
                raise

    def scan_inbox(self) -> list[dict[str, Any]]:
        """Importuje wszystkie paczki *.zip z katalogu inbox (np. podmontowanego ./evidence)."""
        imported = []
        inbox = self.settings.inbox_dir
        if not inbox.is_dir():
            return imported
        for package in sorted(inbox.glob("*.zip")):
            try:
                sidecar = package.with_name(package.name + ".sha256")
                imported.append(self.import_package(package, package.name, sidecar if sidecar.is_file() else None))
            except (StorageError, OSError, zipfile.BadZipFile) as exc:
                log.warning("Pominieto %s: %s", package.name, exc)
        return imported

    # ------------------------------------------------------------ rozpakowanie

    def _safe_extract(self, package: Path, destination: Path) -> None:
        """
        Rozpakowuje wylacznie znane pliki JSON (lista dozwolonych nazw = brak zip-slip),
        liczac faktycznie odczytane bajty (naglowek ZIP moze klamac o rozmiarze - zip bomb).
        """
        destination.mkdir(parents=True, exist_ok=True)
        total = 0
        with zipfile.ZipFile(package) as archive:
            for info in archive.infolist():
                name = info.filename.replace("\\", "/")
                if info.is_dir() or not ALLOWED_MEMBER_RE.match(name):
                    continue
                if info.file_size > self.settings.max_member_bytes:
                    raise StorageError(f"Artefakt {name} przekracza limit rozmiaru.")

                out_path = destination / name
                out_path.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with archive.open(info) as src, out_path.open("wb") as dst:
                    for block in iter(lambda: src.read(CHUNK), b""):
                        written += len(block)
                        total += len(block)
                        if written > self.settings.max_member_bytes or total > self.settings.max_total_extract_bytes:
                            raise StorageError("Przekroczono limit rozmiaru po rozpakowaniu (zip bomb?).")
                        dst.write(block)
