"""
Weryfikacja paczki dowodowej.

Dashboard NIE ma wlasnej implementacji sprawdzania podpisu - wola ten sam kod PowerShell,
ktorego uzywa analityk (Invoke-ForensicTriage.ps1 -Mode Verify -OutputFormat Json).
Dzieki temu istnieje jedno zrodlo prawdy o integralnosci paczki.
"""
from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

from .config import Settings

log = logging.getLogger(__name__)


def _error_result(package: Path, message: str) -> dict[str, Any]:
    return {
        "Package": str(package),
        "Verdict": "ERROR",
        "ExitCode": 2,
        "Signature": None,
        "Manifest": None,
        "ArchiveHash": {"Status": "NotPresent"},
        "Summary": {"Total": 0, "Ok": 0, "Modified": 0, "Missing": 0, "Unexpected": 0},
        "Files": [],
        "Problems": [message],
    }


def verify_package(package: Path, settings: Settings) -> dict[str, Any]:
    """Uruchamia weryfikacje w PowerShellu i zwraca wynik jako slownik."""
    command = [
        settings.pwsh_executable, "-NoLogo", "-NoProfile", "-NonInteractive",
        "-File", str(settings.collector_script),
        "-Mode", "Verify", "-Package", str(package), "-OutputFormat", "Json",
    ]
    try:
        # Argumenty jako lista (bez powloki) - sciezka paczki nie moze wstrzyknac polecenia
        completed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8",
            timeout=settings.verify_timeout_sec, check=False,
        )
    except FileNotFoundError:
        return _error_result(package, "PowerShell (pwsh) nie jest dostepny w kontenerze.")
    except subprocess.TimeoutExpired:
        return _error_result(package, f"Weryfikacja przekroczyla limit {settings.verify_timeout_sec} s.")

    stdout = completed.stdout.strip().lstrip("﻿")
    start = stdout.find("{")
    if start < 0:
        log.error("Brak JSON z weryfikatora (kod %s): %s", completed.returncode, completed.stderr[-2000:])
        return _error_result(package, "Weryfikator nie zwrocil wyniku: " + (completed.stderr.strip()[-500:] or "brak danych"))

    try:
        result = json.loads(stdout[start:])
    except json.JSONDecodeError as exc:
        return _error_result(package, f"Niepoprawny JSON z weryfikatora: {exc}")

    # Kolektor i dashboard maja sie zgadzac co do kodu wyjscia
    result.setdefault("ExitCode", completed.returncode)
    return result
