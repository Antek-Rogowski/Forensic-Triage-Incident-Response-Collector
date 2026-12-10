"""Konfiguracja dashboardu - wszystkie ustawienia z kontrolowanymi wartosciami domyslnymi i zmiennych srodowiskowych."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    inbox_dir: Path
    collector_script: Path
    pwsh_executable: str
    max_upload_bytes: int
    max_member_bytes: int
    max_total_extract_bytes: int
    verify_timeout_sec: int

    @property
    def cases_dir(self) -> Path:
        return self.data_dir / "cases"


def load_settings() -> Settings:
    return Settings(
        data_dir=Path(os.environ.get("FT_DATA_DIR", "/data")),
        inbox_dir=Path(os.environ.get("FT_INBOX_DIR", "/inbox")),
        collector_script=Path(os.environ.get("FT_COLLECTOR_SCRIPT", "/opt/forensic-triage/collector/Invoke-ForensicTriage.ps1")),
        pwsh_executable=os.environ.get("FT_PWSH", "pwsh"),
        max_upload_bytes=_int_env("FT_MAX_UPLOAD_MB", 1024) * 1024 * 1024,
        max_member_bytes=_int_env("FT_MAX_ARTIFACT_MB", 256) * 1024 * 1024,
        max_total_extract_bytes=_int_env("FT_MAX_EXTRACT_MB", 1024) * 1024 * 1024,
        verify_timeout_sec=_int_env("FT_VERIFY_TIMEOUT_SEC", 600),
    )
