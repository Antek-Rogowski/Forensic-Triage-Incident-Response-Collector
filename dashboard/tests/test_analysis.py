"""Testy analizy artefaktow (podsumowanie, ustalenia, os czasu)."""
from __future__ import annotations

import json
from pathlib import Path

from app import analysis


def write(extracted: Path, name: str, data) -> None:
    (extracted / "artifacts").mkdir(parents=True, exist_ok=True)
    (extracted / "artifacts" / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")


def test_findings_are_sorted_by_level_and_skip_info_and_known_good(tmp_path):
    write(tmp_path, "scheduled_tasks", [
        {"TaskPath": "\\Benign", "RiskLevel": "Info", "RiskScore": 0},
        {"TaskPath": "\\Evil", "RiskLevel": "High", "RiskScore": 100, "RiskReasons": ["Tarrask"], "Actions": ["Exec: powershell -enc AAA"], "CreatedUtc": "2026-12-01T09:00:00Z"},
        {"TaskPath": "\\Odd", "RiskLevel": "Medium", "RiskScore": 45, "RiskReasons": "single reason as string"},
    ])
    write(tmp_path, "wmi_persistence", [
        {"ConsumerType": "NTEventLogEventConsumer", "ConsumerName": "SCM Event Log Consumer", "KnownGood": True, "RiskLevel": "Info"},
        {"ConsumerType": "CommandLineEventConsumer", "ConsumerName": "Updater", "KnownGood": False, "RiskLevel": "High", "RiskScore": 90, "Payload": "cmd /c evil"},
    ])

    findings = analysis.build_findings(tmp_path)

    assert [f["title"] for f in findings] == ["\\Evil", "CommandLineEventConsumer: Updater", "\\Odd"]
    assert findings[0]["detail"] == "Exec: powershell -enc AAA"
    assert findings[2]["reasons"] == ["single reason as string"]


def test_timeline_merges_sources_in_chronological_order(tmp_path):
    write(tmp_path, "usb_devices", [{"Vendor": "SanDisk", "Product": "Cruzer", "SerialNumber": "123", "FirstInstallUtc": "2026-01-01T10:00:00Z", "LastConnectedUtc": None}])
    write(tmp_path, "prefetch", [{"ExecutableName": "EVIL.EXE", "LastRunTimesUtc": ["2026-01-03T00:00:00Z", "2026-01-02T00:00:00Z"], "RiskLevel": "High"}])
    write(tmp_path, "browser_history", [{"VisitTimeUtc": "2026-01-02T12:00:00Z", "Url": "https://example.test", "Title": "", "Transition": "TYPED"}])

    events = analysis.build_timeline(tmp_path)

    assert [e["src"] for e in events] == ["USB", "Prefetch", "Browser", "Prefetch"]
    assert events[0]["title"] == "SanDisk Cruzer"
    assert events[2]["title"] == "https://example.test"  # brak tytulu -> URL
    assert events[1]["level"] == "High"


def test_summary_tolerates_missing_and_malformed_artifacts(tmp_path):
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts" / "prefetch.json").write_text("{not json", encoding="utf-8")
    write(tmp_path, "usb_devices", {"Vendor": "single object instead of list"})
    write(tmp_path, "browser_history", ["garbage", 42, None])

    summary = analysis.build_summary(tmp_path, {"Verdict": "TAMPERED", "Problems": ["Zmieniony plik: x"]})

    assert summary["kpis"]["usbDevices"] == 1
    assert summary["kpis"]["prefetch"] == 0
    assert summary["kpis"]["browserVisits"] == 0
    assert summary["verification"]["verdict"] == "TAMPERED"
    assert summary["verification"]["problems"] == ["Zmieniony plik: x"]
    assert summary["case"]["caseId"] is None


def test_top_programs_by_run_count(tmp_path):
    write(tmp_path, "prefetch", [{"ExecutableName": f"P{i}.EXE", "RunCount": i} for i in range(15)] + [{"ExecutableName": "BAD.EXE", "RunCount": "x"}])
    summary = analysis.build_summary(tmp_path, {})
    names = [p["name"] for p in summary["topPrograms"]]
    assert names[0] == "P14.EXE"
    assert len(names) == 10
    assert summary["kpis"]["executions"] == sum(range(15))
