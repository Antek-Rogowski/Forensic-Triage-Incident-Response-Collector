"""
Analiza artefaktow z paczki: podsumowanie (KPI, ustalenia, top programy) i wspolna os czasu.

Funkcje sa "czyste" (wejscie: katalog z JSON-ami) - latwo je testowac bez serwera.
Dane z kolektora traktujemy jako niezaufane: brakujace pola, pojedyncze obiekty zamiast
list i napisy zamiast tablic nie moga wywrocic analizy.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

LEVEL_RANK = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}
SOURCES = ["USB", "Task", "WMI", "Prefetch", "Browser"]
MAX_PROBLEMS = 100


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _str(value: Any) -> str:
    return "" if value is None else str(value)


def load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default


def load_artifact(extracted: Path, name: str) -> list[dict]:
    data = load_json(extracted / "artifacts" / f"{name}.json", [])
    return [item for item in _as_list(data) if isinstance(item, dict)]


def _level(item: dict) -> str:
    level = _str(item.get("RiskLevel")) or "Info"
    return level if level in LEVEL_RANK else "Info"


# ---------------------------------------------------------------- ustalenia (findings)

def build_findings(extracted: Path) -> list[dict]:
    findings: list[dict] = []

    for task in load_artifact(extracted, "scheduled_tasks"):
        if _level(task) == "Info":
            continue
        actions = "; ".join(_str(a) for a in _as_list(task.get("Actions"))) or _str(task.get("ActionsFromRegistry"))
        findings.append({
            "source": "Task",
            "title": _str(task.get("TaskPath")),
            "level": _level(task),
            "score": task.get("RiskScore") or 0,
            "reasons": [_str(r) for r in _as_list(task.get("RiskReasons"))],
            "time": task.get("CreatedUtc") or task.get("XmlModifiedUtc"),
            "detail": actions,
            "extra": f"Source: {_str(task.get('Source'))}, hidden: {task.get('Hidden')}, SD present: {task.get('TreeHasSD')}",
        })

    for wmi in load_artifact(extracted, "wmi_persistence"):
        if wmi.get("KnownGood") or _level(wmi) == "Info":
            continue
        findings.append({
            "source": "WMI",
            "title": f"{_str(wmi.get('ConsumerType')) or 'Filter'}: {_str(wmi.get('ConsumerName') or wmi.get('FilterName'))}",
            "level": _level(wmi),
            "score": wmi.get("RiskScore") or 0,
            "reasons": [_str(r) for r in _as_list(wmi.get("RiskReasons"))],
            "time": None,
            "detail": _str(wmi.get("Payload")),
            "extra": f"{_str(wmi.get('Namespace'))} | {_str(wmi.get('Query'))}",
        })

    for pf in load_artifact(extracted, "prefetch"):
        if _level(pf) == "Info":
            continue
        findings.append({
            "source": "Prefetch",
            "title": _str(pf.get("ExecutableName")),
            "level": _level(pf),
            "score": pf.get("RiskScore") or 0,
            "reasons": [_str(r) for r in _as_list(pf.get("RiskReasons"))],
            "time": pf.get("LastRunUtc"),
            "detail": _str(pf.get("ExecutablePath")),
            "extra": f"Run count: {pf.get('RunCount')}",
        })

    findings.sort(key=lambda f: (LEVEL_RANK[f["level"]], f["score"], _str(f["time"])), reverse=True)
    return findings


# ---------------------------------------------------------------- os czasu

def _event(time: Any, source: str, kind: str, title: str, detail: str = "", level: str = "Info") -> dict | None:
    if not time or not isinstance(time, str):
        return None
    return {"t": time, "src": source, "kind": kind, "title": title, "detail": detail, "level": level}


def _timeline_events(extracted: Path) -> Iterable[dict | None]:
    for dev in load_artifact(extracted, "usb_devices"):
        name = f"{_str(dev.get('Vendor'))} {_str(dev.get('Product'))}".strip() or _str(dev.get("FriendlyName"))
        detail = f"Serial {_str(dev.get('SerialNumber'))}" + (f", drive {dev.get('DriveLetter')}" if dev.get("DriveLetter") else "")
        yield _event(dev.get("FirstInstallUtc"), "USB", "First install", name, detail)
        yield _event(dev.get("LastConnectedUtc"), "USB", "Last connected", name, detail)
        yield _event(dev.get("LastRemovedUtc"), "USB", "Last removed", name, detail)

    for evt in load_artifact(extracted, "usb_partition_events"):
        name = f"{_str(evt.get('Manufacturer'))} {_str(evt.get('Model'))}".strip()
        yield _event(evt.get("TimeCreatedUtc"), "USB", f"Disk {_str(evt.get('Action')).lower()}", name, f"Serial {_str(evt.get('SerialNumber'))}")

    for task in load_artifact(extracted, "scheduled_tasks"):
        level = _level(task)
        actions = "; ".join(_str(a) for a in _as_list(task.get("Actions"))) or _str(task.get("ActionsFromRegistry"))
        yield _event(task.get("CreatedUtc") or task.get("XmlModifiedUtc"), "Task", "Task created", _str(task.get("TaskPath")), actions, level)
        yield _event(task.get("LastRunUtc"), "Task", "Task last run", _str(task.get("TaskPath")), actions, level)

    for pf in load_artifact(extracted, "prefetch"):
        level = _level(pf)
        for run in _as_list(pf.get("LastRunTimesUtc")):
            yield _event(run, "Prefetch", "Executed", _str(pf.get("ExecutableName")), _str(pf.get("ExecutablePath")), level)

    for visit in load_artifact(extracted, "browser_history"):
        title = _str(visit.get("Title")) or _str(visit.get("Url"))
        yield _event(visit.get("VisitTimeUtc"), "Browser", f"Visit ({_str(visit.get('Transition')) or '?'})", title,
                     f"{_str(visit.get('Browser'))}/{_str(visit.get('User'))}: {_str(visit.get('Url'))}")


def build_timeline(extracted: Path) -> list[dict]:
    events = [e for e in _timeline_events(extracted) if e is not None]
    events.sort(key=lambda e: e["t"])
    return events


# ---------------------------------------------------------------- podsumowanie

def build_summary(extracted: Path, verification: dict) -> dict:
    case_json = load_json(extracted / "case.json", {}) or {}
    host = case_json.get("host") or {}
    collection = case_json.get("collection") or {}

    usb = load_artifact(extracted, "usb_devices")
    usb_events = load_artifact(extracted, "usb_partition_events")
    tasks = load_artifact(extracted, "scheduled_tasks")
    wmi = load_artifact(extracted, "wmi_persistence")
    prefetch = load_artifact(extracted, "prefetch")
    browser = load_artifact(extracted, "browser_history")
    findings = build_findings(extracted)

    def run_count(item: dict) -> int:
        try:
            return int(item.get("RunCount") or 0)
        except (TypeError, ValueError):
            return 0

    top_programs = sorted(prefetch, key=run_count, reverse=True)[:10]

    signature = verification.get("Signature") or {}
    summary_counts = verification.get("Summary") or {}

    return {
        "case": {
            "caseId": case_json.get("caseId"),
            "examiner": case_json.get("examiner"),
            "host": host.get("hostName"),
            "os": host.get("osCaption") or host.get("osVersion"),
            "osBuild": host.get("osBuild"),
            "timeZone": host.get("timeZone"),
            "startedUtc": collection.get("startedUtc"),
            "durationSec": collection.get("durationSec"),
            "isAdministrator": collection.get("isAdministrator"),
            "powerShell": f"{_str(collection.get('powerShellVersion'))} {_str(collection.get('powerShellEdition'))}".strip(),
            "toolVersion": case_json.get("toolVersion"),
            "demo": bool(case_json.get("demo")),
            "steps": _as_list(case_json.get("steps")),
            "artifacts": _as_list(case_json.get("artifacts")),
        },
        "verification": {
            "verdict": verification.get("Verdict", "ERROR"),
            "signatureValid": bool(signature.get("Valid")),
            "signer": signature.get("Subject"),
            "thumbprint": signature.get("Thumbprint"),
            "signingTimeUtc": signature.get("SigningTimeUtc"),
            "trust": signature.get("Trust"),
            "signatureError": signature.get("Error"),
            "archiveHash": (verification.get("ArchiveHash") or {}).get("Status"),
            "packageSha256": verification.get("PackageSha256"),
            "counts": summary_counts,
            "problems": _as_list(verification.get("Problems"))[:MAX_PROBLEMS],
        },
        "kpis": {
            "usbDevices": len(usb),
            "usbEvents": len(usb_events),
            "tasks": len(tasks),
            "tasksFlagged": sum(1 for t in tasks if _level(t) in ("High", "Medium")),
            "tasksHidden": sum(1 for t in tasks if t.get("Hidden") or t.get("TreeHasSD") is False),
            "wmi": len(wmi),
            "wmiSuspicious": sum(1 for w in wmi if not w.get("KnownGood") and _level(w) != "Info"),
            "prefetch": len(prefetch),
            "executions": sum(run_count(p) for p in prefetch),
            "browserVisits": len(browser),
        },
        "findings": findings,
        "findingCounts": {lvl: sum(1 for f in findings if f["level"] == lvl) for lvl in ("High", "Medium", "Low")},
        "topPrograms": [
            {"name": _str(p.get("ExecutableName")), "runCount": run_count(p), "level": _level(p), "path": _str(p.get("ExecutablePath"))}
            for p in top_programs
        ],
    }
