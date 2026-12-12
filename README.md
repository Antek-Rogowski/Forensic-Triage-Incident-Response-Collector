# Forensic Triage & Incident Response Collector

Narzędzie do szybkiego zbierania artefaktów powłamaniowych z systemu Windows. Działa na **czystym PowerShellu i bibliotekach .NET**: bez zewnętrznych programów, DLL i instalacji. Wynikiem jest **paczka dowodowa `.zip`** z manifestem SHA-256 każdego pliku, podpisanym cyfrowo certyfikatem z `Cert:\CurrentUser\My`. Narzędzie ma też osobny tryb **weryfikacji integralności**.

Do analizy zebranych paczek służy **dashboard w Dockerze**. Weryfikuje on paczkę tym samym kodem PowerShell co kolektor i pokazuje ustalenia, wspólną oś czasu oraz tabele artefaktów.

![Dashboard - sprawa](docs/img/dashboard-case.png)

## Spis treści

- [Co zbiera](#co-zbiera)
- [Szybki start](#szybki-start)
- [Paczka dowodowa i weryfikacja](#paczka-dowodowa-i-weryfikacja)
- [Dashboard i Docker](#dashboard-i-docker)
- [Architektura](#architektura)
- [Testy](#testy)
- [Ograniczenia](#ograniczenia)

## Co zbiera

| Kolektor | Źródła | Co wykrywa |
|---|---|---|
| **USB** (`-Collectors Usb`) | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`, klucze `Properties\{83da6326-…}\0064/0066/0067`, `MountedDevices`, `Windows Portable Devices`, `setupapi.dev.log`, dziennik `Partition/Diagnostic` (zdarzenie 1006) | producent, model, numer seryjny, litera dysku, nazwa woluminu, **pierwsza instalacja, ostatnie podłączenie i odłączenie** (pole `*Source` mówi, skąd pochodzi każdy czas) |
| **Zadania harmonogramu** (`Tasks`) | pliki XML z `System32\Tasks`, rejestr `TaskCache\Tree` i `TaskCache\Tasks`, porównanie z `Get-ScheduledTask` | `<Hidden>true`, **brak wartości SD (technika Tarrask)**, `Index=0`, zadanie tylko w rejestrze / tylko w XML, akcje `ComHandler`, podejrzane polecenia |
| **WMI** (`Wmi`) | `root\subscription`, `root\default` i (jako admin) wszystkie przestrzenie nazw | trwałe subskrypcje: `__EventFilter` → `__FilterToConsumerBinding` → konsument (`CommandLine`, `ActiveScript`, …), elementy osierocone, znane wpisy Microsoftu oznaczone jako `KnownGood` |
| **Prefetch** (`Prefetch`) | `C:\Windows\Prefetch\*.pf` | własny parser formatu SCCA (wersje 17/23/26/30/31), dekompresja `MAM` przez `ntdll!RtlDecompressBufferEx`: liczba uruchomień, **8 ostatnich czasów uruchomienia**, woluminy, ładowane pliki |
| **Przeglądarki** (`Browser`) | `History` z Chrome/Edge/Brave i `places.sqlite` z Firefoksa, dla wszystkich profili w `C:\Users` | historia wizyt odczytana **własnym czytnikiem formatu SQLite w C#** (bez `System.Data.SQLite`) |

Zadania, konsumenci WMI i pliki Prefetch dostają **ocenę ryzyka** (`High` / `Medium` / `Low` / `Info`) wraz z listą powodów. Ocena wynika z prostych reguł, np. `-EncodedCommand`, `IEX`, LOLBiny (mshta, rundll32, certutil…), adresy IP w URL-ach, pliki w `%TEMP%` i `C:\Users\Public`, znane narzędzia ofensywne. To **priorytet do przejrzenia, a nie werdykt „malware”**.

## Szybki start

Na badanym komputerze uruchom PowerShell **jako administrator** (bez uprawnień administratora część źródeł jest niedostępna; zostanie to odnotowane w `case.json`). Działa w Windows PowerShell 5.1 i w PowerShell 7.

```powershell
cd collector

# 1. Jednorazowo: certyfikat self-signed do podpisu (Cert:\CurrentUser\My, EKU Code Signing)
.\Invoke-ForensicTriage.ps1 -Mode NewCert

# 2. Zebranie artefaktów -> .\evidence\Triage_<HOST>_<czas UTC>.zip (+ plik .sha256)
.\Invoke-ForensicTriage.ps1 -Mode Collect -CaseId IR-2026-001 -Examiner "Jan Kowalski"

# Tylko wybrane kolektory, inny katalog wyjściowy
.\Invoke-ForensicTriage.ps1 -Mode Collect -Collectors Usb,Prefetch -OutputPath E:\cases

# 3. Weryfikacja paczki (np. po przeniesieniu na stację analityczną)
.\Invoke-ForensicTriage.ps1 -Mode Verify -Package .\evidence\Triage_PC01_20261209T101500Z.zip
.\Invoke-ForensicTriage.ps1 -Mode Verify -Package .\x.zip -CertificateThumbprint <odcisk> -Detailed
.\Invoke-ForensicTriage.ps1 -Mode Verify -Package .\x.zip -OutputFormat Json
```

Jeśli polityka wykonywania blokuje skrypty, uruchom tylko tę sesję z `powershell -ExecutionPolicy Bypass -File .\Invoke-ForensicTriage.ps1 ...`.

| Parametr | Opis |
|---|---|
| `-Mode` | `Collect`, `Verify` albo `NewCert` |
| `-CaseId`, `-Examiner` | identyfikator sprawy i osoba zbierająca (zapisywane w `case.json`) |
| `-Collectors` | `Usb`, `Tasks`, `Wmi`, `Prefetch`, `Browser` (domyślnie wszystkie) |
| `-OutputPath` | katalog na paczkę (domyślnie `.\evidence`) |
| `-CertificateThumbprint` | Collect: którym certyfikatem podpisać. Verify: oczekiwany podpisujący (przypięcie certyfikatu) |
| `-MaxBrowserRows` | limit najnowszych wizyt na profil (domyślnie 5000) |
| `-KeepWorkingDirectory` | nie usuwaj rozpakowanego katalogu roboczego |
| `-Package`, `-OutputFormat Table\|Json`, `-Detailed` | opcje trybu Verify |

**Kody wyjścia.** Collect: `0` paczka utworzona i zweryfikowana, `1` autoweryfikacja nieudana, `2` błąd krytyczny. Verify: `0` VERIFIED, `1` TAMPERED, `2` ERROR (np. brak pliku, uszkodzony ZIP).

## Paczka dowodowa i weryfikacja

```
Triage_PC01_20261209T101500Z.zip
├── manifest.json          # { tool, version, createdUtc, hashAlgorithm, files: [{ path, size, sha256 }] }
├── manifest.json.p7s      # podpis CMS/PKCS#7 (detached, SHA-256) manifestu, z certyfikatem
├── signer.cer             # certyfikat podpisującego (do porównania odcisku)
├── case.json              # sprawa, badacz, host, OS, admin?, status i czas każdego kroku
├── artifacts/*.json|csv   # sparsowane artefakty (JSON do automatyzacji, CSV do Excela)
├── raw/                   # surowe kopie: Prefetch, XML zadań, bazy przeglądarek (+ -wal), setupapi.dev.log
└── logs/collection.jsonl  # dziennik zbierania
Triage_PC01_20261209T101500Z.zip.sha256   # skrót całego archiwum (format sha256sum)
```

Wszystkie znaczniki czasu są w **UTC, ISO-8601**. Kolektor działa **tylko do odczytu**: pliki otwiera ze współdzieleniem `ReadWrite|Delete` i nie zapisuje nic do rejestru. Błąd jednego kolektora nie przerywa pozostałych. Każdy krok ma status `Success` / `Partial` / `Failed` / `Skipped`.

**Tryb Verify** czyta archiwum strumieniowo, bez rozpakowywania na dysk, i sprawdza:

1. **podpis CMS** manifestu (`SignedCms.CheckSignature`; certyfikat self-signed, więc bez walidacji łańcucha) i opcjonalnie odcisk oczekiwanego certyfikatu,
2. **SHA-256 każdego pliku** względem manifestu,
3. **kompletność**: brak plików brakujących i plików spoza manifestu,
4. **skrót całego archiwum** z pliku `.sha256` (jeśli leży obok),
5. bezpieczeństwo archiwum: nazwy wpisów (zip-slip), duplikaty, limity liczby i rozmiaru wpisów (zip bomb).

```
========================================================================
  EVIDENCE INTEGRITY CHECK
========================================================================
  Package   : /evidence/Triage_DESKTOP-DEMO01_20261209T101500Z.zip
  SHA-256   : 3709fcc76be163d7bfb8ba0f3e2767b2d8d6fc9333dea9c647a8def942cd352a
  Case/Host : DEMO-2026-001 / DESKTOP-DEMO01
------------------------------------------------------------------------
  [+] Signature     VALID    CN=ForensicTriage Demo Signing
  [+] Archive hash  MATCH    (.sha256 sidecar)
  [+] Files         16/16 OK   modified 0, missing 0, unexpected 0
========================================================================
  VERDICT:  VERIFIED
========================================================================
```

## Dashboard i Docker

Kolektor musi działać natywnie na badanym Windowsie, bo rejestr, WMI i Harmonogram zadań nie są dostępne z kontenera. Docker służy do **analizy i weryfikacji**:

```bash
# Dashboard: http://localhost:8080 (tylko localhost). Inny port: FT_DASHBOARD_PORT=8088 docker compose up -d
docker compose up -d --build

# Syntetyczna, podpisana paczka demonstracyjna -> ./evidence (dashboard importuje ją automatycznie)
docker compose --profile tools run --rm toolbox demo

# Weryfikacja paczki w kontenerze Linux (ten sam kod co na Windowsie)
docker compose --profile tools run --rm toolbox verify /evidence/Triage_DESKTOP-DEMO01_20261209T101500Z.zip

# Testy Pester i PSScriptAnalyzer w kontenerze
docker compose --profile tools run --rm toolbox test
docker compose --profile tools run --rm toolbox lint
```

> W Git Bash na Windowsie dodaj `MSYS_NO_PATHCONV=1` przed poleceniem `verify`, inaczej ścieżka `/evidence/...` zostanie przekonwertowana.

Paczki można przeciągnąć na stronę główną (razem z plikiem `.sha256`) albo wrzucić do katalogu `./evidence` i kliknąć **Scan inbox folder**. Każda sprawa pokazuje:

- werdykt **VERIFIED / TAMPERED** z danymi podpisującego i listą zmienionych plików,
- kafelki KPI, wykres zdarzeń z 30 dni przed zbieraniem oraz najczęściej uruchamiane programy,
- **ustalenia** posortowane według ryzyka, z powodami i treścią polecenia,
- **wspólną oś czasu** (USB, zadania, Prefetch, przeglądarki) z filtrami źródła, dat i tekstu,
- tabele wszystkich artefaktów oraz przebieg zbierania (status każdego kroku).

| Lista spraw | Paczka zmodyfikowana po podpisaniu |
|---|---|
| ![Lista spraw](docs/img/dashboard-cases.png) | ![TAMPERED](docs/img/dashboard-tampered.png) |

Zabezpieczenia dashboardu:

- kontener bez roota, system plików tylko do odczytu, `cap_drop: ALL`, port tylko na `127.0.0.1`;
- z paczki rozpakowywane są wyłącznie `case.json`, `manifest.json` i `artifacts/*.json` (lista dozwolonych nazw), a liczone są faktycznie odczytane bajty;
- treść artefaktów, czyli dane kontrolowane przez atakującego (URL-e, tytuły stron, polecenia), jest wstawiana wyłącznie jako tekst; obowiązuje Content-Security-Policy bez skryptów i stylów inline.

## Architektura

```
collector/
  Invoke-ForensicTriage.ps1        CLI: -Mode Collect | Verify | NewCert
  ForensicTriage/                  moduł PowerShell (PS 5.1 + 7)
    Private/                       log, wrapper kroków (Invoke-TriageStep), eksport JSON/CSV, kopie surowe
    Private/Native/*.cs            C# kompilowany przez Add-Type: RegQueryInfoKey, dekompresja i parser Prefetch, czytnik SQLite
    Collectors/                    USB, zadania, WMI, Prefetch, przeglądarki, ocena ryzyka, orkiestracja
    Evidence/                      certyfikat, manifest, podpis CMS, ZIP, weryfikacja
  tests/                           Pester 5 + fixtures (XML zadań, setupapi.dev.log, bazy SQLite)
dashboard/                         FastAPI + Jinja2 + Tailwind + Chart.js (obraz z PowerShell 7)
docker/pwsh.Dockerfile             toolbox: Pester, PSScriptAnalyzer, verify, demo
tools/
  New-DemoPackage.ps1              syntetyczny scenariusz incydentu (fikcyjny host)
  New-LabArtifacts.ps1             nieszkodliwe artefakty persystencji na maszynę testową
  Remove-LabArtifacts.ps1          ich usunięcie
  fixtures/New-SqliteFixtures.py   generator testowych baz SQLite
```

Najważniejsze decyzje projektowe:

- **Podpis CMS/PKCS#7 (detached)** zamiast własnego formatu. To standard, który da się sprawdzić w PowerShell 5.1, w PowerShell 7 na Linuksie i np. przez `openssl cms -verify`.
- **Parsery oddzielone od wejścia/wyjścia.** `ConvertFrom-PrefetchBuffer`, `Read-SqliteTable` i `ConvertFrom-TaskXml` przyjmują bajty lub tekst, więc testy działają na Linuksie bez dostępu do systemu.
- **Kompatybilność z Windows PowerShell 5.1**, bo na stacjach objętych incydentem często tylko on jest dostępny: brak `??` i `?:`, kod C# w składni C# 5, skrypty w UTF-8 z BOM.
- **Odporność:** każdy kolektor działa w `Invoke-TriageStep` (try/catch, pomiar czasu, status), a uszkodzony plik `.pf` czy zablokowana baza dają status `Partial`, a nie przerwanie pracy.
- **Wydajność:** strumieniowe liczenie skrótów, `List[T]` zamiast `+=`, jedna sesja DCOM dla WMI, pomijanie przestrzeni nazw bez dostępu.

## Testy

```powershell
# Windows (PS 5.1 i 7): pełny zestaw, w tym testy z tagiem 'Windows'
Invoke-Pester -Path .\collector\tests
```

| Zestaw | Wynik |
|---|---|
| Pester, PowerShell 7 (Windows) | 138 passed, 1 skipped (PSScriptAnalyzer niezainstalowany lokalnie) |
| Pester, Windows PowerShell 5.1 | 138 passed, 1 skipped |
| Pester, PowerShell 7 (Linux, toolbox) | 136 passed, 3 NotRun (testy tylko dla Windows) |
| PSScriptAnalyzer | 0 ostrzeżeń |
| pytest (dashboard) | 12 passed |

Testy obejmują między innymi: wykrywanie manipulacji (zmieniony, usunięty i dodany plik, podmieniony manifest, zły certyfikat), parser Prefetch na syntetycznych buforach, czytnik SQLite (strony overflow, wielopoziomowe B-drzewo, UTF-16), XXE w XML zadań, zip-slip w dashboardzie.

CI (`.github/workflows/ci.yml`) uruchamia testy na `windows-latest` (PS 5.1 i 7) oraz w kontenerach na `ubuntu-latest`, łącznie z pełnym przebiegiem paczki demo i testem dymnym dashboardu.

**Test na maszynie laboratoryjnej** (VM ze snapshotem, PowerShell jako administrator):

```powershell
.\tools\New-LabArtifacts.ps1        # ukryte zadanie z -EncodedCommand + nieszkodliwa subskrypcja WMI
.\collector\Invoke-ForensicTriage.ps1 -Mode Collect -CaseId LAB-01   # oczekiwane: zadanie High (80), konsument WMI Medium (50)
.\tools\Remove-LabArtifacts.ps1     # sprzątanie
```

## Ograniczenia

- **Prefetch** wymaga uprawnień administratora. Na Windows Server Prefetch jest domyślnie wyłączony.
- **Klucze `Properties` urządzeń USB** bywają niedostępne nawet dla administratora (ACL tylko dla SYSTEM). Wtedy czasy pochodzą z `LastWriteTime` klucza, `setupapi.dev.log` i dziennika zdarzeń, a pole `*Source` to odnotowuje.
- **SQLite:** czytnik odczytuje główny plik bazy. Transakcje, które jeszcze nie trafiły do pliku z dziennika WAL, nie są scalane, ale plik `-wal` jest kopiowany do `raw/`. Tabele `WITHOUT ROWID` nie są obsługiwane (przeglądarki ich nie używają).
- **Prefetch v30/v31:** układ sekcji różni się między kompilacjami Windows 10/11. Parser rozpoznaje warianty po offsetach i sprawdza spójność licznika uruchomień, ale nowe kompilacje warto sprawdzić na laboratorium.
- **Tarrask** (usunięcie wartości SD) wymaga konta SYSTEM, więc nie jest odtwarzany przez `New-LabArtifacts.ps1`. Pokazuje go paczka demonstracyjna.
- Ocena ryzyka to heurystyka do ustalania kolejności przeglądu. Nie zastępuje analizy.
