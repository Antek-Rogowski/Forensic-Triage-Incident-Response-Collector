#Requires -Version 5.1
<#
.SYNOPSIS
    Forensic Triage & Incident Response Collector - punkt wejscia (CLI).

.DESCRIPTION
    Tryby pracy:
      Collect  - zbiera artefakty z biezacego systemu Windows i tworzy podpisana paczke dowodowa (.zip)
      Verify   - weryfikuje integralnosc paczki (podpis manifestu, SHA-256 kazdego pliku, komplet plikow)
      NewCert  - tworzy certyfikat self-signed do podpisu w Cert:\CurrentUser\My

    Narzedzie uzywa wylacznie PowerShella i bibliotek .NET (bez zewnetrznych programow).

.PARAMETER Mode
    Collect, Verify albo NewCert.

.PARAMETER OutputPath
    [Collect] Katalog na paczke dowodowa (domyslnie .\evidence).

.PARAMETER CaseId
    [Collect] Identyfikator sprawy (litery, cyfry, . _ -).

.PARAMETER Examiner
    [Collect] Imie i nazwisko / login osoby zbierajacej dowody.

.PARAMETER Collectors
    [Collect] Wybrane kolektory: Usb, Tasks, Wmi, Prefetch, Browser (domyslnie wszystkie).

.PARAMETER CertificateThumbprint
    [Collect] Odcisk certyfikatu do podpisu. [Verify] Oczekiwany odcisk certyfikatu (przypiecie).

.PARAMETER MaxBrowserRows
    [Collect] Limit najnowszych wizyt na profil przegladarki.

.PARAMETER KeepWorkingDirectory
    [Collect] Nie usuwaj katalogu roboczego po spakowaniu.

.PARAMETER Package
    [Verify] Sciezka do paczki .zip.

.PARAMETER OutputFormat
    [Verify] Table (kolorowy raport) albo Json (dla automatyzacji / dashboardu).

.PARAMETER Detailed
    [Verify] Pokaz status kazdego pliku.

.EXAMPLE
    .\Invoke-ForensicTriage.ps1 -Mode NewCert

.EXAMPLE
    .\Invoke-ForensicTriage.ps1 -Mode Collect -CaseId IR-2026-001 -Examiner "Jan Kowalski"

.EXAMPLE
    .\Invoke-ForensicTriage.ps1 -Mode Verify -Package .\evidence\Triage_PC01_20260101T120000Z.zip

.NOTES
    Kody wyjscia:
      Collect: 0 = paczka utworzona i zweryfikowana, 1 = autoweryfikacja nieudana, 2 = blad krytyczny
      Verify : 0 = VERIFIED, 1 = TAMPERED, 2 = ERROR (np. brak pliku, uszkodzony ZIP)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Collect', 'Verify', 'NewCert')]
    [string]$Mode,

    [string]$OutputPath,

    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
    [string]$CaseId,

    [string]$Examiner,

    [ValidateSet('Usb', 'Tasks', 'Wmi', 'Prefetch', 'Browser')]
    [string[]]$Collectors,

    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string]$CertificateThumbprint,

    [ValidateRange(1, 1000000)]
    [int]$MaxBrowserRows = 5000,

    [switch]$KeepWorkingDirectory,

    [string]$Package,

    [ValidateSet('Table', 'Json')]
    [string]$OutputFormat = 'Table',

    [switch]$Detailed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'ForensicTriage/ForensicTriage.psd1'
Import-Module $modulePath -Force

function Show-Banner {
    param([string]$Subtitle)
    $art = @(
        '  ______                       _        _____     _                  '
        ' |  ____|                     (_)      |_   _|   (_)                 '
        ' | |__ ___  _ __ ___ _ __  ___ _  ___    | |_ __  _  __ _  __ _  ___ '
        ' |  __/ _ \| ''__/ _ \ ''_ \/ __| |/ __|   | | ''__|| |/ _` |/ _` |/ _ \'
        ' | | | (_) | | |  __/ | | \__ \ | (__    | | |   | | (_| | (_| |  __/'
        ' |_|  \___/|_|  \___|_| |_|___/_|\___|   |_|_|   |_|\__,_|\__, |\___|'
        '                                                           __/ |     '
        '                                                          |___/      '
    )
    Write-Host ''
    foreach ($line in $art) { Write-Host $line -ForegroundColor Cyan }
    $version = (Get-Module ForensicTriage).Version
    Write-Host ("  Incident Response Collector v{0}  |  {1}" -f $version, $Subtitle) -ForegroundColor DarkCyan
    Write-Host ''
}

function Show-CollectionSummary {
    param($Summary)
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host '  COLLECTION SUMMARY' -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ('  {0,-12} {1,-9} {2,9} {3,11}   {4}' -f 'STEP', 'STATUS', 'RECORDS', 'TIME', 'NOTES') -ForegroundColor DarkGray
    foreach ($s in $Summary.Steps) {
        $style = @{
            Success = @{ Icon = '[+]'; Color = 'Green' }
            Partial = @{ Icon = '[!]'; Color = 'Yellow' }
            Failed  = @{ Icon = '[x]'; Color = 'Red' }
            Skipped = @{ Icon = '[-]'; Color = 'DarkGray' }
        }[$s.Status]
        $note = ''
        if ($s.Error) { $note = $s.Error }
        elseif (@($s.Warnings).Count -gt 0) { $note = @($s.Warnings)[0] }
        if ($note.Length -gt 50) { $note = $note.Substring(0, 47) + '...' }
        Write-Host ('  {0} {1,-8} ' -f $style.Icon, $s.Name) -ForegroundColor $style.Color -NoNewline
        Write-Host ('{0,-9} {1,9} {2,8} ms   ' -f $s.Status, $s.Records, $s.DurationMs) -NoNewline
        Write-Host $note -ForegroundColor DarkGray
    }
    Write-Host ('-' * 72) -ForegroundColor DarkGray
    Write-Host ("  Package   : {0}" -f $Summary.PackagePath)
    Write-Host ("  SHA-256   : {0}" -f $Summary.Sha256)
    Write-Host ("  Size      : {0:N1} MB, {1} files, {2} s" -f ($Summary.SizeBytes / 1MB), $Summary.FileCount, $Summary.DurationSec)
    Write-Host ("  Signed by : {0}" -f $Summary.SignerThumbprint)
    $color = 'Green'
    if ($Summary.Verification -ne 'VERIFIED') { $color = 'Red' }
    Write-Host '  Integrity : ' -NoNewline
    Write-Host (" {0} " -f $Summary.Verification) -ForegroundColor Black -BackgroundColor $color
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ''
}

try {
    switch ($Mode) {
        'NewCert' {
            Show-Banner -Subtitle 'certificate setup'
            $cert = New-TriageCertificate
            Write-Host ''
            Write-Host "  Thumbprint: $($cert.Thumbprint)" -ForegroundColor Green
            Write-Host '  Uzyj go automatycznie (domyslnie) albo przez -CertificateThumbprint.' -ForegroundColor DarkGray
            exit 0
        }

        'Collect' {
            Show-Banner -Subtitle 'evidence collection'
            $params = @{ MaxBrowserRows = $MaxBrowserRows; KeepWorkingDirectory = $KeepWorkingDirectory }
            if ($OutputPath) { $params.OutputPath = $OutputPath }
            if ($CaseId) { $params.CaseId = $CaseId }
            if ($Examiner) { $params.Examiner = $Examiner }
            if ($Collectors) { $params.Collectors = $Collectors }
            if ($CertificateThumbprint) { $params.CertificateThumbprint = $CertificateThumbprint }

            $summary = Invoke-TriageCollection @params
            Show-CollectionSummary -Summary $summary
            if ($summary.Verification -eq 'VERIFIED') { exit 0 } else { exit 1 }
        }

        'Verify' {
            if (-not $Package) {
                Write-Error 'Tryb Verify wymaga parametru -Package <sciezka.zip>.'
                exit 2
            }
            $verifyParams = @{ Package = $Package }
            if ($CertificateThumbprint) { $verifyParams.ExpectedThumbprint = $CertificateThumbprint }
            $result = Test-EvidencePackage @verifyParams

            if ($OutputFormat -eq 'Json') {
                # Bez banera - czysty JSON na stdout (np. dla dashboardu)
                ConvertTo-Json -InputObject $result -Depth 6
            }
            else {
                Show-Banner -Subtitle 'integrity verification'
                $module = Get-Module ForensicTriage
                & $module { param($r, $d) Write-VerificationReport -Result $r -Detailed:$d } $result $Detailed.IsPresent
            }
            exit $result.ExitCode
        }
    }
}
catch {
    Write-Host ''
    Write-Host "[x] Blad krytyczny: $($_.Exception.Message)" -ForegroundColor Red
    Write-Verbose $_.ScriptStackTrace
    exit 2
}
