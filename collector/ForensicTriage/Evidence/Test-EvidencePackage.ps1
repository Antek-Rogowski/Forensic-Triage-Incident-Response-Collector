function Test-EvidencePackage {
    <#
    .SYNOPSIS
        Weryfikuje integralnosc paczki dowodowej (.zip): podpis manifestu, skroty SHA-256 i komplet plikow.
    .DESCRIPTION
        Archiwum jest czytane bez rozpakowywania na dysk - kazdy wpis jest hashowany strumieniowo.
        Sprawdzane sa:
          1. skrot calego archiwum z pliku <zip>.sha256 (jesli istnieje obok paczki),
          2. podpis CMS manifestu (opcjonalnie z przypieciem odcisku certyfikatu),
          3. zgodnosc rozmiaru i SHA-256 kazdego pliku z manifestem,
          4. brak plikow spoza manifestu, brak brakujacych plikow, brak duplikatow
             i niebezpiecznych nazw wpisow (zip-slip),
          5. limity liczby wpisow i rozmiaru po rozpakowaniu (ochrona przed "zip bomb").
    .PARAMETER Package
        Sciezka do pliku .zip.
    .PARAMETER ExpectedThumbprint
        Odcisk certyfikatu, ktorym paczka musi byc podpisana.
    .PARAMETER MaxEntries
        Maksymalna liczba wpisow w archiwum.
    .PARAMETER MaxUncompressedBytes
        Maksymalny laczny rozmiar danych po rozpakowaniu.
    .OUTPUTS
        PSCustomObject z polem Verdict (VERIFIED / TAMPERED / ERROR) i ExitCode (0 / 1 / 2).
    .EXAMPLE
        Test-EvidencePackage -Package .\Triage_PC01_20260101T120000Z.zip
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Package,

        [ValidatePattern('^[0-9A-Fa-f]{40}$')]
        [string]$ExpectedThumbprint,

        [ValidateRange(1, 10000000)]
        [int]$MaxEntries = 500000,

        [ValidateRange(1, [long]::MaxValue)]
        [long]$MaxUncompressedBytes = 64GB
    )

    $result = [ordered]@{
        Package       = $Package
        PackageSha256 = $null
        CheckedUtc    = ConvertTo-IsoUtc ([DateTime]::UtcNow)
        Verdict       = 'ERROR'
        ExitCode      = 2
        Signature     = $null
        Manifest      = $null
        ArchiveHash   = [ordered]@{ Status = 'NotPresent'; Expected = $null; Actual = $null }
        Summary       = [ordered]@{ Total = 0; Ok = 0; Modified = 0; Missing = 0; Unexpected = 0 }
        Files         = New-Object System.Collections.Generic.List[object]
        Problems      = New-Object System.Collections.Generic.List[string]
    }

    # --- 0. Plik wejsciowy ---
    if (-not (Test-Path -LiteralPath $Package -PathType Leaf)) {
        $result.Problems.Add("Plik paczki nie istnieje: $Package")
        return (Complete-VerificationResult $result)
    }
    $packagePath = (Resolve-Path -LiteralPath $Package).ProviderPath
    $result.Package = $packagePath

    # --- 1. Skrot calego archiwum ---
    try {
        $result.PackageSha256 = Get-FileSha256 -Path $packagePath
    }
    catch {
        $result.Problems.Add("Nie mozna odczytac paczki: $($_.Exception.Message)")
        return (Complete-VerificationResult $result)
    }

    $sidecar = "$packagePath.sha256"
    if (Test-Path -LiteralPath $sidecar -PathType Leaf) {
        $line = ([System.IO.File]::ReadAllText($sidecar)).Trim()
        $expected = ($line -split '\s+')[0].ToLowerInvariant()
        $result.ArchiveHash.Expected = $expected
        $result.ArchiveHash.Actual = $result.PackageSha256
        if ($expected -eq $result.PackageSha256) {
            $result.ArchiveHash.Status = 'Match'
        }
        else {
            $result.ArchiveHash.Status = 'Mismatch'
            $result.Problems.Add('Skrot archiwum nie zgadza sie z plikiem .sha256')
        }
    }

    Initialize-ZipSupport
    $archive = $null
    try {
        try {
            $archive = [System.IO.Compression.ZipFile]::OpenRead($packagePath)
        }
        catch {
            $result.Problems.Add("To nie jest poprawne archiwum ZIP: $($_.Exception.Message)")
            return (Complete-VerificationResult $result)
        }

        # --- 2. Inwentaryzacja wpisow + kontrole bezpieczenstwa ---
        if ($archive.Entries.Count -gt $MaxEntries) {
            $result.Problems.Add("Zbyt wiele wpisow w archiwum ($($archive.Entries.Count) > $MaxEntries)")
            return (Complete-VerificationResult $result)
        }

        $entries = @{}
        [long]$totalUncompressed = 0
        $structuralProblem = $false
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            if ($name.EndsWith('/')) { continue } # wpis katalogu

            $totalUncompressed += $entry.Length
            if (-not (Test-SafeArchiveEntryName -Name $name)) {
                $result.Problems.Add("Niebezpieczna nazwa wpisu (zip-slip): $name")
                $structuralProblem = $true
                continue
            }
            if ($entries.ContainsKey($name)) {
                $result.Problems.Add("Zduplikowany wpis w archiwum: $name")
                $structuralProblem = $true
                continue
            }
            $entries[$name] = $entry
        }
        if ($totalUncompressed -gt $MaxUncompressedBytes) {
            $result.Problems.Add("Rozmiar po rozpakowaniu przekracza limit ($totalUncompressed B)")
            return (Complete-VerificationResult $result)
        }

        # --- 3. Manifest i podpis ---
        if (-not $entries.ContainsKey($script:ManifestFileName) -or -not $entries.ContainsKey($script:SignatureFileName)) {
            $result.Problems.Add('Brak manifest.json lub manifest.json.p7s w paczce')
            $result.Verdict = 'TAMPERED'
            return (Complete-VerificationResult $result)
        }

        $manifestBytes = Read-ZipEntryContent -Entry $entries[$script:ManifestFileName] -MaxBytes 256MB
        $signatureBytes = Read-ZipEntryContent -Entry $entries[$script:SignatureFileName] -MaxBytes 1MB

        $sigParams = @{ ManifestBytes = $manifestBytes; SignatureBytes = $signatureBytes }
        if ($ExpectedThumbprint) { $sigParams.ExpectedThumbprint = $ExpectedThumbprint }
        $result.Signature = Test-ManifestSignature @sigParams
        if (-not $result.Signature.Valid) {
            $result.Problems.Add("Podpis manifestu niewazny: $($result.Signature.Error)")
        }

        try {
            # Pomijamy ewentualny BOM, potem parsujemy JSON
            $manifestText = (New-Object System.Text.UTF8Encoding($false)).GetString($manifestBytes).TrimStart([char]0xFEFF)
            $manifest = ConvertFrom-Json -InputObject $manifestText
        }
        catch {
            $result.Problems.Add("Manifest nie jest poprawnym JSON: $($_.Exception.Message)")
            $result.Verdict = 'TAMPERED'
            return (Complete-VerificationResult $result)
        }

        # PS 7 zamienia napisy ISO-8601 z JSON na [DateTime] - przywracamy jednolity format
        $createdUtc = $manifest.createdUtc
        if ($createdUtc -is [DateTime]) { $createdUtc = ConvertTo-IsoUtc $createdUtc }

        $result.Manifest = [ordered]@{
            Tool       = $manifest.tool
            Version    = $manifest.toolVersion
            CaseId     = $manifest.caseId
            Host       = $manifest.host
            CreatedUtc = $createdUtc
            FileCount  = $manifest.fileCount
        }

        # --- 4. Porownanie plikow z manifestem ---
        $listed = @{}
        $manifestFiles = @($manifest.files)
        $i = 0
        foreach ($file in $manifestFiles) {
            $i++
            $path = [string]$file.path
            $listed[$path] = $true
            if ($manifestFiles.Count -gt 50 -and ($i % 25 -eq 0)) {
                Write-Progress -Activity 'Weryfikacja SHA-256' -Status $path -PercentComplete (100 * $i / $manifestFiles.Count)
            }

            $check = [ordered]@{ Path = $path; Status = 'OK'; ExpectedSha256 = [string]$file.sha256; ActualSha256 = $null; Size = $null }
            if (-not $entries.ContainsKey($path)) {
                $check.Status = 'Missing'
                $result.Problems.Add("Brak pliku: $path")
            }
            else {
                $zipEntry = $entries[$path]
                $check.Size = $zipEntry.Length
                $stream = $zipEntry.Open()
                try { $check.ActualSha256 = Get-StreamSha256 -Stream $stream }
                finally { $stream.Dispose() }

                if ($check.ActualSha256 -ne ([string]$file.sha256).ToLowerInvariant() -or $zipEntry.Length -ne [long]$file.size) {
                    $check.Status = 'Modified'
                    $result.Problems.Add("Zmieniony plik: $path")
                }
            }
            $result.Files.Add([pscustomobject]$check)
        }
        Write-Progress -Activity 'Weryfikacja SHA-256' -Completed

        foreach ($name in $entries.Keys) {
            if ($name -eq $script:ManifestFileName -or $name -eq $script:SignatureFileName) { continue }
            if (-not $listed.ContainsKey($name)) {
                $result.Files.Add([pscustomobject][ordered]@{ Path = $name; Status = 'Unexpected'; ExpectedSha256 = $null; ActualSha256 = $null; Size = $entries[$name].Length })
                $result.Problems.Add("Plik spoza manifestu: $name")
            }
        }

        # --- 5. Werdykt ---
        $ok = $result.Signature.Valid -and (-not $structuralProblem) -and ($result.ArchiveHash.Status -ne 'Mismatch')
        foreach ($f in $result.Files) {
            if ($f.Status -ne 'OK') { $ok = $false; break }
        }
        if ($ok) { $result.Verdict = 'VERIFIED' } else { $result.Verdict = 'TAMPERED' }
    }
    catch {
        $result.Verdict = 'ERROR'
        $result.Problems.Add("Blad weryfikacji: $($_.Exception.Message)")
    }
    finally {
        if ($archive) { $archive.Dispose() }
    }

    return (Complete-VerificationResult $result)
}

function Complete-VerificationResult {
    <#
    .SYNOPSIS
        Uzupelnia podsumowanie i kod wyjscia, zamienia listy na tablice.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true, Position = 0)][System.Collections.IDictionary]$Result)

    $Result.Summary.Total = $Result.Files.Count
    foreach ($status in @('Ok', 'Modified', 'Missing', 'Unexpected')) {
        $Result.Summary[$status] = @($Result.Files | Where-Object { $_.Status -eq $status }).Count
    }
    switch ($Result.Verdict) {
        'VERIFIED' { $Result.ExitCode = 0 }
        'TAMPERED' { $Result.ExitCode = 1 }
        default { $Result.ExitCode = 2 }
    }
    # Indeksator + ToArray(): przypisanie przez kropke "@(lista)" zawodzi dla List[object]
    $Result['Files'] = $Result['Files'].ToArray()
    $Result['Problems'] = $Result['Problems'].ToArray()
    return [pscustomobject]$Result
}

function Test-SafeArchiveEntryName {
    <#
    .SYNOPSIS
        Odrzuca nazwy wpisow, ktore przy rozpakowaniu moglyby wyjsc poza katalog docelowy (zip-slip).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)][string]$Name)

    if ($Name.StartsWith('/') -or $Name -match '^[A-Za-z]:' -or $Name.Contains(':')) { return $false }
    foreach ($segment in $Name.Split('/')) {
        if ($segment -eq '..') { return $false }
    }
    return $true
}

function Read-ZipEntryContent {
    <#
    .SYNOPSIS
        Czyta caly wpis archiwum do pamieci (z limitem rozmiaru).
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory = $true)]$Entry,
        [long]$MaxBytes = 64MB
    )

    if ($Entry.Length -gt $MaxBytes) {
        throw "Wpis $($Entry.FullName) jest wiekszy niz dozwolone $MaxBytes B"
    }
    $stream = $Entry.Open()
    $memory = New-Object System.IO.MemoryStream
    try {
        $stream.CopyTo($memory)
        return , $memory.ToArray()
    }
    finally {
        $memory.Dispose()
        $stream.Dispose()
    }
}

function Write-VerificationReport {
    <#
    .SYNOPSIS
        Wypisuje czytelny, kolorowy raport z weryfikacji paczki.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Result,
        [switch]$Detailed
    )

    $line = '=' * 72
    $thin = '-' * 72
    $verdictColor = @{ VERIFIED = 'Green'; TAMPERED = 'Red'; ERROR = 'Magenta' }[$Result.Verdict]

    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host '  EVIDENCE INTEGRITY CHECK' -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ("  Package   : {0}" -f $Result.Package)
    Write-Host ("  SHA-256   : {0}" -f $Result.PackageSha256)
    if ($Result.Manifest) {
        Write-Host ("  Case/Host : {0} / {1}" -f $Result.Manifest.CaseId, $Result.Manifest.Host)
        Write-Host ("  Created   : {0}  ({1} {2})" -f $Result.Manifest.CreatedUtc, $Result.Manifest.Tool, $Result.Manifest.Version)
    }
    Write-Host $thin -ForegroundColor DarkGray

    # Podpis
    if ($Result.Signature) {
        if ($Result.Signature.Valid) {
            Write-Host '  [+] Signature     VALID    ' -ForegroundColor Green -NoNewline
        }
        else {
            Write-Host '  [x] Signature     INVALID  ' -ForegroundColor Red -NoNewline
        }
        Write-Host $Result.Signature.Subject
        Write-Host ("                    thumbprint {0}" -f $Result.Signature.Thumbprint) -ForegroundColor DarkGray
        Write-Host ("                    signed {0}, trust: {1}" -f $Result.Signature.SigningTimeUtc, $Result.Signature.Trust) -ForegroundColor DarkGray
        foreach ($w in $Result.Signature.Warnings) {
            Write-Host "                    [!] $w" -ForegroundColor Yellow
        }
    }
    else {
        Write-Host '  [-] Signature     NOT CHECKED' -ForegroundColor DarkGray
    }

    # Skrot archiwum
    switch ($Result.ArchiveHash.Status) {
        'Match' { Write-Host '  [+] Archive hash  MATCH    (.sha256 sidecar)' -ForegroundColor Green }
        'Mismatch' { Write-Host '  [x] Archive hash  MISMATCH (.sha256 sidecar)' -ForegroundColor Red }
        default { Write-Host '  [-] Archive hash  no .sha256 sidecar next to package' -ForegroundColor DarkGray }
    }

    # Pliki
    $s = $Result.Summary
    $filesColor = 'Green'
    $filesIcon = '[+]'
    if (($s.Modified + $s.Missing + $s.Unexpected) -gt 0) { $filesColor = 'Red'; $filesIcon = '[x]' }
    elseif ($s.Total -eq 0) { $filesColor = 'DarkGray'; $filesIcon = '[-]' }   # nic nie sprawdzono (blad wejscia)
    Write-Host ("  {0} Files         {1}/{2} OK" -f $filesIcon, $s.Ok, $s.Total) -ForegroundColor $filesColor -NoNewline
    Write-Host ("   modified {0}, missing {1}, unexpected {2}" -f $s.Modified, $s.Missing, $s.Unexpected)

    if ($Result.Problems.Count -gt 0) {
        Write-Host $thin -ForegroundColor DarkGray
        Write-Host '  Problems:' -ForegroundColor Yellow
        foreach ($p in ($Result.Problems | Select-Object -First 50)) {
            Write-Host "    - $p" -ForegroundColor Yellow
        }
        if ($Result.Problems.Count -gt 50) {
            Write-Host "    ... and $($Result.Problems.Count - 50) more" -ForegroundColor Yellow
        }
    }

    if ($Detailed) {
        Write-Host $thin -ForegroundColor DarkGray
        foreach ($f in $Result.Files) {
            $c = 'Gray'
            if ($f.Status -ne 'OK') { $c = 'Red' }
            Write-Host ("    {0,-11} {1}" -f $f.Status.ToUpperInvariant(), $f.Path) -ForegroundColor $c
        }
    }

    Write-Host $line -ForegroundColor DarkCyan
    Write-Host '  VERDICT: ' -NoNewline
    Write-Host (" {0} " -f $Result.Verdict) -ForegroundColor Black -BackgroundColor $verdictColor
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ''
}
