# Nazwy narzedzi czesto uzywanych przez atakujacych (podbijaja ocene ryzyka wpisu Prefetch)
$script:KnownAttackTools = @(
    'MIMIKATZ.EXE', 'PSEXEC.EXE', 'PSEXESVC.EXE', 'PROCDUMP.EXE', 'PROCDUMP64.EXE', 'RCLONE.EXE',
    'ADFIND.EXE', 'SHARPHOUND.EXE', 'RUBEUS.EXE', 'LAZAGNE.EXE', 'NETSCAN.EXE', 'ANYDESK.EXE',
    'NGROK.EXE', 'PLINK.EXE', 'WCE.EXE', 'NC.EXE', 'NC64.EXE', 'CHISEL.EXE', 'COBALTSTRIKE.EXE'
)

function ConvertFrom-PrefetchBuffer {
    <#
    .SYNOPSIS
        Parsuje zawartosc pliku Prefetch (.pf) - skompresowana (MAM) lub nie (SCCA).
    .DESCRIPTION
        Dekompresja MAM wymaga Windows 8+ (ntdll!RtlDecompressBufferEx). Sam parser SCCA dziala wszedzie.
    .PARAMETER Bytes
        Zawartosc pliku .pf.
    .PARAMETER FileName
        Nazwa pliku (informacyjnie).
    .EXAMPLE
        ConvertFrom-PrefetchBuffer -Bytes ([IO.File]::ReadAllBytes('C:\Windows\Prefetch\CMD.EXE-0BD30981.pf'))
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][byte[]]$Bytes,
        [string]$FileName = ''
    )

    Import-TriageNativeType -Name PrefetchNative

    $compressed = [ForensicTriage.Native.PrefetchDecompressor]::IsCompressed($Bytes)
    $raw = $Bytes
    if ($compressed) {
        if (-not (Test-TriageIsWindows)) {
            throw 'Dekompresja Prefetch (MAM) wymaga systemu Windows.'
        }
        $raw = [ForensicTriage.Native.PrefetchDecompressor]::Decompress($Bytes)
    }

    $info = [ForensicTriage.Native.PrefetchParser]::Parse($raw)

    # Pelna sciezka programu: wpis z listy plikow konczacy sie na "\<nazwa exe>"
    $exePath = $null
    if ($info.ExecutableName) {
        $suffix = '\' + $info.ExecutableName
        $exePath = $info.FileNames | Where-Object { $_.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
    }

    $runTimes = @($info.LastRunTimesUtc | ForEach-Object { ConvertTo-IsoUtc $_ })
    $lastRun = $null
    if ($runTimes.Count -gt 0) { $lastRun = ($runTimes | Sort-Object -Descending | Select-Object -First 1) }

    # Ocena: lokalizacja programu + znane narzedzia ofensywne
    $baseScore = 0
    $baseReasons = @()
    if ($script:KnownAttackTools -contains ([string]$info.ExecutableName).ToUpperInvariant()) {
        $baseScore = 50
        $baseReasons = @("Nazwa znanego narzedzia ofensywnego/zdalnego dostepu ($($info.ExecutableName))")
    }
    $risk = Measure-SuspiciousCommand -CommandLine $exePath -BaseScore $baseScore -BaseReasons $baseReasons

    [pscustomobject][ordered]@{
        FileName        = $FileName
        ExecutableName  = $info.ExecutableName
        ExecutablePath  = $exePath
        PrefetchHash    = $info.PrefetchHash
        FormatVersion   = $info.FormatVariant
        Compressed      = $compressed
        RunCount        = $info.RunCount
        LastRunUtc      = $lastRun
        LastRunTimesUtc = $runTimes
        Volumes         = @($info.Volumes | ForEach-Object {
                [pscustomobject][ordered]@{
                    DevicePath      = $_.DevicePath
                    SerialNumber    = $_.SerialNumber
                    CreationTimeUtc = ConvertTo-IsoUtc $_.CreationTimeUtc
                }
            })
        ReferencedFileCount = $info.FileNames.Length
        ReferencedFiles = @($info.FileNames)
        RiskScore       = $risk.Score
        RiskLevel       = $risk.Level
        RiskReasons     = $risk.Reasons
    }
}

function Get-PrefetchArtifact {
    <#
    .SYNOPSIS
        Parsuje wszystkie pliki Prefetch (*.pf): program, liczba uruchomien, 8 ostatnich czasow uruchomienia.
    .DESCRIPTION
        Kazdy plik jest przetwarzany osobno - uszkodzony plik daje ostrzezenie (status Partial),
        a nie przerwanie calego kroku. Kopie surowe trafiaja do raw\Prefetch.
        Uwaga: Prefetch moze byc wylaczony (np. na serwerach lub dyskach SSD w starszych systemach).
    .PARAMETER Path
        Katalog z plikami .pf (domyslnie C:\Windows\Prefetch).
    .PARAMETER RawEvidencePath
        Katalog na kopie surowych plikow.
    #>
    [CmdletBinding()]
    param(
        [string]$Path = (Join-Path $env:SystemRoot 'Prefetch'),
        [string]$RawEvidencePath
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warning "Katalog Prefetch nie istnieje: $Path"
        return
    }

    try {
        $files = @(Get-ChildItem -LiteralPath $Path -Filter '*.pf' -File -Force -ErrorAction Stop)
    }
    catch {
        # PS 5.1 rzuca tu "Access denied", a PS 7 zwraca pusta liste - obie sytuacje traktujemy tak samo
        if (-not (Test-TriageIsAdministrator)) {
            Write-Warning "Brak dostepu do plikow .pf w $Path - uruchom narzedzie jako administrator."
            return
        }
        throw "Brak dostepu do ${Path}: $($_.Exception.Message)"
    }

    if ($files.Count -eq 0) {
        # Bez uprawnien administratora katalog wyglada na pusty (ACL ukrywa zawartosc)
        if (-not (Test-TriageIsAdministrator)) {
            Write-Warning "Brak dostepu do plikow .pf w $Path - uruchom narzedzie jako administrator."
        }
        else {
            Write-Warning 'Brak plikow .pf - Prefetch moze byc wylaczony (EnablePrefetcher = 0).'
        }
        return
    }

    $failed = 0
    $index = 0
    foreach ($file in $files) {
        $index++
        if ($index % 20 -eq 0) {
            Write-Progress -Activity 'Prefetch' -Status $file.Name -PercentComplete (100 * $index / $files.Count)
        }
        try {
            $bytes = Read-AllBytesShared -Path $file.FullName
            $record = ConvertFrom-PrefetchBuffer -Bytes $bytes -FileName $file.Name
            $record | Add-Member -NotePropertyName 'FileCreatedUtc' -NotePropertyValue (ConvertTo-IsoUtc $file.CreationTimeUtc)
            $record | Add-Member -NotePropertyName 'FileModifiedUtc' -NotePropertyValue (ConvertTo-IsoUtc $file.LastWriteTimeUtc)
            $record

            if ($RawEvidencePath) {
                [void](Copy-RawEvidence -SourcePath $file.FullName -DestinationPath (Join-Path (Join-Path $RawEvidencePath 'Prefetch') $file.Name))
            }
        }
        catch {
            $failed++
            Write-Verbose "Prefetch $($file.Name): $($_.Exception.Message)"
        }
    }
    Write-Progress -Activity 'Prefetch' -Completed

    if ($failed -gt 0) {
        Write-Warning "Nie udalo sie sparsowac $failed z $($files.Count) plikow Prefetch."
    }
}

function Read-AllBytesShared {
    <#
    .SYNOPSIS
        Czyta caly plik, pozwalajac innym procesom jednoczesnie go zapisywac (FileShare.ReadWrite).
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory = $true)][string]$Path)

    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try {
        $buffer = New-Object byte[] $stream.Length
        $offset = 0
        while ($offset -lt $buffer.Length) {
            $read = $stream.Read($buffer, $offset, $buffer.Length - $offset)
            if ($read -le 0) { break }
            $offset += $read
        }
        return , $buffer
    }
    finally {
        $stream.Dispose()
    }
}
