function Copy-RawEvidence {
    <#
    .SYNOPSIS
        Kopiuje surowy plik dowodowy do katalogu raw\ bez modyfikowania oryginalu.
    .DESCRIPTION
        Plik zrodlowy jest otwierany tylko do odczytu z FileShare.ReadWrite|Delete, dzieki czemu
        mozna skopiowac takze pliki trzymane otwarte przez inne procesy (np. baza History
        otwartej przegladarki). Kopia dostaje oryginalne znaczniki czasu modyfikacji/utworzenia.
    .PARAMETER SourcePath
        Sciezka pliku zrodlowego.
    .PARAMETER DestinationPath
        Pelna sciezka pliku docelowego (katalogi sa tworzone automatycznie).
    .OUTPUTS
        PSCustomObject z informacja o kopii lub $null, jesli kopiowanie sie nie udalo
        (wtedy emitowane jest ostrzezenie, ktore Invoke-TriageStep zamieni na status Partial).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    $destDir = Split-Path -Parent $DestinationPath
    if (-not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }

    $source = $null
    $target = $null
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $source = New-Object System.IO.FileStream($SourcePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $target = New-Object System.IO.FileStream($DestinationPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $source.CopyTo($target, 1MB)
    }
    catch {
        Write-Warning "Nie mozna skopiowac '$SourcePath': $($_.Exception.Message)"
        return $null
    }
    finally {
        if ($target) { $target.Dispose() }
        if ($source) { $source.Dispose() }
    }

    $info = Get-Item -LiteralPath $SourcePath -Force
    try {
        [System.IO.File]::SetCreationTimeUtc($DestinationPath, $info.CreationTimeUtc)
        [System.IO.File]::SetLastWriteTimeUtc($DestinationPath, $info.LastWriteTimeUtc)
    }
    catch {
        Write-Verbose "Nie mozna ustawic znacznikow czasu kopii: $($_.Exception.Message)"
    }

    [pscustomobject]@{
        SourcePath       = $SourcePath
        CopyPath         = $DestinationPath
        SizeBytes        = $info.Length
        CreatedUtc       = ConvertTo-IsoUtc $info.CreationTimeUtc
        ModifiedUtc      = ConvertTo-IsoUtc $info.LastWriteTimeUtc
    }
}
