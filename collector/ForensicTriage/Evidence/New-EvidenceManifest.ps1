$script:ManifestFileName  = 'manifest.json'
$script:SignatureFileName = 'manifest.json.p7s'

function Get-StreamSha256 {
    <#
    .SYNOPSIS
        Liczy SHA-256 ze strumienia (bez wczytywania calego pliku do pamieci). Zwraca hex malymi literami.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [System.IO.Stream]$Stream
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Stream)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-FileSha256 {
    <#
    .SYNOPSIS
        Liczy SHA-256 pliku (otwartego tylko do odczytu).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        return Get-StreamSha256 -Stream $stream
    }
    finally {
        $stream.Dispose()
    }
}

function Get-EvidenceRelativePath {
    <#
    .SYNOPSIS
        Zwraca sciezke wzgledna z separatorem '/' (tak jak w archiwum ZIP).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$FullName
    )
    $relative = $FullName.Substring($Root.Length).TrimStart('\', '/')
    return $relative.Replace('\', '/')
}

function New-EvidenceManifest {
    <#
    .SYNOPSIS
        Tworzy manifest.json z rozmiarem i skrotem SHA-256 kazdego pliku w katalogu dowodowym.
    .DESCRIPTION
        Sciezki sa wzgledne, z separatorem '/', posortowane porzadkiem porzadkowym (ordinal),
        dzieki czemu manifest jest deterministyczny. Plik manifestu i jego podpis sa pomijane.
    .PARAMETER Path
        Katalog roboczy paczki dowodowej.
    .PARAMETER CaseId
        Identyfikator sprawy zapisywany w manifescie.
    .PARAMETER HostName
        Nazwa badanego hosta.
    .OUTPUTS
        PSCustomObject manifestu (zapisany rowniez do <Path>\manifest.json).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
        [string]$Path,

        [string]$CaseId = '',

        [string]$HostName = ''
    )

    $root = (Resolve-Path -LiteralPath $Path).ProviderPath.TrimEnd('\', '/')
    $excluded = @($script:ManifestFileName, $script:SignatureFileName)

    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)
    $entries = New-Object System.Collections.Generic.List[object]
    [long]$totalBytes = 0
    $index = 0

    foreach ($file in $files) {
        $index++
        $relative = Get-EvidenceRelativePath -Root $root -FullName $file.FullName
        if ($excluded -contains $relative) { continue }

        if ($files.Count -gt 50 -and ($index % 25 -eq 0)) {
            Write-Progress -Activity 'Manifest SHA-256' -Status $relative -PercentComplete (100 * $index / $files.Count)
        }

        $entries.Add([pscustomobject][ordered]@{
                path   = $relative
                size   = $file.Length
                sha256 = Get-FileSha256 -Path $file.FullName
            })
        $totalBytes += $file.Length
    }
    Write-Progress -Activity 'Manifest SHA-256' -Completed

    # Sortowanie porzadkowe (ordinal) w miejscu - niezalezne od ustawien regionalnych systemu.
    # Uwaga: [Array]::Sort(klucze, elementy) w PowerShellu sortuje kopie tablicy elementow, wiec nie dziala.
    $entries.Sort([System.Comparison[object]] { param($a, $b) [string]::CompareOrdinal($a.path, $b.path) })
    $sorted = $entries.ToArray()

    $manifest = [pscustomobject][ordered]@{
        tool          = $script:ToolName
        toolVersion   = $script:ToolVersion
        createdUtc    = ConvertTo-IsoUtc ([DateTime]::UtcNow)
        caseId        = $CaseId
        host          = $HostName
        hashAlgorithm = 'SHA256'
        fileCount     = $sorted.Count
        totalBytes    = $totalBytes
        files         = @($sorted)
    }

    $json = ConvertTo-Json -InputObject $manifest -Depth 5
    $manifestPath = Join-Path $root $script:ManifestFileName
    if ($PSCmdlet.ShouldProcess($manifestPath, 'Zapis manifestu SHA-256')) {
        [System.IO.File]::WriteAllText($manifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    }

    return $manifest
}
