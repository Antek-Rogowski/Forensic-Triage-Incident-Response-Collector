function Initialize-ZipSupport {
    <#
    .SYNOPSIS
        Laduje klasy System.IO.Compression (w PS 5.1 nie sa ladowane domyslnie).
    #>
    [CmdletBinding()]
    param()
    if ('System.IO.Compression.ZipArchive' -as [type]) { return }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
}

function New-EvidencePackage {
    <#
    .SYNOPSIS
        Tworzy paczke dowodowa: manifest SHA-256, podpis CMS i archiwum ZIP z plikiem <zip>.sha256 obok.
    .DESCRIPTION
        Kolejnosc:
          1. eksport certyfikatu podpisujacego (signer.cer) do katalogu dowodowego,
          2. manifest.json z SHA-256 kazdego pliku,
          3. podpis manifest.json.p7s,
          4. archiwum ZIP (nazwy wpisow z '/', manifest i podpis na poczatku),
          5. plik <zip>.sha256 w formacie zgodnym z 'sha256sum -c' (lancuch dowodowy calej paczki).
    .PARAMETER SourcePath
        Katalog roboczy z zebranymi danymi.
    .PARAMETER DestinationPath
        Sciezka tworzonego pliku .zip (nie moze istniec).
    .PARAMETER Certificate
        Certyfikat z kluczem prywatnym do podpisu manifestu.
    .PARAMETER CaseId
        Identyfikator sprawy.
    .PARAMETER HostName
        Nazwa badanego hosta.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,

        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [string]$CaseId = '',

        [string]$HostName = ''
    )

    Initialize-ZipSupport

    $root = (Resolve-Path -LiteralPath $SourcePath).ProviderPath.TrimEnd('\', '/')
    $DestinationPath = [System.IO.Path]::GetFullPath($DestinationPath)
    if (Test-Path -LiteralPath $DestinationPath) {
        throw "Plik docelowy juz istnieje: $DestinationPath"
    }
    if ($DestinationPath.StartsWith($root + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Archiwum nie moze powstac wewnatrz katalogu, ktory jest pakowany.'
    }
    if (-not $PSCmdlet.ShouldProcess($DestinationPath, 'Utworzenie podpisanej paczki dowodowej')) {
        return
    }

    # 1. Certyfikat publiczny (bez klucza prywatnego) - pomocniczo dla analityka
    $cerBytes = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    [System.IO.File]::WriteAllBytes((Join-Path $root 'signer.cer'), $cerBytes)

    # 2-3. Manifest i podpis
    $manifest = New-EvidenceManifest -Path $root -CaseId $CaseId -HostName $HostName
    $manifestPath = Join-Path $root $script:ManifestFileName
    [void](Protect-EvidenceManifest -ManifestPath $manifestPath -Certificate $Certificate)

    # 4. ZIP - wpisy tworzone recznie, zeby nazwy zawsze mialy separator '/'
    #    (ZipFile.CreateFromDirectory w starszym .NET Framework zapisuje '\')
    $ordered = New-Object System.Collections.Generic.List[string]
    $ordered.Add($script:ManifestFileName)
    $ordered.Add($script:SignatureFileName)
    foreach ($entry in $manifest.files) { $ordered.Add($entry.path) }

    $destDir = Split-Path -Parent $DestinationPath
    if (-not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }

    $zipStream = $null
    $archive = $null
    try {
        $zipStream = New-Object System.IO.FileStream($DestinationPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $archive = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create, $false)

        foreach ($relative in $ordered) {
            $fullPath = Join-Path $root $relative
            $zipEntry = $archive.CreateEntry($relative, [System.IO.Compression.CompressionLevel]::Optimal)
            $zipEntry.LastWriteTime = New-Object System.DateTimeOffset((Get-Item -LiteralPath $fullPath -Force).LastWriteTime)

            $entryStream = $zipEntry.Open()
            $fileStream = [System.IO.File]::OpenRead($fullPath)
            try {
                $fileStream.CopyTo($entryStream, 1MB)
            }
            finally {
                $fileStream.Dispose()
                $entryStream.Dispose()
            }
        }
    }
    catch {
        if ($archive) { $archive.Dispose(); $archive = $null }
        if ($zipStream) { $zipStream.Dispose(); $zipStream = $null }
        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
        throw
    }
    finally {
        if ($archive) { $archive.Dispose() }
        if ($zipStream) { $zipStream.Dispose() }
    }

    # 5. Skrot calego archiwum
    $zipHash = Get-FileSha256 -Path $DestinationPath
    $zipName = Split-Path -Leaf $DestinationPath
    [System.IO.File]::WriteAllText("$DestinationPath.sha256", "$zipHash  $zipName`n", (New-Object System.Text.UTF8Encoding($false)))

    [pscustomobject]@{
        PackagePath      = $DestinationPath
        Sha256           = $zipHash
        SizeBytes        = (Get-Item -LiteralPath $DestinationPath).Length
        FileCount        = $manifest.fileCount
        SignerSubject    = $Certificate.Subject
        SignerThumbprint = $Certificate.Thumbprint
    }
}
