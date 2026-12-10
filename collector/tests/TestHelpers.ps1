<#
    Funkcje pomocnicze dla testow Pester (dolaczane przez dot-source w BeforeAll).
#>

$script:ModuleManifest = Join-Path $PSScriptRoot '../ForensicTriage/ForensicTriage.psd1'
$script:FixturesDir = Join-Path $PSScriptRoot 'fixtures'

function New-TestSigningCertificate {
    <#
    .SYNOPSIS
        Tworzy tymczasowy certyfikat Code Signing w pamieci (bez magazynu - dziala tez na Linuksie).
    #>
    param([string]$Subject = 'CN=ForensicTriage Test')

    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
        $Subject, $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

    $eku = New-Object System.Security.Cryptography.OidCollection
    [void]$eku.Add((New-Object System.Security.Cryptography.Oid('1.3.6.1.5.5.7.3.3')))
    $request.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($eku, $false)))

    $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(1))
    # Eksport/import przez PFX daje certyfikat z kluczem, ktory przyjmuje SignedCms na kazdej platformie
    $pfx = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'test')
    return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        $pfx, 'test', [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
}

function New-TestEvidenceDirectory {
    <#
    .SYNOPSIS
        Tworzy maly katalog dowodowy z kilkoma plikami.
    #>
    param([Parameter(Mandatory = $true)][string]$Path)

    New-Item -ItemType Directory -Path (Join-Path $Path 'artifacts') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $Path 'raw/Prefetch') -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $Path 'case.json'), '{"caseId":"TEST-01"}')
    [System.IO.File]::WriteAllText((Join-Path $Path 'artifacts/usb_devices.json'), '[{"Vendor":"SanDisk"}]')
    [System.IO.File]::WriteAllBytes((Join-Path $Path 'raw/Prefetch/CMD.EXE-0BD30981.pf'), [byte[]](1..200))
    return $Path
}

function Edit-ZipEntry {
    <#
    .SYNOPSIS
        Podmienia, dodaje albo usuwa wpis w archiwum ZIP (symulacja manipulacji dowodem).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$EntryName,
        [AllowNull()][byte[]]$Content
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        $existing = $zip.GetEntry($EntryName)
        if ($existing) { $existing.Delete() }
        if ($null -ne $Content) {
            $entry = $zip.CreateEntry($EntryName)
            $stream = $entry.Open()
            try { $stream.Write($Content, 0, $Content.Length) } finally { $stream.Dispose() }
        }
    }
    finally {
        $zip.Dispose()
    }
}

function New-SyntheticPrefetchBuffer {
    <#
    .SYNOPSIS
        Buduje nieskompresowany plik Prefetch (SCCA) w wersji 30 lub 17 z podanymi wartosciami.
    .PARAMETER Variant
        1 = licznik uruchomien na 0xD0 (sekcja 224 B), 2 = licznik na 0xC8 (sekcja 216 B).
    #>
    param(
        [int]$Version = 30,
        [int]$Variant = 1,
        [string]$ExecutableName = 'EVIL.EXE',
        [int]$RunCount = 3,
        [DateTime[]]$RunTimes = @(),
        [string[]]$FileNames = @('\VOLUME{01d0000000000000-12345678}\WINDOWS\SYSTEM32\NTDLL.DLL', '\VOLUME{01d0000000000000-12345678}\USERS\PUBLIC\EVIL.EXE'),
        [string]$VolumePath = '\VOLUME{01d0000000000000-12345678}',
        [uint32]$VolumeSerial = 0x12345678,
        [DateTime]$VolumeCreated = [DateTime]::new(2025, 1, 2, 3, 4, 5, [DateTimeKind]::Utc)
    )

    $data = New-Object byte[] 4096
    $put32 = { param([int]$off, [long]$val) [Array]::Copy([BitConverter]::GetBytes([uint32]($val -band 0xFFFFFFFF)), 0, $data, $off, 4) }
    $put64 = { param([int]$off, [long]$val) [Array]::Copy([BitConverter]::GetBytes([long]$val), 0, $data, $off, 8) }

    & $put32 0 $Version
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes('SCCA'), 0, $data, 4, 4)
    & $put32 8 0x11
    $nameBytes = [Text.Encoding]::Unicode.GetBytes($ExecutableName)
    [Array]::Copy($nameBytes, 0, $data, 16, [Math]::Min($nameBytes.Length, 58))
    & $put32 76 0x0BD30981

    # Sekcje danych
    $stringsOffset = 512
    $stringsBytes = [Text.Encoding]::Unicode.GetBytes((($FileNames | ForEach-Object { $_ + [char]0 }) -join ''))
    [Array]::Copy($stringsBytes, 0, $data, $stringsOffset, $stringsBytes.Length)

    $volumesOffset = 2048
    $entrySize = 96
    if ($Version -eq 17) { $entrySize = 40 }
    $pathBytes = [Text.Encoding]::Unicode.GetBytes($VolumePath)
    & $put32 ($volumesOffset + 0) $entrySize            # sciezka zaraz za wpisem
    & $put32 ($volumesOffset + 4) $VolumePath.Length
    & $put64 ($volumesOffset + 8) $VolumeCreated.ToFileTimeUtc()
    & $put32 ($volumesOffset + 16) $VolumeSerial
    [Array]::Copy($pathBytes, 0, $data, $volumesOffset + $entrySize, $pathBytes.Length)

    $fileInfoSize = 224
    if ($Version -ge 30 -and $Variant -eq 2) { $fileInfoSize = 216 }
    if ($Version -eq 17) { $fileInfoSize = 68 }

    & $put32 84 (84 + $fileInfoSize)      # tablica metryk zaraz za sekcja informacji
    & $put32 88 0
    & $put32 100 $stringsOffset
    & $put32 104 $stringsBytes.Length
    & $put32 108 $volumesOffset
    & $put32 112 1
    & $put32 116 ($entrySize + $pathBytes.Length + 2)

    if ($Version -eq 17) {
        if ($RunTimes.Count -gt 0) { & $put64 0x78 $RunTimes[0].ToFileTimeUtc() }
        & $put32 0x90 $RunCount
    }
    else {
        for ($i = 0; $i -lt [Math]::Min(8, $RunTimes.Count); $i++) {
            & $put64 (0x80 + 8 * $i) $RunTimes[$i].ToFileTimeUtc()
        }
        if ($Variant -eq 2) { & $put32 0xC8 $RunCount } else { & $put32 0xD0 $RunCount }
    }

    & $put32 12 $data.Length
    return , $data
}
