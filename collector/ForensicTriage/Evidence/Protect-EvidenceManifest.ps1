function Initialize-CmsSupport {
    <#
    .SYNOPSIS
        Laduje klasy CMS/PKCS#7 (SignedCms). W PS 5.1 sa w System.Security, w PS 7 w System.Security.Cryptography.Pkcs.
    #>
    [CmdletBinding()]
    param()

    if ('System.Security.Cryptography.Pkcs.SignedCms' -as [type]) { return }
    foreach ($assembly in @('System.Security.Cryptography.Pkcs', 'System.Security')) {
        try {
            Add-Type -AssemblyName $assembly -ErrorAction Stop
            if ('System.Security.Cryptography.Pkcs.SignedCms' -as [type]) { return }
        }
        catch {
            Write-Verbose "Brak zestawu $assembly"
        }
    }
    throw 'Klasa SignedCms (CMS/PKCS#7) jest niedostepna w tym srodowisku .NET.'
}

function Protect-EvidenceManifest {
    <#
    .SYNOPSIS
        Podpisuje manifest cyfrowo: tworzy odlaczony (detached) podpis CMS/PKCS#7 w pliku manifest.json.p7s.
    .DESCRIPTION
        Podpis obejmuje dokladne bajty pliku manifest.json (SHA-256, RSA). Do podpisu dolaczany jest
        certyfikat podpisujacego oraz atrybut czasu podpisu, wiec weryfikacja nie wymaga dostepu
        do magazynu certyfikatow i dziala tez na Linuksie.
    .PARAMETER ManifestPath
        Sciezka do manifest.json.
    .PARAMETER Certificate
        Certyfikat z kluczem prywatnym (np. z Get-TriageSigningCertificate).
    .OUTPUTS
        Sciezka utworzonego pliku .p7s.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$ManifestPath,

        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    if (-not $Certificate.HasPrivateKey) {
        throw "Certyfikat $($Certificate.Thumbprint) nie ma klucza prywatnego - nie mozna podpisac manifestu."
    }

    Initialize-CmsSupport

    $content = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ManifestPath).ProviderPath)
    $contentInfo = New-Object System.Security.Cryptography.Pkcs.ContentInfo(, $content)
    # $true = podpis odlaczony (tresc manifestu nie jest kopiowana do .p7s)
    $signedCms = New-Object System.Security.Cryptography.Pkcs.SignedCms($contentInfo, $true)

    $signer = New-Object System.Security.Cryptography.Pkcs.CmsSigner($Certificate)
    $signer.DigestAlgorithm = New-Object System.Security.Cryptography.Oid('2.16.840.1.101.3.4.2.1') # SHA-256
    $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    [void]$signer.SignedAttributes.Add((New-Object System.Security.Cryptography.Pkcs.Pkcs9SigningTime([DateTime]::UtcNow)))

    # $true = tryb cichy (bez okienek z prosba o PIN/zgode)
    $signedCms.ComputeSignature($signer, $true)

    $signaturePath = "$((Resolve-Path -LiteralPath $ManifestPath).ProviderPath).p7s"
    [System.IO.File]::WriteAllBytes($signaturePath, $signedCms.Encode())
    return $signaturePath
}

function Test-ManifestSignature {
    <#
    .SYNOPSIS
        Weryfikuje odlaczony podpis CMS dla podanych bajtow manifestu.
    .PARAMETER ManifestBytes
        Dokladne bajty manifest.json.
    .PARAMETER SignatureBytes
        Zawartosc manifest.json.p7s.
    .PARAMETER ExpectedThumbprint
        Opcjonalny odcisk certyfikatu, ktorym paczka MUSI byc podpisana (przypiecie certyfikatu).
    .OUTPUTS
        PSCustomObject: Valid, Error, Warnings, Subject, Thumbprint, SigningTimeUtc, NotBefore, NotAfter.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][byte[]]$ManifestBytes,
        [Parameter(Mandatory = $true)][byte[]]$SignatureBytes,
        [string]$ExpectedThumbprint
    )

    $result = [ordered]@{
        Valid          = $false
        Error          = $null
        Warnings       = New-Object System.Collections.Generic.List[string]
        Subject        = $null
        Thumbprint     = $null
        SigningTimeUtc = $null
        NotBefore      = $null
        NotAfter       = $null
        Trust          = 'SelfSigned (chain not validated)'
    }

    try {
        Initialize-CmsSupport
        $contentInfo = New-Object System.Security.Cryptography.Pkcs.ContentInfo(, $ManifestBytes)
        $signedCms = New-Object System.Security.Cryptography.Pkcs.SignedCms($contentInfo, $true)
        $signedCms.Decode($SignatureBytes)

        if ($signedCms.SignerInfos.Count -ne 1) {
            throw "Oczekiwano dokladnie jednego podpisujacego, jest $($signedCms.SignerInfos.Count)."
        }
        $signerInfo = $signedCms.SignerInfos[0]
        $cert = $signerInfo.Certificate
        if (-not $cert) { throw 'Podpis nie zawiera certyfikatu podpisujacego.' }

        $result.Subject = $cert.Subject
        $result.Thumbprint = $cert.Thumbprint
        $result.NotBefore = ConvertTo-IsoUtc $cert.NotBefore.ToUniversalTime()
        $result.NotAfter = ConvertTo-IsoUtc $cert.NotAfter.ToUniversalTime()

        # Czas podpisu (atrybut podpisany, OID 1.2.840.113549.1.9.5)
        $signingTime = $null
        foreach ($attr in $signerInfo.SignedAttributes) {
            if ($attr.Oid.Value -eq '1.2.840.113549.1.9.5' -and $attr.Values.Count -gt 0) {
                $value = $attr.Values[0]
                if ($value -isnot [System.Security.Cryptography.Pkcs.Pkcs9SigningTime]) {
                    $converted = New-Object System.Security.Cryptography.Pkcs.Pkcs9SigningTime
                    $converted.CopyFrom($value)
                    $value = $converted
                }
                $signingTime = $value.SigningTime.ToUniversalTime()
                $result.SigningTimeUtc = ConvertTo-IsoUtc $signingTime
            }
        }

        # $true = sprawdz tylko podpis kryptograficzny (certyfikat self-signed nie ma zaufanego lancucha)
        $signedCms.CheckSignature($true)
        $result.Valid = $true

        if ($signingTime -and ($signingTime -lt $cert.NotBefore.ToUniversalTime() -or $signingTime -gt $cert.NotAfter.ToUniversalTime())) {
            $result.Warnings.Add('Czas podpisu jest poza okresem waznosci certyfikatu.')
        }
        if (-not (Test-CertificateHasCodeSigning -Certificate $cert)) {
            $result.Warnings.Add('Certyfikat podpisujacy nie ma rozszerzenia Code Signing.')
        }
        if ($ExpectedThumbprint -and ($cert.Thumbprint -ne $ExpectedThumbprint.ToUpperInvariant())) {
            $result.Valid = $false
            $result.Error = "Paczka podpisana innym certyfikatem ($($cert.Thumbprint)) niz oczekiwany ($($ExpectedThumbprint.ToUpperInvariant()))."
        }
        if ($ExpectedThumbprint -and $result.Valid) {
            $result.Trust = 'Pinned thumbprint matched'
        }
    }
    catch {
        $result.Valid = $false
        $result.Error = $_.Exception.Message
    }

    $result['Warnings'] = $result['Warnings'].ToArray()
    return [pscustomobject]$result
}
