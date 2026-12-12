$script:CodeSigningOid = '1.3.6.1.5.5.7.3.3'
$script:DefaultCertSubject = 'CN=ForensicTriage Evidence Signing'

function New-TriageCertificate {
    <#
    .SYNOPSIS
        Tworzy certyfikat self-signed do podpisywania manifestow w Cert:\CurrentUser\My.
    .DESCRIPTION
        Certyfikat ma rozszerzenie Code Signing (EKU) i klucz RSA 3072. Uzywamy dostawcy CSP
        "Microsoft Enhanced RSA and AES Cryptographic Provider", bo z takim kluczem SignedCms
        dziala zarowno w Windows PowerShell 5.1 (.NET Framework), jak i w PowerShell 7.
        Klucz prywatny jest nieeksportowalny (nie da sie go latwo wyniesc z maszyny badacza).
    .PARAMETER Subject
        Nazwa podmiotu certyfikatu.
    .PARAMETER ValidYears
        Okres waznosci w latach.
    .EXAMPLE
        New-TriageCertificate
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [ValidatePattern('^CN=')]
        [string]$Subject = $script:DefaultCertSubject,

        [ValidateRange(1, 10)]
        [int]$ValidYears = 2
    )

    if (-not (Test-TriageIsWindows)) {
        throw 'New-TriageCertificate wymaga Windows (magazyn Cert:\CurrentUser\My).'
    }

    if ($PSCmdlet.ShouldProcess('Cert:\CurrentUser\My', "Utworzenie certyfikatu $Subject")) {
        $params = @{
            Subject           = $Subject
            Type              = 'CodeSigningCert'
            CertStoreLocation = 'Cert:\CurrentUser\My'
            KeyAlgorithm      = 'RSA'
            KeyLength         = 3072
            HashAlgorithm     = 'SHA256'
            KeySpec           = 'Signature'
            KeyExportPolicy   = 'NonExportable'
            Provider          = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
            NotAfter          = (Get-Date).AddYears($ValidYears)
            FriendlyName      = 'ForensicTriage evidence manifest signing'
        }
        $cert = New-SelfSignedCertificate @params
        Write-TriageLog -Level Success -Message ("Utworzono certyfikat {0}, odcisk {1}, wazny do {2:yyyy-MM-dd}" -f $cert.Subject, $cert.Thumbprint, $cert.NotAfter)
        return $cert
    }
}

function Get-TriageSigningCertificate {
    <#
    .SYNOPSIS
        Wyszukuje certyfikat do podpisu manifestu w Cert:\CurrentUser\My.
    .DESCRIPTION
        Bez parametru -Thumbprint wybiera najnowszy wazny certyfikat z kluczem prywatnym,
        rozszerzeniem Code Signing i podmiotem zaczynajacym sie od 'CN=ForensicTriage'.
    .PARAMETER Thumbprint
        Odcisk konkretnego certyfikatu.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [ValidatePattern('^[0-9A-Fa-f]{40}$')]
        [string]$Thumbprint
    )

    if (-not (Test-TriageIsWindows)) {
        throw 'Magazyn Cert:\CurrentUser\My jest dostepny tylko na Windows. Przekaz certyfikat parametrem -Certificate.'
    }

    $now = Get-Date
    $candidates = Get-ChildItem -Path 'Cert:\CurrentUser\My' | Where-Object {
        $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now
    }

    if ($Thumbprint) {
        $cert = $candidates | Where-Object { $_.Thumbprint -eq $Thumbprint.ToUpperInvariant() } | Select-Object -First 1
        if (-not $cert) {
            throw "Nie znaleziono waznego certyfikatu z kluczem prywatnym o odcisku $Thumbprint w Cert:\CurrentUser\My."
        }
        return $cert
    }

    $cert = $candidates |
        Where-Object { $_.Subject -like 'CN=ForensicTriage*' -and (Test-CertificateHasCodeSigning -Certificate $_) } |
        Sort-Object NotBefore -Descending |
        Select-Object -First 1

    if (-not $cert) {
        throw "Brak certyfikatu do podpisu w Cert:\CurrentUser\My. Utworz go poleceniem: .\Invoke-ForensicTriage.ps1 -Mode NewCert"
    }
    return $cert
}

function Test-CertificateHasCodeSigning {
    <#
    .SYNOPSIS
        Sprawdza, czy certyfikat ma rozszerzenie Enhanced Key Usage = Code Signing.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    foreach ($ext in $Certificate.Extensions) {
        if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($oid in $ext.EnhancedKeyUsages) {
                if ($oid.Value -eq $script:CodeSigningOid) { return $true }
            }
        }
    }
    return $false
}
