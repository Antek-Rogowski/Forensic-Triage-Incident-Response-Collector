@{
    RootModule           = 'ForensicTriage.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '6b1f3c7e-2a4d-4e8b-9c51-7f0d2e9a4b13'
    Author               = 'Forensic Triage Project'
    Description          = 'Forensic Triage & Incident Response Collector - zbieranie artefaktow powlamaniowych z Windows (czysty PowerShell + .NET).'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')

    FunctionsToExport    = @(
        # Orkiestracja
        'Invoke-TriageCollection'
        # Kolektory
        'Get-UsbDeviceHistory'
        'Get-UsbPartitionEvent'
        'Get-ScheduledTaskArtifact'
        'Get-WmiPersistence'
        'Get-PrefetchArtifact'
        'Get-BrowserHistory'
        # Paczka dowodowa
        'New-TriageCertificate'
        'Get-TriageSigningCertificate'
        'New-EvidenceManifest'
        'Protect-EvidenceManifest'
        'New-EvidencePackage'
        'Test-EvidencePackage'
        # Parsery (publiczne, bo przydaja sie w testach i do analizy offline)
        'ConvertFrom-PrefetchBuffer'
        'Read-SqliteTable'
        'ConvertFrom-TaskXml'
        'Measure-SuspiciousCommand'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags = @('Forensics', 'DFIR', 'IncidentResponse', 'Windows', 'Triage')
        }
    }
}
