<#
.SYNOPSIS
    Punkt wejscia kontenera toolbox.
.DESCRIPTION
    Polecenia:
      test               - testy Pester (bez testow oznaczonych tagiem 'Windows')
      lint               - PSScriptAnalyzer dla calego kolektora
      verify <zip> [..]  - weryfikacja paczki dowodowej (te same opcje co Invoke-ForensicTriage -Mode Verify)
      demo [katalog]     - wygenerowanie syntetycznej, podpisanej paczki demonstracyjnej
      shell              - interaktywna powloka pwsh
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('test', 'lint', 'verify', 'demo', 'shell')]
    [string]$Command = 'test',

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Arguments = @()
)

$ErrorActionPreference = 'Stop'
$root = '/opt/forensic-triage'

switch ($Command) {
    'test' {
        Import-Module Pester -MinimumVersion 5.0
        $config = New-PesterConfiguration
        $config.Run.Path = "$root/collector/tests"
        $config.Run.Exit = $true
        $config.Filter.ExcludeTag = @('Windows')
        $config.Output.Verbosity = 'Detailed'
        $config.TestResult.Enabled = $true
        $config.TestResult.OutputPath = '/tmp/test-results.xml'
        Invoke-Pester -Configuration $config
    }
    'lint' {
        # Analizujemy kod produkcyjny (modul + CLI); testy i atrapy celowo lamia niektore reguly
        $settings = "$root/collector/PSScriptAnalyzerSettings.psd1"
        $results = @(
            Invoke-ScriptAnalyzer -Path "$root/collector/ForensicTriage" -Recurse -Settings $settings
            Invoke-ScriptAnalyzer -Path "$root/collector/Invoke-ForensicTriage.ps1" -Settings $settings
        )
        $results | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 220 | Write-Output
        Write-Output "Znaleziono: $($results.Count)"
        if ($results.Count -gt 0) { exit 1 }
    }
    'verify' {
        if ($Arguments.Count -eq 0) {
            Write-Error 'Uzycie: verify <sciezka.zip> [-OutputFormat Json] [-CertificateThumbprint <odcisk>]'
            exit 2
        }
        # Zamiana "-Nazwa wartosc" na hashtable (splatting tablicy napisow nie rozpoznaje nazw parametrow)
        $params = @{ Mode = 'Verify'; Package = $Arguments[0] }
        for ($i = 1; $i -lt $Arguments.Count; $i++) {
            $name = $Arguments[$i].TrimStart('-')
            if ($name -eq 'Detailed') { $params.Detailed = $true; continue }
            if ($i + 1 -lt $Arguments.Count) { $params[$name] = $Arguments[$i + 1]; $i++ }
        }
        & "$root/collector/Invoke-ForensicTriage.ps1" @params
        exit $LASTEXITCODE
    }
    'demo' {
        $out = '/evidence'
        if ($Arguments.Count -gt 0) { $out = $Arguments[0] }
        & "$root/tools/New-DemoPackage.ps1" -OutputPath $out
        exit $LASTEXITCODE
    }
    'shell' {
        pwsh -NoLogo
    }
}
