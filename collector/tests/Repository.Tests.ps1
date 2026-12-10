BeforeDiscovery {
    $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    $script:ScriptFiles = @(Get-ChildItem -Path (Join-Path $script:RepoRoot 'collector'), (Join-Path $script:RepoRoot 'tools') -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1' |
            ForEach-Object { @{ Name = $_.FullName.Substring($script:RepoRoot.Length + 1); Path = $_.FullName } })

    Import-Module (Join-Path $script:RepoRoot 'collector/ForensicTriage/ForensicTriage.psd1') -Force
    $script:ExportedFunctions = @((Get-Module ForensicTriage).ExportedFunctions.Keys | ForEach-Object { @{ Name = $_ } })
    $script:HasAnalyzer = [bool](Get-Module -ListAvailable -Name PSScriptAnalyzer)
}

BeforeAll {
    $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    Import-Module (Join-Path $script:RepoRoot 'collector/ForensicTriage/ForensicTriage.psd1') -Force
}

Describe 'Higiena repozytorium' {
    It '<Name> jest zapisany w UTF-8 z BOM (wymagane przez Windows PowerShell 5.1)' -TestCases $script:ScriptFiles {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue
    }

    It 'manifest modulu jest poprawny' {
        $manifest = Test-ModuleManifest -Path (Join-Path $script:RepoRoot 'collector/ForensicTriage/ForensicTriage.psd1')
        $manifest.Version.ToString() | Should -Be '1.0.0'
        $manifest.CompatiblePSEditions | Should -Contain 'Desktop'
    }

    It 'kod C# nie zawiera znakow spoza ASCII (stary kompilator PS 5.1)' {
        foreach ($file in (Get-ChildItem (Join-Path $script:RepoRoot 'collector/ForensicTriage/Private/Native') -Filter '*.cs')) {
            $text = [System.IO.File]::ReadAllText($file.FullName)
            $text | Should -Not -Match '[^\x00-\x7F]' -Because $file.Name
        }
    }
}

Describe 'Dokumentacja funkcji publicznych' {
    It '<Name> ma opis (comment-based help)' -TestCases $script:ExportedFunctions {
        $help = Get-Help $Name -Full
        $help.Synopsis | Should -Not -BeNullOrEmpty
        $help.Synopsis | Should -Not -BeLike "$Name *" # Get-Help bez opisu zwraca sama skladnie
    }
}

Describe 'PSScriptAnalyzer' -Skip:(-not $script:HasAnalyzer) {
    It 'nie zglasza bledow ani ostrzezen w kodzie produkcyjnym (modul + CLI)' {
        $settings = Join-Path $script:RepoRoot 'collector/PSScriptAnalyzerSettings.psd1'
        $results = @(
            Invoke-ScriptAnalyzer -Path (Join-Path $script:RepoRoot 'collector/ForensicTriage') -Recurse -Settings $settings
            Invoke-ScriptAnalyzer -Path (Join-Path $script:RepoRoot 'collector/Invoke-ForensicTriage.ps1') -Settings $settings
        )
        $report = ($results | ForEach-Object { "$($_.ScriptName):$($_.Line) [$($_.RuleName)] $($_.Message)" }) -join [Environment]::NewLine
        $results.Count | Should -Be 0 -Because $report
    }
}
