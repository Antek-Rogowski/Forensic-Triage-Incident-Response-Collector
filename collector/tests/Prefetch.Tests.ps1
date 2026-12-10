BeforeDiscovery {
    $script:OnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Times = @(
        [DateTime]::new(2026, 3, 1, 10, 0, 0, [DateTimeKind]::Utc),
        [DateTime]::new(2026, 3, 2, 11, 30, 0, [DateTimeKind]::Utc),
        [DateTime]::new(2026, 3, 3, 12, 45, 15, [DateTimeKind]::Utc)
    )
}

Describe 'ConvertFrom-PrefetchBuffer - parser SCCA' {
    It 'parsuje wersje 30, wariant <Variant>' -TestCases @(@{ Variant = 1 }, @{ Variant = 2 }) {
        $bytes = New-SyntheticPrefetchBuffer -Version 30 -Variant $Variant -RunCount 3 -RunTimes $script:Times
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes -FileName 'EVIL.EXE-0BD30981.pf'

        $pf.ExecutableName | Should -Be 'EVIL.EXE'
        $pf.RunCount | Should -Be 3
        $pf.PrefetchHash | Should -Be '0BD30981'
        $pf.Compressed | Should -BeFalse
        $pf.FormatVersion | Should -Match "^v30-variant$Variant"
        $pf.LastRunTimesUtc.Count | Should -Be 3
        $pf.LastRunUtc | Should -Be '2026-03-03T12:45:15.0000000Z'
    }

    It 'wyznacza pelna sciezke programu z listy plikow i ocenia ryzyko lokalizacji' {
        $bytes = New-SyntheticPrefetchBuffer -RunTimes $script:Times
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes

        $pf.ExecutablePath | Should -Be '\VOLUME{01d0000000000000-12345678}\USERS\PUBLIC\EVIL.EXE'
        $pf.ReferencedFileCount | Should -Be 2
        $pf.RiskLevel | Should -Not -Be 'Info'
        $pf.RiskReasons -join ' ' | Should -Match 'zapisywalnym'
    }

    It 'odczytuje informacje o woluminie' {
        $bytes = New-SyntheticPrefetchBuffer -RunTimes $script:Times
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes

        $pf.Volumes.Count | Should -Be 1
        $pf.Volumes[0].SerialNumber | Should -Be '12345678'
        $pf.Volumes[0].DevicePath | Should -Be '\VOLUME{01d0000000000000-12345678}'
        $pf.Volumes[0].CreationTimeUtc | Should -Be '2025-01-02T03:04:05.0000000Z'
    }

    It 'koryguje wariant przez kontrole krzyzowa licznika z liczba czasow uruchomien' {
        # Wariant 2 zapisany, ale tablica metryk wskazuje na wariant 1 -> parser musi sie poprawic
        $bytes = New-SyntheticPrefetchBuffer -Version 30 -Variant 2 -RunCount 3 -RunTimes $script:Times
        [Array]::Copy([BitConverter]::GetBytes([int](84 + 224)), 0, $bytes, 84, 4)
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes
        $pf.RunCount | Should -Be 3
        $pf.FormatVersion | Should -Match 'cross-checked'
    }

    It 'parsuje stara wersje 17 (Windows XP)' {
        $bytes = New-SyntheticPrefetchBuffer -Version 17 -RunCount 9 -RunTimes @($script:Times[0])
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes
        $pf.FormatVersion | Should -Be 'v17'
        $pf.RunCount | Should -Be 9
        $pf.LastRunUtc | Should -Be '2026-03-01T10:00:00.0000000Z'
    }

    It 'podbija ryzyko dla znanego narzedzia ofensywnego' {
        $bytes = New-SyntheticPrefetchBuffer -ExecutableName 'MIMIKATZ.EXE' -RunTimes $script:Times -FileNames @('\VOLUME{X}\TOOLS\MIMIKATZ.EXE')
        $pf = ConvertFrom-PrefetchBuffer -Bytes $bytes
        $pf.RiskScore | Should -BeGreaterOrEqual 50
    }

    It 'rzuca czytelny wyjatek dla uszkodzonych danych' {
        { ConvertFrom-PrefetchBuffer -Bytes ([byte[]](1..50)) } | Should -Throw '*krotki*'

        $bad = New-SyntheticPrefetchBuffer
        $bad[4] = 0x58 # zepsuta sygnatura SCCA
        { ConvertFrom-PrefetchBuffer -Bytes $bad } | Should -Throw '*SCCA*'

        $unknown = New-SyntheticPrefetchBuffer
        [Array]::Copy([BitConverter]::GetBytes([int]99), 0, $unknown, 0, 4)
        { ConvertFrom-PrefetchBuffer -Bytes $unknown } | Should -Throw '*wersja*'
    }
}

Describe 'Dekompresja MAM (Windows)' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
    It 'kompresja XPRESS Huffman i dekompresja daja identyczne dane' {
        $raw = New-SyntheticPrefetchBuffer -RunCount 3 -RunTimes $script:Times
        InModuleScope ForensicTriage { Import-TriageNativeType -Name PrefetchNative }

        $mam = [ForensicTriage.Native.PrefetchDecompressor]::CompressToMam($raw)
        [Text.Encoding]::ASCII.GetString($mam, 0, 3) | Should -Be 'MAM'
        $mam.Length | Should -BeLessThan $raw.Length

        $pf = ConvertFrom-PrefetchBuffer -Bytes $mam
        $pf.Compressed | Should -BeTrue
        $pf.ExecutableName | Should -Be 'EVIL.EXE'
        $pf.RunCount | Should -Be 3
    }

    It 'odrzuca naglowek MAM z absurdalnym rozmiarem' {
        $bad = [byte[]](0x4D, 0x41, 0x4D, 0x04, 0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0)
        { ConvertFrom-PrefetchBuffer -Bytes $bad } | Should -Throw '*rozmiar*'
    }
}
