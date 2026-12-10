BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Cert = New-TestSigningCertificate
}

Describe 'New-EvidenceManifest' {
    BeforeEach {
        $script:Dir = New-TestEvidenceDirectory -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N')))
    }

    It 'zapisuje SHA-256 i rozmiar kazdego pliku ze sciezkami z separatorem /' {
        $manifest = New-EvidenceManifest -Path $script:Dir -CaseId 'TEST-01' -HostName 'PC01'

        $manifest.fileCount | Should -Be 3
        $manifest.files.path | Should -Contain 'artifacts/usb_devices.json'
        $manifest.files.path | Should -Contain 'raw/Prefetch/CMD.EXE-0BD30981.pf'

        $entry = $manifest.files | Where-Object path -EQ 'case.json'
        $expected = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $script:Dir 'case.json')).Hash.ToLowerInvariant()
        $entry.sha256 | Should -Be $expected
        $entry.size | Should -Be 20
    }

    It 'sortuje pliki porzadkiem porzadkowym (manifest deterministyczny)' {
        $manifest = New-EvidenceManifest -Path $script:Dir
        $paths = @($manifest.files.path)
        $sorted = [string[]]$paths.Clone()
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        $paths | Should -Be $sorted
    }

    It 'pomija manifest i jego podpis' {
        [System.IO.File]::WriteAllText((Join-Path $script:Dir 'manifest.json.p7s'), 'x')
        $manifest = New-EvidenceManifest -Path $script:Dir
        $manifest.files.path | Should -Not -Contain 'manifest.json'
        $manifest.files.path | Should -Not -Contain 'manifest.json.p7s'
    }
}

Describe 'New-EvidencePackage i Test-EvidencePackage' {
    BeforeEach {
        $base = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Dir = New-TestEvidenceDirectory -Path (Join-Path $base 'work')
        $script:Zip = Join-Path $base 'package.zip'
        $script:Package = New-EvidencePackage -SourcePath $script:Dir -DestinationPath $script:Zip -Certificate $script:Cert -CaseId 'TEST-01' -HostName 'PC01'
    }

    It 'tworzy archiwum, plik .sha256 i podpis manifestu' {
        Test-Path $script:Zip | Should -BeTrue
        Test-Path "$script:Zip.sha256" | Should -BeTrue
        (Get-Content "$script:Zip.sha256" -Raw) | Should -Match "^$($script:Package.Sha256)  package\.zip"
        $script:Package.FileCount | Should -Be 4 # 3 pliki + signer.cer
    }

    It 'nazwy wpisow w ZIP uzywaja separatora /' {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($script:Zip)
        try {
            $names = @($zip.Entries | ForEach-Object FullName)
        }
        finally { $zip.Dispose() }
        $names | Should -Contain 'raw/Prefetch/CMD.EXE-0BD30981.pf'
        ($names | Where-Object { $_ -like '*\*' }) | Should -BeNullOrEmpty
        $names[0] | Should -Be 'manifest.json'
    }

    It 'nietknieta paczka ma werdykt VERIFIED (kod 0)' {
        $result = Test-EvidencePackage -Package $script:Zip
        $result.Verdict | Should -Be 'VERIFIED'
        $result.ExitCode | Should -Be 0
        $result.Signature.Valid | Should -BeTrue
        $result.Signature.Thumbprint | Should -Be $script:Cert.Thumbprint
        $result.ArchiveHash.Status | Should -Be 'Match'
        $result.Summary.Ok | Should -Be 4
        $result.Manifest.CaseId | Should -Be 'TEST-01'
    }

    It 'wykrywa zmodyfikowany plik' {
        Edit-ZipEntry -ZipPath $script:Zip -EntryName 'artifacts/usb_devices.json' -Content ([Text.Encoding]::UTF8.GetBytes('[{"Vendor":"Kingston"}]'))
        Remove-Item "$script:Zip.sha256"
        $result = Test-EvidencePackage -Package $script:Zip
        $result.Verdict | Should -Be 'TAMPERED'
        $result.ExitCode | Should -Be 1
        ($result.Files | Where-Object Path -EQ 'artifacts/usb_devices.json').Status | Should -Be 'Modified'
        $result.Signature.Valid | Should -BeTrue # sam manifest jest nietkniety
    }

    It 'wykrywa usuniety plik' {
        Edit-ZipEntry -ZipPath $script:Zip -EntryName 'case.json' -Content $null
        Remove-Item "$script:Zip.sha256"
        $result = Test-EvidencePackage -Package $script:Zip
        $result.Verdict | Should -Be 'TAMPERED'
        $result.Summary.Missing | Should -Be 1
    }

    It 'wykrywa dodany plik spoza manifestu' {
        Edit-ZipEntry -ZipPath $script:Zip -EntryName 'artifacts/planted.json' -Content ([byte[]](1, 2, 3))
        Remove-Item "$script:Zip.sha256"
        $result = Test-EvidencePackage -Package $script:Zip
        $result.Verdict | Should -Be 'TAMPERED'
        ($result.Files | Where-Object Path -EQ 'artifacts/planted.json').Status | Should -Be 'Unexpected'
    }

    It 'wykrywa podmieniony manifest (niewazny podpis)' {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($script:Zip)
        try {
            $reader = New-Object System.IO.StreamReader($zip.GetEntry('manifest.json').Open())
            $text = $reader.ReadToEnd(); $reader.Dispose()
        }
        finally { $zip.Dispose() }

        Edit-ZipEntry -ZipPath $script:Zip -EntryName 'manifest.json' -Content ([Text.Encoding]::UTF8.GetBytes($text.Replace('TEST-01', 'FAKE-99')))
        Remove-Item "$script:Zip.sha256"
        $result = Test-EvidencePackage -Package $script:Zip
        $result.Verdict | Should -Be 'TAMPERED'
        $result.Signature.Valid | Should -BeFalse
    }

    It 'wykrywa zmiane samego archiwum przez plik .sha256' {
        # Dopisanie bajtu na koncu - ZIP nadal sie otwiera, ale skrot archiwum sie nie zgadza
        $fs = [System.IO.File]::Open($script:Zip, 'Append')
        $fs.WriteByte(0); $fs.Dispose()
        $result = Test-EvidencePackage -Package $script:Zip
        $result.ArchiveHash.Status | Should -Be 'Mismatch'
        $result.Verdict | Should -Be 'TAMPERED'
    }

    It 'odrzuca paczke podpisana innym certyfikatem niz oczekiwany' {
        $other = New-TestSigningCertificate -Subject 'CN=Someone Else'
        $result = Test-EvidencePackage -Package $script:Zip -ExpectedThumbprint $other.Thumbprint
        $result.Verdict | Should -Be 'TAMPERED'
        $result.Signature.Error | Should -Match 'innym certyfikatem'
    }

    It 'akceptuje paczke przy zgodnym przypietym odcisku' {
        $result = Test-EvidencePackage -Package $script:Zip -ExpectedThumbprint $script:Cert.Thumbprint
        $result.Verdict | Should -Be 'VERIFIED'
        $result.Signature.Trust | Should -Be 'Pinned thumbprint matched'
    }

    It 'zwraca ERROR (kod 2) dla nieistniejacego pliku i dla pliku, ktory nie jest ZIP-em' {
        (Test-EvidencePackage -Package (Join-Path $TestDrive 'brak.zip')).ExitCode | Should -Be 2

        $notZip = Join-Path $TestDrive 'not-a-zip.zip'
        [System.IO.File]::WriteAllText($notZip, 'to nie jest zip')
        $result = Test-EvidencePackage -Package $notZip
        $result.Verdict | Should -Be 'ERROR'
        $result.ExitCode | Should -Be 2
    }

    It 'odrzuca utworzenie paczki wewnatrz pakowanego katalogu' {
        { New-EvidencePackage -SourcePath $script:Dir -DestinationPath (Join-Path $script:Dir 'x.zip') -Certificate $script:Cert } |
            Should -Throw '*wewnatrz katalogu*'
    }
}

Describe 'Test-SafeArchiveEntryName (ochrona przed zip-slip)' {
    It 'odrzuca <Name>' -TestCases @(
        @{ Name = '../evil.ps1' }
        @{ Name = 'artifacts/../../evil.ps1' }
        @{ Name = '/etc/passwd' }
        @{ Name = 'C:/Windows/evil.dll' }
    ) {
        InModuleScope ForensicTriage -Parameters @{ Name = $Name } {
            Test-SafeArchiveEntryName -Name $Name | Should -BeFalse
        }
    }

    It 'akceptuje zwykla sciezke' {
        InModuleScope ForensicTriage {
            Test-SafeArchiveEntryName -Name 'raw/Prefetch/CMD.EXE-0BD30981.pf' | Should -BeTrue
        }
    }
}
