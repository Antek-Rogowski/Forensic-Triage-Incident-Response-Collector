BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'Split-UsbStorDeviceId' {
    It 'rozbija identyfikator klasy USBSTOR' {
        $r = InModuleScope ForensicTriage { Split-UsbStorDeviceId -DeviceClassId 'Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00' }
        $r.DeviceType | Should -Be 'Disk'
        $r.Vendor | Should -Be 'SanDisk'
        $r.Product | Should -Be 'Cruzer Blade'
        $r.Revision | Should -Be '1.00'
    }

    It 'nie wywraca sie na nietypowym identyfikatorze' {
        $r = InModuleScope ForensicTriage { Split-UsbStorDeviceId -DeviceClassId 'Other' }
        $r.DeviceType | Should -Be 'Other'
        $r.Vendor | Should -BeNullOrEmpty
    }
}

Describe 'Read-SetupApiDeviceLog' {
    BeforeAll {
        $script:Log = Join-Path $script:FixturesDir 'setupapi.dev.log'
    }

    It 'znajduje pierwsza instalacje kazdego urzadzenia USBSTOR (czas lokalny -> UTC)' {
        $map = InModuleScope ForensicTriage -Parameters @{ Path = $script:Log } {
            # Strefa UTC+1 bez czasu letniego - wynik testu nie zalezy od strefy maszyny
            $tz = [System.TimeZoneInfo]::CreateCustomTimeZone('Test+1', [TimeSpan]::FromHours(1), 'Test+1', 'Test+1')
            Read-SetupApiDeviceLog -Path $Path -TimeZone $tz
        }

        $map.Count | Should -Be 2
        # Najwczesniejszy z dwoch wpisow SanDisk, 09:15:32 lokalnie = 08:15:32 UTC
        $map['4c530001234567890123'] | Should -Be '2026-01-10T08:15:32.0000000Z'
        # Wpis w formacie SWD\WPDBUSENUM\_??_USBSTOR#...
        $map['60a44c3fae22eea0797900f7'] | Should -Be '2026-02-20T17:00:00.0000000Z'
    }
}

Describe 'Find-DeviceMapping' {
    It 'dopasowuje numer seryjny do litery dysku bez rozrozniania wielkosci liter' {
        InModuleScope ForensicTriage {
            $map = @{
                'E:' = '_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer#4C530001234567890123&0#{53f56307}'
                'F:' = '_??_USBSTOR#Disk&Ven_Other#ZZZ999&0#{53f56307}'
            }
            Find-DeviceMapping -Map $map -Serial '4c530001234567890123' | Should -Be 'E:'
            Find-DeviceMapping -Map $map -Serial 'NOPE1234' | Should -BeNullOrEmpty
            Find-DeviceMapping -Map $map -Serial '&0' | Should -BeNullOrEmpty # zbyt krotki
        }
    }
}
