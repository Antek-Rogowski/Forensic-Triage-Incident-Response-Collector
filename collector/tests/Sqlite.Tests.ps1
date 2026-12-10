BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:SqliteDir = Join-Path $script:FixturesDir 'sqlite'
    $script:WebKitBase = (1767225600 + 11644473600) * 1000000
}

Describe 'SqliteReader - baza w stylu Chrome (wielopoziomowe B-drzewo, overflow)' {
    BeforeAll {
        $script:History = Join-Path $script:SqliteDir 'chrome_history.sqlite'
    }

    It 'zwraca liste tabel z sqlite_master' {
        $tables = Read-SqliteTable -Path $script:History
        $tables | Should -Contain 'urls'
        $tables | Should -Contain 'visits'
        $tables | Should -Contain 'meta'
    }

    It 'czyta wszystkie 3000 wierszy urls z poprawnymi wartosciami' {
        $rows = @(Read-SqliteTable -Path $script:History -Table 'urls')
        $rows.Count | Should -Be 3000

        $row = $rows | Where-Object id -EQ 1234
        $row.url | Should -Be 'https://example1234.com/page?q=1234'
        $row.visit_count | Should -Be (1234 % 17)
        $row.last_visit_time | Should -Be ($script:WebKitBase + 1234 * 1000000)
    }

    It 'odtwarza kolumne INTEGER PRIMARY KEY z rowid' {
        $rows = @(Read-SqliteTable -Path $script:History -Table 'urls' -MaxRows 5)
        $rows.id | Should -Be @(1, 2, 3, 4, 5)
    }

    It 'dekoduje polskie znaki UTF-8' {
        $row = @(Read-SqliteTable -Path $script:History -Table 'urls' -MaxRows 1)[0]
        $row.title | Should -Be 'Strona 1 - zażółć gęślą jaźń'
    }

    It 'sklada rekord z lancucha stron przepelnienia (overflow)' {
        $row = @(Read-SqliteTable -Path $script:History -Table 'urls' -MaxRows 42)[41]
        $row.id | Should -Be 42
        $row.title.Length | Should -Be (9 + 15000 + 4)
        $row.title | Should -BeLike 'OVERFLOW-abcdefghij*-END'
    }

    It 'respektuje limit -MaxRows' {
        @(Read-SqliteTable -Path $script:History -Table 'visits' -MaxRows 10).Count | Should -Be 10
    }

    It 'czyta tabele visits (6000 wierszy) w kolejnosci rowid' {
        $rows = @(Read-SqliteTable -Path $script:History -Table 'visits')
        $rows.Count | Should -Be 6000
        $rows[-1].id | Should -Be 6000
        $rows[-1].visit_time | Should -Be ($script:WebKitBase + 6000 * 60000000)
        $rows[-1].transition -band 0xFF | Should -Be (6000 % 11)
    }

    It 'czyta tabele z kluczem tekstowym (meta)' {
        $row = @(Read-SqliteTable -Path $script:History -Table 'meta')[0]
        $row.key | Should -Be 'version'
        $row.value | Should -Be '69'
    }
}

Describe 'SqliteReader - typy wartosci i schemat' {
    BeforeAll {
        $script:Types = Join-Path $script:SqliteDir 'value_types.sqlite'
    }

    It 'dekoduje liczby calkowite wszystkich rozmiarow (1-8 bajtow, ze znakiem)' {
        $rows = @(Read-SqliteTable -Path $script:Types -Table 'typed values')
        $expected = @(0, 1, 127, -128, 32767, -32768, 8388607, -8388608, 2147483647, -2147483648,
            140737488355327, -140737488355328, 9223372036854775807, -9223372036854775808)
        for ($i = 0; $i -lt $expected.Count; $i++) {
            $rows[$i].'int value' | Should -Be $expected[$i]
        }
    }

    It 'dekoduje REAL, TEXT, BLOB i NULL' {
        $rows = @(Read-SqliteTable -Path $script:Types -Table 'typed values')
        $rows[2].real_value | Should -Be 3.5
        $rows[2].text_value | Should -Be 'tekst-3-łódź'
        $rows[2].blob_value | Should -Be ([byte[]](3, 0, 255))
        $last = $rows[-1]
        $last.id | Should -Be 100
        $last.text_value | Should -BeNullOrEmpty
    }

    It 'obsluguje identyfikatory w cudzyslowach i pomija ograniczenia CHECK w schemacie' {
        $row = @(Read-SqliteTable -Path $script:Types -Table 'typed values' -MaxRows 1)[0]
        $row.PSObject.Properties.Name | Should -Be @('id', 'int value', 'real_value', 'text_value', 'blob_value')
    }

    It 'obsluguje rekordy starsze niz ALTER TABLE ADD COLUMN' {
        $rows = @(Read-SqliteTable -Path $script:Types -Table 'evolving')
        $rows[0].a | Should -Be 'old'
        $rows[0].b | Should -BeNullOrEmpty
        $rows[1].b | Should -Be 'bbb'
    }

    It 'jasno odrzuca tabele WITHOUT ROWID i nieistniejace tabele' {
        { Read-SqliteTable -Path $script:Types -Table 'no_rowid' } | Should -Throw '*WITHOUT ROWID*'
        { Read-SqliteTable -Path $script:Types -Table 'nie_ma' } | Should -Throw '*Brak tabeli*'
    }
}

Describe 'SqliteReader - kodowanie i odpornosc' {
    It 'czyta baze w kodowaniu UTF-16' {
        $row = @(Read-SqliteTable -Path (Join-Path $script:SqliteDir 'utf16.sqlite') -Table 't')[0]
        $row.name | Should -Be 'Zażółć UTF-16'
    }

    It 'odrzuca plik, ktory nie jest baza SQLite' {
        $fake = Join-Path $TestDrive 'fake.sqlite'
        [System.IO.File]::WriteAllBytes($fake, [byte[]](1..200))
        { Read-SqliteTable -Path $fake } | Should -Throw '*SQLite*'
    }

    It 'nie zawiesza sie na uszkodzonej bazie (obcieta w polowie)' {
        $src = Join-Path $script:SqliteDir 'chrome_history.sqlite'
        $bytes = [System.IO.File]::ReadAllBytes($src)
        $truncated = Join-Path $TestDrive 'truncated.sqlite'
        [System.IO.File]::WriteAllBytes($truncated, $bytes[0..(4096 * 20 - 1)])
        { Read-SqliteTable -Path $truncated -Table 'visits' } | Should -Throw
    }

    It 'parsuje varint SQLite (1 i 9 bajtow)' {
        InModuleScope ForensicTriage { Import-TriageNativeType -Name SqliteReader }
        $pos = 0
        [ForensicTriage.Native.SqliteReader]::ReadVarint([byte[]](0x7F), [ref]$pos) | Should -Be 127
        $pos = 0
        [ForensicTriage.Native.SqliteReader]::ReadVarint([byte[]](0x81, 0x00), [ref]$pos) | Should -Be 128
        $pos = 0
        $nine = [byte[]](0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
        [ForensicTriage.Native.SqliteReader]::ReadVarint($nine, [ref]$pos) | Should -Be -1
        $pos | Should -Be 9
    }
}

Describe 'Read-ChromiumHistory i Read-FirefoxHistory' {
    It 'laczy visits z urls, mapuje typ przejscia i konwertuje czas WebKit' {
        $records = InModuleScope ForensicTriage -Parameters @{ Path = (Join-Path $script:SqliteDir 'chrome_history.sqlite') } {
            Import-TriageNativeType -Name SqliteReader
            @(Read-ChromiumHistory -DatabasePath $Path -User 'jan' -Browser 'Chrome' -ProfileName 'Default' -MaxRows 100)
        }
        $records.Count | Should -Be 100
        $last = $records[-1]                       # wizyta 6000 -> url (6000 % 3000) + 1 = 1
        $last.Url | Should -Be 'https://example1.com/page?q=1'
        $last.Transition | Should -Be 'GENERATED'  # 6000 % 11 = 5 -> GENERATED
        $last.VisitTimeUtc | Should -Be '2026-01-05T04:00:00.0000000Z'
    }

    It 'czyta historie Firefoksa (PRTime od 1970)' {
        $records = InModuleScope ForensicTriage -Parameters @{ Path = (Join-Path $script:SqliteDir 'firefox_places.sqlite') } {
            Import-TriageNativeType -Name SqliteReader
            @(Read-FirefoxHistory -DatabasePath $Path -User 'jan' -ProfileName 'abc.default' -MaxRows 100)
        }
        $records.Count | Should -Be 10
        $records[0].Url | Should -Be 'https://mozilla1.org/'
        $records[0].Transition | Should -Be 'TYPED'   # nieparzyste id -> visit_type 2
        $records[0].VisitTimeUtc | Should -Be '2026-01-01T00:00:01.0000000Z'
        $records[1].Transition | Should -Be 'LINK'
    }
}
