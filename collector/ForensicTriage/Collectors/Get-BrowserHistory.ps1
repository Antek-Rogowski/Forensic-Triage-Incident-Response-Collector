# Przegladarki oparte o Chromium: wzgledna sciezka katalogu "User Data" w profilu uzytkownika
$script:ChromiumBrowsers = [ordered]@{
    Chrome = 'AppData\Local\Google\Chrome\User Data'
    Edge   = 'AppData\Local\Microsoft\Edge\User Data'
    Brave  = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'
}

# Typ przejscia (mlodszy bajt pola visits.transition) - skad wziela sie wizyta
$script:ChromiumTransitions = @{
    0 = 'LINK'; 1 = 'TYPED'; 2 = 'AUTO_BOOKMARK'; 3 = 'AUTO_SUBFRAME'; 4 = 'MANUAL_SUBFRAME'
    5 = 'GENERATED'; 6 = 'AUTO_TOPLEVEL'; 7 = 'FORM_SUBMIT'; 8 = 'RELOAD'; 9 = 'KEYWORD'; 10 = 'KEYWORD_GENERATED'
}

function Read-SqliteTable {
    <#
    .SYNOPSIS
        Czyta tabele z pliku bazy SQLite wlasnym parserem (bez zewnetrznych bibliotek).
    .PARAMETER Path
        Plik bazy.
    .PARAMETER Table
        Nazwa tabeli. Pominiecie -Table zwraca liste tabel.
    .PARAMETER MaxRows
        Limit wierszy (0 = bez limitu).
    .EXAMPLE
        Read-SqliteTable -Path .\History -Table urls -MaxRows 10
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Table,
        [ValidateRange(0, [int]::MaxValue)][int]$MaxRows = 0
    )

    Import-TriageNativeType -Name SqliteReader
    $fullPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $reader = New-Object ForensicTriage.Native.SqliteReader($fullPath)
    try {
        if (-not $Table) {
            return $reader.GetTableNames()
        }
        $data = $reader.ReadTable($Table, $MaxRows)
        foreach ($row in $data.Rows) {
            $obj = [ordered]@{}
            for ($i = 0; $i -lt $data.Columns.Length; $i++) { $obj[$data.Columns[$i]] = $row[$i] }
            [pscustomobject]$obj
        }
    }
    finally {
        $reader.Dispose()
    }
}

function Get-BrowserHistory {
    <#
    .SYNOPSIS
        Zbiera historie odwiedzin z przegladarek Chrome, Edge, Brave i Firefox dla wszystkich profili.
    .DESCRIPTION
        Plik bazy (wraz z -wal i -journal) jest najpierw kopiowany do raw\Browser - parsowana jest
        kopia, nigdy oryginal. Baza otwarta przez dzialajaca przegladarke tez sie kopiuje (FileShare.ReadWrite).
        Ograniczenie: zmiany zapisane tylko w pliku -wal (jeszcze nie przeniesione do bazy) nie sa scalane;
        plik -wal jest jednak zachowany w paczce do pozniejszej analizy.
    .PARAMETER RawEvidencePath
        Katalog na kopie baz. Wymagany - parsujemy wylacznie kopie.
    .PARAMETER UsersRoot
        Katalog z profilami uzytkownikow (domyslnie C:\Users).
    .PARAMETER MaxRowsPerProfile
        Maksymalna liczba najnowszych wizyt z jednego profilu.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawEvidencePath,
        [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users'),
        [ValidateRange(1, 10000000)][int]$MaxRowsPerProfile = 5000
    )

    Import-TriageNativeType -Name SqliteReader
    $skipUsers = @('Public', 'Default', 'Default User', 'All Users')

    $users = @(Get-ChildItem -LiteralPath $UsersRoot -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $skipUsers -notcontains $_.Name })

    foreach ($user in $users) {
        # --- Chromium ---
        foreach ($browser in $script:ChromiumBrowsers.Keys) {
            $userData = Join-Path $user.FullName $script:ChromiumBrowsers[$browser]
            if (-not (Test-Path -LiteralPath $userData)) { continue }

            foreach ($profileDir in @(Get-ChildItem -LiteralPath $userData -Directory -Force -ErrorAction SilentlyContinue)) {
                $historyPath = Join-Path $profileDir.FullName 'History'
                if (-not (Test-Path -LiteralPath $historyPath -PathType Leaf)) { continue }

                $copy = Copy-BrowserDatabase -SourcePath $historyPath -DestinationDir (Join-Path $RawEvidencePath "Browser\$($user.Name)\$browser\$($profileDir.Name)")
                if (-not $copy) { continue }
                try {
                    Read-ChromiumHistory -DatabasePath $copy -User $user.Name -Browser $browser -ProfileName $profileDir.Name -MaxRows $MaxRowsPerProfile
                }
                catch {
                    Write-Warning "$browser / $($user.Name) / $($profileDir.Name): $($_.Exception.Message)"
                }
            }
        }

        # --- Firefox ---
        $ffProfiles = Join-Path $user.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffProfiles) {
            foreach ($profileDir in @(Get-ChildItem -LiteralPath $ffProfiles -Directory -Force -ErrorAction SilentlyContinue)) {
                $placesPath = Join-Path $profileDir.FullName 'places.sqlite'
                if (-not (Test-Path -LiteralPath $placesPath -PathType Leaf)) { continue }

                $copy = Copy-BrowserDatabase -SourcePath $placesPath -DestinationDir (Join-Path $RawEvidencePath "Browser\$($user.Name)\Firefox\$($profileDir.Name)")
                if (-not $copy) { continue }
                try {
                    Read-FirefoxHistory -DatabasePath $copy -User $user.Name -ProfileName $profileDir.Name -MaxRows $MaxRowsPerProfile
                }
                catch {
                    Write-Warning "Firefox / $($user.Name) / $($profileDir.Name): $($_.Exception.Message)"
                }
            }
        }
    }
}

function Copy-BrowserDatabase {
    <#
    .SYNOPSIS
        Kopiuje baze przegladarki razem z plikami -wal i -journal. Zwraca sciezke kopii bazy.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationDir
    )

    $name = Split-Path -Leaf $SourcePath
    $dest = Join-Path $DestinationDir $name
    $copied = Copy-RawEvidence -SourcePath $SourcePath -DestinationPath $dest
    if (-not $copied) { return $null }

    foreach ($suffix in @('-wal', '-journal')) {
        $side = "$SourcePath$suffix"
        if (Test-Path -LiteralPath $side -PathType Leaf) {
            [void](Copy-RawEvidence -SourcePath $side -DestinationPath "$dest$suffix")
        }
    }
    return $dest
}

function Get-RecentTableRow {
    <#
    .SYNOPSIS
        Zwraca ostatnie N wierszy tabeli (wiersze sa w kolejnosci rowid, czyli zwykle chronologicznie).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Table,
        [int]$Count
    )
    $rows = $Table.Rows
    $start = [Math]::Max(0, $rows.Count - $Count)
    return , $rows.GetRange($start, $rows.Count - $start)
}

function Read-ChromiumHistory {
    <#
    .SYNOPSIS
        Parsuje baze History przegladarki opartej o Chromium (tabele urls + visits).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DatabasePath,
        [string]$User, [string]$Browser, [string]$ProfileName,
        [int]$MaxRows = 5000
    )

    $reader = New-Object ForensicTriage.Native.SqliteReader($DatabasePath)
    try {
        $urls = $reader.ReadTable('urls', 0)
        $ci = @{}
        for ($i = 0; $i -lt $urls.Columns.Length; $i++) { $ci[$urls.Columns[$i]] = $i }

        $urlById = @{}
        foreach ($row in $urls.Rows) { $urlById[[long]$row[$ci['id']]] = $row }

        $visits = $reader.ReadTable('visits', 0)
        $vi = @{}
        for ($i = 0; $i -lt $visits.Columns.Length; $i++) { $vi[$visits.Columns[$i]] = $i }

        foreach ($v in (Get-RecentTableRow -Table $visits -Count $MaxRows)) {
            $urlRow = $urlById[[long]$v[$vi['url']]]
            $transition = $null
            if ($null -ne $v[$vi['transition']]) {
                $core = [int]([long]$v[$vi['transition']] -band 0xFF)
                $transition = $script:ChromiumTransitions[$core]
                if (-not $transition) { $transition = "CORE_$core" }
            }
            $duration = $null
            if ($vi.ContainsKey('visit_duration') -and $null -ne $v[$vi['visit_duration']]) {
                $duration = [Math]::Round([long]$v[$vi['visit_duration']] / 1000000.0, 1)
            }

            $url = $null; $title = $null; $visitCount = $null; $typedCount = $null
            if ($urlRow) {
                $url = $urlRow[$ci['url']]
                $title = $urlRow[$ci['title']]
                $visitCount = $urlRow[$ci['visit_count']]
                if ($ci.ContainsKey('typed_count')) { $typedCount = $urlRow[$ci['typed_count']] }
            }

            [pscustomobject][ordered]@{
                VisitTimeUtc     = ConvertFrom-WebKitTime $v[$vi['visit_time']]
                Browser          = $Browser
                User             = $User
                Profile          = $ProfileName
                Url              = $url
                Title            = $title
                Transition       = $transition
                VisitDurationSec = $duration
                VisitCount       = $visitCount
                TypedCount       = $typedCount
            }
        }
    }
    finally {
        $reader.Dispose()
    }
}

function Read-FirefoxHistory {
    <#
    .SYNOPSIS
        Parsuje baze places.sqlite Firefoksa (moz_places + moz_historyvisits).
    .DESCRIPTION
        Czas w Firefoksie (PRTime) to mikrosekundy od 1970-01-01 UTC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DatabasePath,
        [string]$User, [string]$ProfileName,
        [int]$MaxRows = 5000
    )

    $firefoxTypes = @{ 1 = 'LINK'; 2 = 'TYPED'; 3 = 'BOOKMARK'; 4 = 'EMBED'; 5 = 'REDIRECT_PERMANENT'; 6 = 'REDIRECT_TEMPORARY'; 7 = 'DOWNLOAD'; 8 = 'FRAMED_LINK'; 9 = 'RELOAD' }
    $epoch = New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)

    $reader = New-Object ForensicTriage.Native.SqliteReader($DatabasePath)
    try {
        $places = $reader.ReadTable('moz_places', 0)
        $pi = @{}
        for ($i = 0; $i -lt $places.Columns.Length; $i++) { $pi[$places.Columns[$i]] = $i }
        $placeById = @{}
        foreach ($row in $places.Rows) { $placeById[[long]$row[$pi['id']]] = $row }

        $visits = $reader.ReadTable('moz_historyvisits', 0)
        $vi = @{}
        for ($i = 0; $i -lt $visits.Columns.Length; $i++) { $vi[$visits.Columns[$i]] = $i }

        foreach ($v in (Get-RecentTableRow -Table $visits -Count $MaxRows)) {
            $place = $placeById[[long]$v[$vi['place_id']]]
            $time = $null
            if ($null -ne $v[$vi['visit_date']] -and [long]$v[$vi['visit_date']] -gt 0) {
                $time = ConvertTo-IsoUtc ($epoch.AddTicks([long]$v[$vi['visit_date']] * 10))
            }
            $type = $null
            if ($null -ne $v[$vi['visit_type']]) { $type = $firefoxTypes[[int]$v[$vi['visit_type']]] }

            $url = $null; $title = $null; $visitCount = $null; $typed = $null
            if ($place) {
                $url = $place[$pi['url']]
                $title = $place[$pi['title']]
                $visitCount = $place[$pi['visit_count']]
                if ($pi.ContainsKey('typed')) { $typed = $place[$pi['typed']] }
            }

            [pscustomobject][ordered]@{
                VisitTimeUtc     = $time
                Browser          = 'Firefox'
                User             = $User
                Profile          = $ProfileName
                Url              = $url
                Title            = $title
                Transition       = $type
                VisitDurationSec = $null
                VisitCount       = $visitCount
                TypedCount       = $typed
            }
        }
    }
    finally {
        $reader.Dispose()
    }
}
