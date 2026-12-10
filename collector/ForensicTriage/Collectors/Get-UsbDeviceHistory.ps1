# Klucz z wlasciwosciami urzadzenia (DEVPKEY_Device_*): 0064 = pierwsza instalacja,
# 0066 = ostatnie podlaczenie, 0067 = ostatnie odlaczenie. Wartosci to FILETIME.
$script:UsbPropertyGuid = '{83da6326-97a6-4088-9453-a1923f573b29}'

function Get-UsbDeviceHistory {
    <#
    .SYNOPSIS
        Zwraca historie podlaczanych pamieci masowych USB z klucza rejestru USBSTOR.
    .DESCRIPTION
        Dla kazdego urzadzenia z HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR odczytuje producenta,
        model, numer seryjny, nazwe oraz czasy pierwszej instalacji, ostatniego podlaczenia
        i ostatniego odlaczenia (z kluczy Properties\{83da6326-...}\0064/0066/0067).

        Klucz Properties bywa niedostepny nawet dla administratora (wymaga SYSTEM). Wtedy:
          - pierwsza instalacja jest brana z C:\Windows\INF\setupapi.dev.log,
          - jako przyblizenie ostatniego podlaczenia sluzy LastWriteTime klucza urzadzenia.
        Pole *Source przy kazdym czasie mowi, skad pochodzi wartosc.
        Dodatkowo urzadzenie jest laczone z litera dysku (MountedDevices) i nazwa woluminu (WPD).
    .PARAMETER RawEvidencePath
        Jesli podany, kopia setupapi.dev.log trafia do tego katalogu.
    .EXAMPLE
        Get-UsbDeviceHistory | Format-Table Vendor, Product, SerialNumber, LastConnectedUtc
    #>
    [CmdletBinding()]
    param(
        [string]$RawEvidencePath
    )

    Import-TriageNativeType -Name RegistryNative
    $hklm = [Microsoft.Win32.Registry]::LocalMachine

    $usbStor = $hklm.OpenSubKey('SYSTEM\CurrentControlSet\Enum\USBSTOR')
    if (-not $usbStor) {
        Write-TriageLog -Level Info -Step 'Usb' -Message 'Brak klucza USBSTOR - na tym systemie nie podlaczano pamieci USB.'
        return
    }

    # Zrodla pomocnicze (kazde w try - brak jednego nie blokuje reszty)
    $setupApiPath = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
    $firstInstallFromLog = @{}
    if (Test-Path -LiteralPath $setupApiPath) {
        try {
            $firstInstallFromLog = Read-SetupApiDeviceLog -Path $setupApiPath
            if ($RawEvidencePath) {
                [void](Copy-RawEvidence -SourcePath $setupApiPath -DestinationPath (Join-Path $RawEvidencePath 'setupapi.dev.log'))
            }
        }
        catch {
            Write-Warning "Nie mozna przetworzyc setupapi.dev.log: $($_.Exception.Message)"
        }
    }
    $mountedDevices = Get-MountedDeviceMap
    $wpdNames = Get-PortableDeviceNameMap

    $propertiesDenied = $false
    try {
        foreach ($deviceClassId in $usbStor.GetSubKeyNames()) {
            $classKey = $usbStor.OpenSubKey($deviceClassId)
            if (-not $classKey) { continue }
            $parsedId = Split-UsbStorDeviceId -DeviceClassId $deviceClassId

            foreach ($instanceId in $classKey.GetSubKeyNames()) {
                $instanceKey = $classKey.OpenSubKey($instanceId)
                if (-not $instanceKey) { continue }

                try {
                    # Numer seryjny = identyfikator instancji bez koncowki '&<LUN>'.
                    # Drugi znak '&' oznacza numer wygenerowany przez Windows (urzadzenie bez unikalnego serialu).
                    $serial = $instanceId -replace '&\d+$', ''
                    $serialGenerated = ($instanceId.Length -gt 1 -and $instanceId[1] -eq '&')

                    $keyLastWrite = ConvertTo-IsoUtc ([ForensicTriage.Native.RegistryNative]::GetLastWriteTimeUtc($instanceKey))

                    # Czasy z kluczy Properties
                    $times = @{ '0064' = $null; '0066' = $null; '0067' = $null }
                    try {
                        $propKey = $instanceKey.OpenSubKey("Properties\$script:UsbPropertyGuid")
                        if ($propKey) {
                            foreach ($id in @('0064', '0066', '0067')) {
                                $sub = $propKey.OpenSubKey($id)
                                if ($sub) {
                                    $value = $sub.GetValue('')
                                    if ($value -is [byte[]]) { $times[$id] = ConvertFrom-FileTimeBuffer -Bytes $value }
                                    $sub.Close()
                                }
                            }
                            $propKey.Close()
                        }
                    }
                    catch [System.Security.SecurityException] {
                        $propertiesDenied = $true
                    }
                    catch [System.UnauthorizedAccessException] {
                        $propertiesDenied = $true
                    }

                    # Pierwsza instalacja: Properties -> setupapi.dev.log
                    $firstInstall = $times['0064']
                    $firstSource = 'Registry Properties 0064'
                    if (-not $firstInstall -and $firstInstallFromLog.ContainsKey($serial.ToLowerInvariant())) {
                        $firstInstall = $firstInstallFromLog[$serial.ToLowerInvariant()]
                        $firstSource = 'setupapi.dev.log (local time -> UTC)'
                    }
                    if (-not $firstInstall) { $firstSource = $null }

                    # Ostatnie podlaczenie: Properties -> LastWriteTime klucza (przyblizenie)
                    $lastConnected = $times['0066']
                    $lastSource = 'Registry Properties 0066'
                    if (-not $lastConnected -and $keyLastWrite) {
                        $lastConnected = $keyLastWrite
                        $lastSource = 'USBSTOR key LastWriteTime (approximation)'
                    }
                    if (-not $lastConnected) { $lastSource = $null }

                    $lastRemovedSource = $null
                    if ($times['0067']) { $lastRemovedSource = 'Registry Properties 0067' }

                    [pscustomobject][ordered]@{
                        DeviceType          = $parsedId.DeviceType
                        Vendor              = $parsedId.Vendor
                        Product             = $parsedId.Product
                        Revision            = $parsedId.Revision
                        SerialNumber        = $serial
                        SerialIsGenerated   = $serialGenerated
                        FriendlyName        = [string]$instanceKey.GetValue('FriendlyName')
                        ContainerId         = [string]$instanceKey.GetValue('ContainerID')
                        DriveLetter         = Find-DeviceMapping -Map $mountedDevices -Serial $serial
                        VolumeName          = Find-DeviceMapping -Map $wpdNames -Serial $serial
                        FirstInstallUtc     = $firstInstall
                        FirstInstallSource  = $firstSource
                        LastConnectedUtc    = $lastConnected
                        LastConnectedSource = $lastSource
                        LastRemovedUtc      = $times['0067']
                        LastRemovedSource   = $lastRemovedSource
                        KeyLastWriteUtc     = $keyLastWrite
                        DeviceClassId       = $deviceClassId
                        InstanceId          = $instanceId
                    }
                }
                catch {
                    Write-Warning "Blad odczytu urzadzenia USBSTOR\$deviceClassId\$instanceId : $($_.Exception.Message)"
                }
                finally {
                    $instanceKey.Close()
                }
            }
            $classKey.Close()
        }
    }
    finally {
        $usbStor.Close()
    }

    if ($propertiesDenied) {
        Write-Warning 'Brak dostepu do kluczy USBSTOR\...\Properties (wymagany SYSTEM). Uzyto zrodel zastepczych: setupapi.dev.log i LastWriteTime klucza.'
    }
}

function Split-UsbStorDeviceId {
    <#
    .SYNOPSIS
        Rozbija identyfikator klasy USBSTOR, np. 'Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00'.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DeviceClassId)

    $result = [ordered]@{ DeviceType = $null; Vendor = $null; Product = $null; Revision = $null }
    if ($DeviceClassId -match '^(?<type>[^&]+)&Ven_(?<ven>[^&]*)&Prod_(?<prod>[^&]*)(&Rev_(?<rev>.*))?$') {
        $result.DeviceType = $Matches['type']
        $result.Vendor = $Matches['ven'].Replace('_', ' ').Trim()
        $result.Product = $Matches['prod'].Replace('_', ' ').Trim()
        if ($Matches.ContainsKey('rev')) { $result.Revision = $Matches['rev'] }
    }
    else {
        $result.DeviceType = $DeviceClassId
    }
    return [pscustomobject]$result
}

function Read-SetupApiDeviceLog {
    <#
    .SYNOPSIS
        Wyciaga z setupapi.dev.log czas pierwszej instalacji kazdego urzadzenia USBSTOR.
    .DESCRIPTION
        Wpis wyglada tak:
          >>>  [Device Install (Hardware initiated) - USBSTOR\Disk&Ven_X&Prod_Y&Rev_1.0\SERIAL&0]
          >>>  Section start 2024/03/01 12:34:56.789
        Czas w logu jest czasem lokalnym systemu - konwertujemy go do UTC.
        Plik jest czytany linia po linii (bywa duzy).
    .OUTPUTS
        Hashtable: numer seryjny (malymi literami) -> czas ISO-8601 UTC najwczesniejszej instalacji.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [System.TimeZoneInfo]$TimeZone = [System.TimeZoneInfo]::Local
    )

    $result = @{}
    $pendingSerial = $null
    $installPattern = '>>>\s+\[Device Install.*?USBSTOR[\\#][^\\#\]]+[\\#](?<inst>[^\\#\]]+)'
    $sectionPattern = '>>>\s+Section start (?<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})'

    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    $reader = New-Object System.IO.StreamReader($stream, $true)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if ($line -match $installPattern) {
                $pendingSerial = ($Matches['inst'] -replace '&\d+$', '').ToLowerInvariant()
                continue
            }
            if ($pendingSerial -and $line -match $sectionPattern) {
                $local = [DateTime]::ParseExact($Matches['ts'], 'yyyy/MM/dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
                $utc = [System.TimeZoneInfo]::ConvertTimeToUtc([DateTime]::SpecifyKind($local, [DateTimeKind]::Unspecified), $TimeZone)
                $iso = ConvertTo-IsoUtc $utc
                # Zachowujemy najwczesniejszy wpis (ISO-8601 sortuje sie leksykograficznie)
                if (-not $result.ContainsKey($pendingSerial) -or $iso -lt $result[$pendingSerial]) {
                    $result[$pendingSerial] = $iso
                }
                $pendingSerial = $null
            }
        }
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
    return $result
}

function Get-MountedDeviceMap {
    <#
    .SYNOPSIS
        Zwraca mape: litera dysku -> identyfikator urzadzenia (z HKLM\SYSTEM\MountedDevices).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $map = @{}
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\MountedDevices')
        if (-not $key) { return $map }
        foreach ($name in $key.GetValueNames()) {
            if ($name -notmatch '^\\DosDevices\\([A-Z]:)$') { continue }
            $letter = $Matches[1]
            $data = $key.GetValue($name)
            # Dla USB dane to tekst UTF-16, np. "_??_USBSTOR#Disk&Ven_...#SERIAL&0#{...}"
            if ($data -is [byte[]] -and $data.Length -gt 16) {
                $map[$letter] = [System.Text.Encoding]::Unicode.GetString($data)
            }
        }
        $key.Close()
    }
    catch {
        Write-Verbose "MountedDevices: $($_.Exception.Message)"
    }
    return $map
}

function Get-PortableDeviceNameMap {
    <#
    .SYNOPSIS
        Zwraca mape: nazwa woluminu (FriendlyName) -> identyfikator urzadzenia (Windows Portable Devices).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $map = @{}
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows Portable Devices\Devices')
        if (-not $key) { return $map }
        foreach ($sub in $key.GetSubKeyNames()) {
            $deviceKey = $key.OpenSubKey($sub)
            if (-not $deviceKey) { continue }
            $friendly = [string]$deviceKey.GetValue('FriendlyName')
            if ($friendly) {
                # Klucz zbudowany jak "nazwa -> identyfikator", zeby Find-DeviceMapping dzialal tak samo jak dla liter
                $map[$friendly] = $sub
            }
            $deviceKey.Close()
        }
        $key.Close()
    }
    catch {
        Write-Verbose "Windows Portable Devices: $($_.Exception.Message)"
    }
    return $map
}

function Find-DeviceMapping {
    <#
    .SYNOPSIS
        Zwraca klucze mapy, ktorych identyfikator urzadzenia zawiera podany numer seryjny.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Map,
        [Parameter(Mandatory = $true)][string]$Serial
    )

    if ($Serial.Length -lt 4) { return $null } # zbyt krotki numer dalby falszywe dopasowania
    $found = foreach ($k in $Map.Keys) {
        if ($Map[$k].IndexOf($Serial, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $k }
    }
    if (-not $found) { return $null }
    return (@($found) | Sort-Object) -join ', '
}

function Get-UsbPartitionEvent {
    <#
    .SYNOPSIS
        Zwraca zdarzenia podlaczenia dyskow z dziennika Microsoft-Windows-Partition/Diagnostic (ID 1006).
    .DESCRIPTION
        Dziennik (Windows 10 1709+) zapisuje kazde podlaczenie/odlaczenie dysku z numerem seryjnym,
        producentem i pojemnoscia - to pelniejsza historia niz pojedynczy "ostatni czas" z rejestru.
        Pojemnosc 0 oznacza zwykle odlaczenie nosnika.
    .PARAMETER MaxEvents
        Maksymalna liczba zdarzen (najnowsze).
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 100000)]
        [int]$MaxEvents = 5000
    )

    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006 } -MaxEvents $MaxEvents -ErrorAction Stop
    }
    catch {
        # Brak zdarzen to nie blad (identyfikator bledu nie zalezy od jezyka systemu)
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }

    foreach ($evt in $events) {
        try {
            $xml = [xml]$evt.ToXml()
            $data = @{}
            # InnerText dziala takze dla pustych elementow <Data Name="..."/> (w StrictMode '#text' by zawiodl)
            foreach ($d in $xml.Event.EventData.Data) { $data[$d.GetAttribute('Name')] = $d.InnerText }

            $capacity = $null
            if ($data['Capacity']) { $capacity = [long]$data['Capacity'] }
            $action = 'Connected'
            if ($capacity -eq 0) { $action = 'Disconnected' }

            [pscustomobject][ordered]@{
                TimeCreatedUtc = ConvertTo-IsoUtc $evt.TimeCreated.ToUniversalTime()
                Action         = $action
                Manufacturer   = ([string]$data['Manufacturer']).Trim()
                Model          = ([string]$data['Model']).Trim()
                Revision       = ([string]$data['Revision']).Trim()
                SerialNumber   = ([string]$data['SerialNumber']).Trim()
                CapacityBytes  = $capacity
                IsUsb          = ($data['BusType'] -eq '7') # STORAGE_BUS_TYPE: 7 = BusTypeUsb
                BusType        = $data['BusType']
                DiskNumber     = $data['DiskNumber']
                ParentId       = $data['ParentId']
            }
        }
        catch {
            Write-Warning "Nie mozna sparsowac zdarzenia 1006 (RecordId $($evt.RecordId)): $($_.Exception.Message)"
        }
    }
}
