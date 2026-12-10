<#
    Funkcje pomocnicze do znacznikow czasu.
    Wszystkie czasy w projekcie zapisujemy jako tekst ISO-8601 w UTC (np. 2024-05-01T10:15:00.0000000Z),
    bo ConvertTo-Json w Windows PowerShell 5.1 zamienia [DateTime] na nieczytelne "\/Date(...)\/".
#>

function ConvertTo-IsoUtc {
    <#
    .SYNOPSIS
        Zamienia [DateTime] na tekst ISO-8601 w UTC. $null i DateTime.MinValue daja $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(ValueFromPipeline = $true)]
        [AllowNull()]
        $Date
    )
    process {
        if ($null -eq $Date) { return $null }
        $dt = [DateTime]$Date
        if ($dt -eq [DateTime]::MinValue) { return $null }
        if ($dt.Kind -eq [DateTimeKind]::Local) { $dt = $dt.ToUniversalTime() }
        elseif ($dt.Kind -eq [DateTimeKind]::Unspecified) { $dt = [DateTime]::SpecifyKind($dt, [DateTimeKind]::Utc) }
        return $dt.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    }
}

function ConvertFrom-FileTime {
    <#
    .SYNOPSIS
        Zamienia FILETIME (liczba 100-ns interwalow od 1601-01-01 UTC) na tekst ISO-8601 UTC.
    .DESCRIPTION
        Zwraca $null dla 0 i wartosci spoza zakresu (uszkodzone dane nie moga przerwac parsowania).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [long]$FileTime
    )
    process {
        # 0 = brak wartosci; ujemne i bardzo duze wartosci sa nieprawidlowe
        if ($FileTime -le 0 -or $FileTime -gt 2650467743999999999) { return $null }
        try {
            return ConvertTo-IsoUtc ([DateTime]::FromFileTimeUtc($FileTime))
        }
        catch {
            return $null
        }
    }
}

function ConvertFrom-FileTimeBuffer {
    <#
    .SYNOPSIS
        Odczytuje FILETIME zapisany jako 8 bajtow (little-endian) od podanego przesuniecia.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [byte[]]$Bytes,

        [int]$Offset = 0
    )
    if ($null -eq $Bytes -or $Bytes.Length -lt ($Offset + 8)) { return $null }
    return ConvertFrom-FileTime ([BitConverter]::ToInt64($Bytes, $Offset))
}

function ConvertFrom-WebKitTime {
    <#
    .SYNOPSIS
        Zamienia czas WebKit/Chrome (mikrosekundy od 1601-01-01 UTC) na tekst ISO-8601 UTC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [AllowNull()]
        $Microseconds
    )
    process {
        if ($null -eq $Microseconds) { return $null }
        $value = [long]$Microseconds
        if ($value -le 0) { return $null }
        # 1 mikrosekunda = 10 interwalow 100-ns; zabezpieczenie przed przepelnieniem
        if ($value -gt ([long]::MaxValue / 10)) { return $null }
        return ConvertFrom-FileTime ($value * 10)
    }
}
