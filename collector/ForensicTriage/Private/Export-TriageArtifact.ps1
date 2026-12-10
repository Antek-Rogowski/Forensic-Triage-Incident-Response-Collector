function Export-TriageArtifact {
    <#
    .SYNOPSIS
        Zapisuje sparsowany artefakt w dwoch formatach: JSON (pelne dane) i CSV (do Excela / Timeline Explorer).
    .DESCRIPTION
        - JSON: UTF-8 bez BOM, zawsze tablica (takze dla 0 lub 1 elementu).
        - CSV: UTF-8 z BOM (Excel poprawnie wtedy pokazuje polskie znaki); tablice sa sklejane
          separatorem '; ', a zagniezdzone obiekty zapisywane jako zwarty JSON.
    .PARAMETER Name
        Nazwa artefaktu bez rozszerzenia, np. 'usb_devices'.
    .PARAMETER InputObject
        Kolekcja obiektow do zapisania.
    .PARAMETER Directory
        Katalog docelowy (zwykle <katalog_roboczy>\artifacts).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[a-z0-9_]+$')]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$Directory
    )

    if (-not (Test-Path -LiteralPath $Directory)) {
        New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    }

    $items = @($InputObject | Where-Object { $null -ne $_ })

    # --- JSON ---
    $jsonPath = Join-Path $Directory "$Name.json"
    if ($items.Count -eq 0) {
        $json = '[]'
    }
    else {
        $json = ConvertTo-Json -InputObject $items -Depth 8
    }
    [System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))

    # --- CSV (splaszczony) ---
    $csvPath = Join-Path $Directory "$Name.csv"
    if ($items.Count -eq 0) {
        [System.IO.File]::WriteAllText($csvPath, '', (New-Object System.Text.UTF8Encoding($true)))
        return
    }

    $flat = foreach ($item in $items) {
        $row = [ordered]@{}
        foreach ($prop in $item.PSObject.Properties) {
            $row[$prop.Name] = ConvertTo-CsvCellValue -Value $prop.Value
        }
        [pscustomobject]$row
    }
    $csvLines = $flat | ConvertTo-Csv -NoTypeInformation
    [System.IO.File]::WriteAllLines($csvPath, [string[]]$csvLines, (New-Object System.Text.UTF8Encoding($true)))
}

function ConvertTo-CsvCellValue {
    <#
    .SYNOPSIS
        Zamienia dowolna wartosc na tekst nadajacy sie do jednej komorki CSV.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        $Value
    )

    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [byte[]]) { return [BitConverter]::ToString($Value).Replace('-', '') }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        return (ConvertTo-Json -InputObject $Value -Depth 4 -Compress)
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $parts = foreach ($v in $Value) {
            if ($v -is [string] -or $v -is [ValueType]) { [string]$v }
            else { ConvertTo-Json -InputObject $v -Depth 3 -Compress }
        }
        return (@($parts) -join '; ')
    }
    return [string]$Value
}
