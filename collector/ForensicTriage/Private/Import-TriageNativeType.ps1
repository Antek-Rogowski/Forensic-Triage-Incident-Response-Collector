function Import-TriageNativeType {
    <#
    .SYNOPSIS
        Kompiluje (Add-Type) plik C# z katalogu Private\Native, tylko raz na sesje.
    .DESCRIPTION
        Add-Type nie pozwala zaladowac drugi raz tego samego typu, wiec najpierw sprawdzamy,
        czy typ juz istnieje. Kod C# jest pisany w skladni C# 5, zeby kompilowal sie
        rowniez w Windows PowerShell 5.1 (stary kompilator CodeDom).
    .PARAMETER Name
        Nazwa pliku bez rozszerzenia: RegistryNative, PrefetchNative albo SqliteReader.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('RegistryNative', 'PrefetchNative', 'SqliteReader')]
        [string]$Name
    )

    # Typ "kontrolny" dla kazdego pliku
    $marker = @{
        RegistryNative = 'ForensicTriage.Native.RegistryNative'
        PrefetchNative = 'ForensicTriage.Native.PrefetchParser'
        SqliteReader   = 'ForensicTriage.Native.SqliteReader'
    }[$Name]

    if ($marker -as [type]) { return }

    $path = Join-Path $script:NativeDir "$Name.cs"
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Brak pliku z kodem natywnym: $path"
    }

    Add-Type -Path $path -ErrorAction Stop
}

function Test-TriageIsWindows {
    <#
    .SYNOPSIS
        Zwraca $true na Windows (dziala w PS 5.1, gdzie zmienna $IsWindows nie istnieje).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Test-TriageIsAdministrator {
    <#
    .SYNOPSIS
        Sprawdza, czy biezacy proces ma uprawnienia administratora.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    if (-not (Test-TriageIsWindows)) { return $false }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}
