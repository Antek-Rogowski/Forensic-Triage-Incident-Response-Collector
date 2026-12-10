#Requires -Version 5.1
<#
    Modul glowny ForensicTriage.
    Laduje (dot-source) wszystkie funkcje z podkatalogow. Kazda funkcja jest w osobnym pliku,
    co ulatwia testowanie i czytanie kodu.
#>
Set-StrictMode -Version Latest

$script:ModuleRoot  = $PSScriptRoot
# Separator '/' dziala zarowno na Windows, jak i w kontenerze z Linuksem
$script:NativeDir   = Join-Path $PSScriptRoot 'Private/Native'
$script:ToolName    = 'ForensicTriage'
$script:ToolVersion = '1.0.0'

# Sciezka do biezacego pliku logu (ustawiana przez Initialize-TriageLog)
$script:TriageLogPath = $null

$folders = @('Private', 'Collectors', 'Evidence')
foreach ($folder in $folders) {
    $folderPath = Join-Path $PSScriptRoot $folder
    if (-not (Test-Path -LiteralPath $folderPath)) { continue }

    foreach ($file in (Get-ChildItem -LiteralPath $folderPath -Filter '*.ps1' -File)) {
        try {
            . $file.FullName
        }
        catch {
            throw "Nie udalo sie zaladowac pliku $($file.Name): $($_.Exception.Message)"
        }
    }
}

# Eksport kontroluje manifest (.psd1), tutaj eksportujemy wszystko, co manifest pozwoli.
Export-ModuleMember -Function * -Alias @()
