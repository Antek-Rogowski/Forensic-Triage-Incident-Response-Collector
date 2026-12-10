function Initialize-TriageLog {
    <#
    .SYNOPSIS
        Ustawia plik, do ktorego Write-TriageLog dopisuje wpisy w formacie JSON Lines.
    .PARAMETER Path
        Pelna sciezka pliku logu (np. <katalog_roboczy>\logs\collection.jsonl).
        Podanie $null wylacza zapis do pliku (zostaje tylko konsola).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [string]$Path
    )

    if ($Path) {
        $dir = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    $script:TriageLogPath = $Path
}

function Write-TriageLog {
    <#
    .SYNOPSIS
        Wypisuje kolorowy komunikat w konsoli i dopisuje go do logu JSONL.
    .DESCRIPTION
        Jeden wpis = jedna linia JSON (latwe do przetworzenia przez SIEM lub jq).
        Bledy zapisu logu nigdy nie przerywaja zbierania dowodow.
    .PARAMETER Message
        Tresc komunikatu.
    .PARAMETER Level
        Poziom: Info, Success, Warning, Error, Debug.
    .PARAMETER Step
        Nazwa kroku (kolektora), ktorego dotyczy wpis.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Message,

        [ValidateSet('Info', 'Success', 'Warning', 'Error', 'Debug')]
        [string]$Level = 'Info',

        [string]$Step = ''
    )

    # Prefiksy ASCII zamiast emoji: dzialaja tez w starej konsoli Windows PowerShell 5.1
    $style = @{
        Info    = @{ Prefix = '[*]'; Color = 'Cyan' }
        Success = @{ Prefix = '[+]'; Color = 'Green' }
        Warning = @{ Prefix = '[!]'; Color = 'Yellow' }
        Error   = @{ Prefix = '[x]'; Color = 'Red' }
        Debug   = @{ Prefix = '[.]'; Color = 'DarkGray' }
    }[$Level]

    $timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

    if ($Level -eq 'Debug') {
        Write-Verbose "$timestamp $($style.Prefix) $Message"
    }
    else {
        $stepText = ''
        if ($Step) { $stepText = "[$Step] " }
        Write-Host ("{0} " -f $style.Prefix) -ForegroundColor $style.Color -NoNewline
        Write-Host ("{0}{1}" -f $stepText, $Message)
    }

    if ($script:TriageLogPath) {
        try {
            $entry = [ordered]@{
                timestamp = $timestamp
                level     = $Level
                step      = $Step
                message   = $Message
            }
            $line = ConvertTo-Json -InputObject $entry -Compress
            [System.IO.File]::AppendAllText($script:TriageLogPath, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
        }
        catch {
            Write-Verbose "Nie mozna zapisac logu: $($_.Exception.Message)"
        }
    }
}
