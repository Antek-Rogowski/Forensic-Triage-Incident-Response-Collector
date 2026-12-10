function Invoke-TriageStep {
    <#
    .SYNOPSIS
        Uruchamia jeden krok zbierania (kolektor) w izolacji: try/catch, pomiar czasu, status.
    .DESCRIPTION
        Blad jednego kolektora nie moze przerwac calej akcji zbierania dowodow,
        dlatego kazdy krok jest owiniety w ta funkcje.
        Blok skryptu powinien zwrocic liczbe zebranych rekordow (int).
        Ostrzezenia (Write-Warning) z wnetrza bloku sa przechwytywane: krok z ostrzezeniami
        dostaje status 'Partial' (np. czesc plikow nie dala sie odczytac).
    .PARAMETER Name
        Krotka nazwa kroku, np. 'Usb'.
    .PARAMETER ScriptBlock
        Kod kolektora.
    .PARAMETER SkipReason
        Jesli podany, krok nie jest uruchamiany i dostaje status 'Skipped'.
    .OUTPUTS
        PSCustomObject z polami Name, Status, Records, DurationMs, Warnings, Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [string]$SkipReason
    )

    $result = [ordered]@{
        Name       = $Name
        Status     = 'Success'
        Records    = 0
        DurationMs = 0
        Warnings   = New-Object System.Collections.Generic.List[string]
        Error      = $null
    }

    if ($SkipReason) {
        $result.Status = 'Skipped'
        $result.Warnings.Add($SkipReason)
        Write-TriageLog -Step $Name -Level Warning -Message "Pominieto: $SkipReason"
        $result['Warnings'] = $result['Warnings'].ToArray()
        return [pscustomobject]$result
    }

    Write-TriageLog -Step $Name -Message 'Start'
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    try {
        # Wewnatrz kroku kazdy niezlapany blad ma przerwac krok (a nie tylko wypisac sie na czerwono)
        $ErrorActionPreference = 'Stop'

        # 3>&1 przekierowuje strumien ostrzezen do wyjscia, zeby je policzyc i zapisac
        $output = & $ScriptBlock 3>&1

        foreach ($item in $output) {
            if ($item -is [System.Management.Automation.WarningRecord]) {
                $result.Warnings.Add($item.Message)
                Write-TriageLog -Step $Name -Level Warning -Message $item.Message
            }
            elseif ($item -is [int] -or $item -is [long]) {
                $result.Records += [int]$item
            }
        }

        if ($result.Warnings.Count -gt 0) {
            $result.Status = 'Partial'
        }
    }
    catch {
        $result.Status = 'Failed'
        $result.Error = $_.Exception.Message
        Write-TriageLog -Step $Name -Level Error -Message "Blad: $($_.Exception.Message)"
    }
    finally {
        $stopwatch.Stop()
        $result.DurationMs = [int]$stopwatch.ElapsedMilliseconds
    }

    if ($result.Status -ne 'Failed') {
        $level = 'Success'
        if ($result.Status -eq 'Partial') { $level = 'Warning' }
        Write-TriageLog -Step $Name -Level $level -Message ("Koniec: {0} rekordow, {1} ms, status {2}" -f $result.Records, $result.DurationMs, $result.Status)
    }

    # Lista -> tablica, zeby JSON byl czytelny
    $result['Warnings'] = $result['Warnings'].ToArray()
    return [pscustomobject]$result
}
