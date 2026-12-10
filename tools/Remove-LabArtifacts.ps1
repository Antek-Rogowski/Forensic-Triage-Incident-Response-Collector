<#
.SYNOPSIS
    Usuwa artefakty testowe utworzone przez tools/New-LabArtifacts.ps1.

.DESCRIPTION
    Usuwa wylacznie elementy o nazwach z prefiksem FT-Lab / FT_Lab:
    zadanie \FT-Lab\FT-Lab-Updater (i pusty folder \FT-Lab\) oraz filtr, konsumenta i powiazanie WMI.
    Brak ktoregos elementu nie jest bledem (skrypt mozna uruchamiac wielokrotnie).

.EXAMPLE
    .\tools\Remove-LabArtifacts.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$wmiNamespace = 'root/subscription'

# ------------------------------------------------------------------ zadanie
$task = Get-ScheduledTask -TaskPath '\FT-Lab\' -TaskName 'FT-Lab-Updater' -ErrorAction SilentlyContinue
if ($task -and $PSCmdlet.ShouldProcess('\FT-Lab\FT-Lab-Updater', 'Usuniecie zadania')) {
    Unregister-ScheduledTask -TaskPath '\FT-Lab\' -TaskName 'FT-Lab-Updater' -Confirm:$false
    Write-Host '[+] Usunieto zadanie \FT-Lab\FT-Lab-Updater' -ForegroundColor Green
}

# Pusty folder \FT-Lab\ zostaje po usunieciu zadania - usuwamy go przez COM Harmonogramu
try {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $root = $service.GetFolder('\')
    $labFolder = $root.GetFolder('FT-Lab')
    if ($labFolder.GetTasks(1).Count -eq 0 -and $PSCmdlet.ShouldProcess('\FT-Lab\', 'Usuniecie pustego folderu')) {
        $root.DeleteFolder('FT-Lab', 0)
        Write-Host '[+] Usunieto folder \FT-Lab\' -ForegroundColor Green
    }
}
catch {
    Write-Verbose "Folder \FT-Lab\ nie istnieje lub nie mozna go usunac: $($_.Exception.Message)"
}

# ------------------------------------------------------------------ WMI (najpierw powiazanie, potem filtr i konsument)
$allBindings = Get-CimInstance -Namespace $wmiNamespace -ClassName '__FilterToConsumerBinding'
$bindings = @($allBindings | Where-Object { $_.Filter.Name -eq 'FT_Lab_Filter' -or $_.Consumer.Name -eq 'FT_Lab_Consumer' })
$filters = @(Get-CimInstance -Namespace $wmiNamespace -ClassName '__EventFilter' -Filter "Name = 'FT_Lab_Filter'")
$consumers = @(Get-CimInstance -Namespace $wmiNamespace -ClassName 'CommandLineEventConsumer' -Filter "Name = 'FT_Lab_Consumer'")

foreach ($item in ($bindings + $filters + $consumers)) {
    if ($PSCmdlet.ShouldProcess($item.CimClass.CimClassName, 'Usuniecie obiektu WMI')) {
        $item | Remove-CimInstance
        Write-Host "[+] Usunieto $($item.CimClass.CimClassName)" -ForegroundColor Green
    }
}

Write-Host 'Sprzatanie zakonczone.' -ForegroundColor Cyan
