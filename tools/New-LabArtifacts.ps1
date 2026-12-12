<#
.SYNOPSIS
    Tworzy NIESZKODLIWE artefakty persystencji na maszynie testowej, zeby sprawdzic wykrywanie kolektora.

.DESCRIPTION
    TYLKO DLA MASZYNY LABORATORYJNEJ (VM ze snapshotem). Skrypt zaklada:
      1. Ukryte zadanie harmonogramu \FT-Lab\FT-Lab-Updater (Hidden=true), ktorego akcja to
         powershell.exe -WindowStyle Hidden -EncodedCommand <Write-Output 'forensic-triage-lab'>.
         Zadanie ma wyzwalacz raz w roku 2099, wiec nigdy sie nie uruchomi.
      2. Trwala subskrypcje WMI w root\subscription:
         __EventFilter FT_Lab_Filter       -> zdarzenie, ktore nigdy nie wystapi (proces ft-lab-never.exe),
         CommandLineEventConsumer FT_Lab_Consumer -> cmd.exe /c echo forensic-triage-lab,
         __FilterToConsumerBinding laczacy oba elementy.
    Wszystkie nazwy maja prefiks FT-Lab / FT_Lab, a tools/Remove-LabArtifacts.ps1 usuwa dokladnie je.

    Oczekiwany wynik kolektora:
      - zadanie: High, wynik 80 (spoza \Microsoft\ 5 + Hidden 20 + -EncodedCommand 40 + ukryte okno 15),
      - konsument WMI: Medium, wynik 50 (CommandLineEventConsumer 40 + wyzwalacz na start procesu 10);
        samo polecenie 'cmd.exe /c echo' jest nieszkodliwe, wiec nie podbija oceny.

    Technika Tarrask (usuniecie wartosci SD w TaskCache\Tree) wymaga konta SYSTEM, wiec nie jest
    tu odtwarzana - pokazuje ja paczka demonstracyjna (tools/New-DemoPackage.ps1).

.PARAMETER Force
    Pomija pytanie o potwierdzenie.

.EXAMPLE
    # PowerShell uruchomiony jako administrator, na maszynie testowej
    .\tools\New-LabArtifacts.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$taskPath = '\FT-Lab\'
$taskName = 'FT-Lab-Updater'
$wmiNamespace = 'root/subscription'

if ($Force) { $ConfirmPreference = 'None' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Utworzenie testowych artefaktow persystencji (tylko maszyna laboratoryjna)')) {
    return
}

# ------------------------------------------------------------------ 1. ukryte zadanie z -EncodedCommand
$payload = "Write-Output 'forensic-triage-lab'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -EncodedCommand $encoded"
$trigger = New-ScheduledTaskTrigger -Once -At ([DateTime]'2099-01-01T03:00:00')
$settings = New-ScheduledTaskSettingsSet -Hidden
Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings `
    -Description 'Forensic Triage lab artifact - safe to delete' -Force | Out-Null
Write-Host "[+] Zadanie $taskPath$taskName utworzone (Hidden, -EncodedCommand)" -ForegroundColor Green

# ------------------------------------------------------------------ 2. subskrypcja WMI
$filter = New-CimInstance -Namespace $wmiNamespace -ClassName '__EventFilter' -Property @{
    Name           = 'FT_Lab_Filter'
    EventNamespace = 'root/cimv2'
    QueryLanguage  = 'WQL'
    Query          = "SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'ft-lab-never.exe'"
}
$consumer = New-CimInstance -Namespace $wmiNamespace -ClassName 'CommandLineEventConsumer' -Property @{
    Name                = 'FT_Lab_Consumer'
    CommandLineTemplate = 'cmd.exe /c echo forensic-triage-lab'
}
New-CimInstance -Namespace $wmiNamespace -ClassName '__FilterToConsumerBinding' -Property @{
    Filter   = [Ref]$filter
    Consumer = [Ref]$consumer
} | Out-Null
Write-Host '[+] Subskrypcja WMI FT_Lab_Filter -> FT_Lab_Consumer utworzona' -ForegroundColor Green

Write-Host ''
Write-Host 'Gotowe. Uruchom teraz kolektor, a po tescie: .\tools\Remove-LabArtifacts.ps1' -ForegroundColor Cyan
