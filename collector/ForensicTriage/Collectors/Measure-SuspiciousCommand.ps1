# Reguly heurystyczne uzywane do oceny polecen w zadaniach harmonogramu i konsumentach WMI.
# Kazda regula: wzorzec (regex, bez rozrozniania wielkosci liter), punkty i czytelny powod.
# Lista jest celowo prosta i jawna - latwo ja rozszerzyc lub obnizyc wage reguly.
$script:SuspiciousCommandRules = @(
    @{ Pattern = '\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{16,}'; Score = 40; Reason = 'PowerShell -EncodedCommand (zakodowany skrypt)' }
    @{ Pattern = '\b(iex|invoke-expression)\b'; Score = 30; Reason = 'Invoke-Expression (wykonanie dynamicznego kodu)' }
    @{ Pattern = 'downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer'; Score = 30; Reason = 'Pobieranie danych z sieci' }
    @{ Pattern = 'frombase64string'; Score = 25; Reason = 'Dekodowanie Base64 w linii polecen' }
    @{ Pattern = '\s-w(i|in|ind|indo|indow|indows|indowst\w*)?\s+h(i|id|idd|idde|idden)?\b'; Score = 15; Reason = 'Ukryte okno (-WindowStyle Hidden)' }
    @{ Pattern = '-ex(e|ec|ecu|ecut\w*)?\s+bypass'; Score = 15; Reason = 'Obejscie ExecutionPolicy' }
    @{ Pattern = '\bmshta(\.exe)?\b'; Score = 30; Reason = 'LOLBin: mshta' }
    @{ Pattern = 'rundll32(\.exe)?.{0,40}javascript:'; Score = 40; Reason = 'LOLBin: rundll32 z JavaScript' }
    @{ Pattern = '\brundll32(\.exe)?\b'; Score = 15; Reason = 'LOLBin: rundll32' }
    @{ Pattern = 'regsvr32(\.exe)?.{0,60}(/i:\s*https?:|scrobj)'; Score = 40; Reason = 'LOLBin: regsvr32 (Squiblydoo)' }
    @{ Pattern = 'certutil(\.exe)?.{0,40}(-urlcache|-decode|-decodehex)'; Score = 35; Reason = 'LOLBin: certutil pobiera/dekoduje plik' }
    @{ Pattern = 'bitsadmin(\.exe)?.{0,40}/transfer'; Score = 30; Reason = 'LOLBin: bitsadmin /transfer' }
    @{ Pattern = '\b(wscript|cscript)(\.exe)?\b'; Score = 20; Reason = 'Windows Script Host (wscript/cscript)' }
    @{ Pattern = '\b(msbuild|installutil|cmstp|regasm|regsvcs)(\.exe)?\b'; Score = 25; Reason = 'LOLBin: wykonanie kodu przez narzedzie .NET/instalator' }
    @{ Pattern = 'wmic(\.exe)?.{0,40}process\s+call\s+create'; Score = 25; Reason = 'Tworzenie procesu przez WMIC' }
    @{ Pattern = 'https?://\d{1,3}(\.\d{1,3}){3}'; Score = 25; Reason = 'URL z surowym adresem IP' }
    @{ Pattern = 'https?://'; Score = 10; Reason = 'Zawiera adres URL' }
    @{ Pattern = '\\appdata\\|%appdata%|%localappdata%'; Score = 15; Reason = 'Plik w profilu uzytkownika (AppData)' }
    @{ Pattern = '\\temp\\|%temp%|%tmp%'; Score = 20; Reason = 'Plik w katalogu tymczasowym' }
    @{ Pattern = '\\users\\public\\|\\programdata\\[^\\]+\.(exe|dll|ps1|vbs|js|bat)'; Score = 20; Reason = 'Plik wykonywalny w katalogu zapisywalnym dla wszystkich' }
    @{ Pattern = '\$recycle\.bin|\\perflogs\\'; Score = 25; Reason = 'Nietypowa lokalizacja (Recycle Bin / PerfLogs)' }
    @{ Pattern = '\.(hta|vbs|vbe|jse?|wsf)\b'; Score = 15; Reason = 'Skrypt (hta/vbs/js/wsf)' }
    @{ Pattern = '[A-Za-z0-9+/]{120,}={0,2}'; Score = 20; Reason = 'Dlugi blok Base64' }
)

function Measure-SuspiciousCommand {
    <#
    .SYNOPSIS
        Ocenia linie polecen pod katem typowych technik atakujacych (heurystyka punktowa).
    .DESCRIPTION
        Sumuje punkty pasujacych regul (maks. 100) i zwraca poziom ryzyka z lista powodow.
        To heurystyka do priorytetyzacji pracy analityka, a nie detektor malware.
    .PARAMETER CommandLine
        Polecenie z argumentami (np. Command + Arguments z zadania).
    .PARAMETER BaseScore
        Punkty dodane z zewnatrz (np. za ukryte zadanie).
    .PARAMETER BaseReasons
        Powody odpowiadajace BaseScore.
    .EXAMPLE
        Measure-SuspiciousCommand -CommandLine 'powershell -w hidden -enc SQBFAFgA...'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$CommandLine,

        [int]$BaseScore = 0,

        [string[]]$BaseReasons = @()
    )

    $score = $BaseScore
    $reasons = New-Object System.Collections.Generic.List[string]
    foreach ($r in $BaseReasons) { if ($r) { $reasons.Add($r) } }

    if ($CommandLine) {
        # Spacja na poczatku pozwala regulom z '\s-' trafiac takze w pierwszy argument
        $text = ' ' + $CommandLine
        foreach ($rule in $script:SuspiciousCommandRules) {
            if ($text -match $rule.Pattern) {
                $score += $rule.Score
                $reasons.Add($rule.Reason)
            }
        }
    }

    if ($score -gt 100) { $score = 100 }

    [pscustomobject]@{
        Score   = $score
        Level   = ConvertTo-RiskLevel -Score $score
        Reasons = @($reasons)
    }
}

function ConvertTo-RiskLevel {
    <#
    .SYNOPSIS
        Zamienia wynik punktowy (0-100) na poziom: High, Medium, Low, Info.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([int]$Score)

    if ($Score -ge 70) { return 'High' }
    if ($Score -ge 40) { return 'Medium' }
    if ($Score -ge 15) { return 'Low' }
    return 'Info'
}
