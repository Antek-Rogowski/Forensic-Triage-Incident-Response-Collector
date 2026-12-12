$script:TaskCacheRoot = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'

function Get-ScheduledTaskArtifact {
    <#
    .SYNOPSIS
        Zbiera zadania harmonogramu z trzech zrodel i wykrywa zadania ukryte lub podejrzane.
    .DESCRIPTION
        Zrodla:
          1. surowe pliki XML z C:\Windows\System32\Tasks (kopiowane do raw\Tasks),
          2. rejestr TaskCache\Tree i TaskCache\Tasks (tu zostaja slady, nawet gdy XML usunieto),
          3. API Harmonogramu zadan (Get-ScheduledTask) - do porownania, co widzi administrator.
        Wykrywane techniki ukrywania:
          - <Hidden>true</Hidden> w XML,
          - usuniety wpis SD w TaskCache\Tree (technika "Tarrask" - zadanie niewidoczne w schtasks i GUI),
          - Index = 0 w TaskCache\Tree,
          - zadanie w rejestrze bez pliku XML (albo odwrotnie),
          - zadanie nieobecne w wynikach API, choc jest w rejestrze.
        Kazde zadanie dostaje ocene ryzyka (Measure-SuspiciousCommand) z lista powodow.
    .PARAMETER RawEvidencePath
        Katalog, do ktorego kopiowane sa pliki XML zadan.
    #>
    [CmdletBinding()]
    param(
        [string]$RawEvidencePath
    )

    Import-TriageNativeType -Name RegistryNative
    $tasks = @{} # klucz: sciezka zadania malymi literami

    # --- Zrodlo 1: pliki XML ---
    $tasksDir = Join-Path $env:SystemRoot 'System32\Tasks'
    $xmlFailures = 0
    if (Test-Path -LiteralPath $tasksDir) {
        $files = @(Get-ChildItem -LiteralPath $tasksDir -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable listErrors)
        if ($listErrors) { $xmlFailures += $listErrors.Count }

        foreach ($file in $files) {
            $taskPath = '\' + $file.FullName.Substring($tasksDir.Length).TrimStart('\')
            try {
                $parsed = ConvertFrom-TaskXml -Path $file.FullName -TaskPath $taskPath
                $entry = Get-TaskEntry -Table $tasks -TaskPath $taskPath
                $entry.Xml = $parsed
                $entry.XmlModifiedUtc = ConvertTo-IsoUtc $file.LastWriteTimeUtc

                if ($RawEvidencePath) {
                    $dest = Join-Path (Join-Path $RawEvidencePath 'Tasks') $taskPath.TrimStart('\')
                    [void](Copy-RawEvidence -SourcePath $file.FullName -DestinationPath $dest)
                }
            }
            catch {
                $xmlFailures++
                Write-Verbose "Zadanie $taskPath : $($_.Exception.Message)"
            }
        }
    }
    if ($xmlFailures -gt 0) {
        Write-Warning "Nie odczytano $xmlFailures plikow/katalogow w $tasksDir (brak uprawnien lub uszkodzony XML)."
    }

    # --- Zrodlo 2: rejestr TaskCache ---
    $registryEntries = @(Get-TaskCacheEntry)
    foreach ($reg in $registryEntries) {
        $entry = Get-TaskEntry -Table $tasks -TaskPath $reg.TaskPath
        $entry.Registry = $reg
    }
    if ($registryEntries.Count -eq 0) {
        Write-Warning 'Nie odczytano zadnych wpisow TaskCache\Tree (brak uprawnien?) - wykrywanie techniki Tarrask niedostepne.'
    }

    # --- Zrodlo 3: API Harmonogramu ---
    # Bez uprawnien administratora API zwraca tylko czesc zadan - porownanie dawaloby falszywe alarmy
    $apiPaths = $null
    if (-not (Test-TriageIsAdministrator)) {
        Write-Verbose 'Pominieto porownanie z Get-ScheduledTask (brak uprawnien administratora).'
    }
    elseif (Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue) {
        try {
            $apiPaths = @{}
            foreach ($t in (Get-ScheduledTask -ErrorAction Stop)) {
                $apiPaths[($t.TaskPath + $t.TaskName).ToLowerInvariant()] = $true
            }
        }
        catch {
            $apiPaths = $null
            Write-Warning "Get-ScheduledTask nie powiodlo sie: $($_.Exception.Message)"
        }
    }

    # --- Laczenie i ocena ---
    foreach ($key in ($tasks.Keys | Sort-Object)) {
        $entry = $tasks[$key]
        Get-TaskRiskRecord -Entry $entry -ApiPaths $apiPaths
    }
}

function Get-TaskEntry {
    <#
    .SYNOPSIS
        Zwraca (tworzac w razie potrzeby) wpis zbiorczy dla danej sciezki zadania.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Table,
        [Parameter(Mandatory = $true)][string]$TaskPath
    )
    $key = $TaskPath.ToLowerInvariant()
    if (-not $Table.ContainsKey($key)) {
        $Table[$key] = @{ TaskPath = $TaskPath; Xml = $null; XmlModifiedUtc = $null; Registry = $null }
    }
    return $Table[$key]
}

function ConvertFrom-TaskXml {
    <#
    .SYNOPSIS
        Parsuje definicje zadania harmonogramu (XML w formacie Task Scheduler 2.0).
    .DESCRIPTION
        Parser jest odporny na XXE (DTD wylaczone, brak XmlResolver) i nie zalezy od przestrzeni
        nazw (uzywa local-name()), wiec dziala tez na recznie spreparowanych plikach.
    .PARAMETER Path
        Sciezka pliku XML.
    .PARAMETER Xml
        Tresc XML (alternatywa dla -Path, uzywana w testach).
    .PARAMETER TaskPath
        Sciezka zadania w Harmonogramie, np. '\Microsoft\Windows\Defrag\ScheduledDefrag'.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')][string]$Path,
        [Parameter(Mandatory = $true, ParameterSetName = 'Xml')][string]$Xml,
        [string]$TaskPath = ''
    )

    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null

    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $reader = [System.Xml.XmlReader]::Create($stream, $settings)
            try { $doc.Load($reader) } finally { $reader.Dispose() }
        }
        finally { $stream.Dispose() }
    }
    else {
        $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($Xml)), $settings)
        try { $doc.Load($reader) } finally { $reader.Dispose() }
    }

    # Pomocnicze: tekst pierwszego wezla pasujacego do sciezki (bez przestrzeni nazw)
    $getText = {
        param([string]$xpath)
        $node = $doc.SelectSingleNode($xpath)
        if ($node) { return $node.InnerText.Trim() }
        return $null
    }

    $actions = New-Object System.Collections.Generic.List[string]
    $execCommand = $null
    $execArguments = $null
    $comClassId = $null
    foreach ($action in $doc.SelectNodes("//*[local-name()='Actions']/*")) {
        switch ($action.LocalName) {
            'Exec' {
                $cmdNode = $action.SelectSingleNode("*[local-name()='Command']")
                $argNode = $action.SelectSingleNode("*[local-name()='Arguments']")
                $cmd = ''; $arg = ''
                if ($cmdNode) { $cmd = $cmdNode.InnerText.Trim() }
                if ($argNode) { $arg = $argNode.InnerText.Trim() }
                if (-not $execCommand) { $execCommand = $cmd; $execArguments = $arg }
                $actions.Add(("Exec: {0} {1}" -f $cmd, $arg).Trim())
            }
            'ComHandler' {
                $clsNode = $action.SelectSingleNode("*[local-name()='ClassId']")
                $dataNode = $action.SelectSingleNode("*[local-name()='Data']")
                $cls = ''; $data = ''
                if ($clsNode) { $cls = $clsNode.InnerText.Trim() }
                if ($dataNode) { $data = $dataNode.InnerText.Trim() }
                if (-not $comClassId) { $comClassId = $cls }
                $actions.Add(("ComHandler: {0} {1}" -f $cls, $data).Trim())
            }
            default {
                $actions.Add("$($action.LocalName): $($action.InnerText.Trim())")
            }
        }
    }

    $triggers = @($doc.SelectNodes("//*[local-name()='Triggers']/*") | ForEach-Object { $_.LocalName })

    $hiddenText = & $getText "//*[local-name()='Settings']/*[local-name()='Hidden']"
    $enabledText = & $getText "//*[local-name()='Settings']/*[local-name()='Enabled']"

    [pscustomobject][ordered]@{
        TaskPath         = $TaskPath
        Uri              = & $getText "//*[local-name()='RegistrationInfo']/*[local-name()='URI']"
        Author           = & $getText "//*[local-name()='RegistrationInfo']/*[local-name()='Author']"
        Description      = & $getText "//*[local-name()='RegistrationInfo']/*[local-name()='Description']"
        RegistrationDate = & $getText "//*[local-name()='RegistrationInfo']/*[local-name()='Date']"
        Hidden           = ($hiddenText -eq 'true')
        Enabled          = ($enabledText -ne 'false') # domyslnie zadanie jest wlaczone
        UserId           = & $getText "//*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId']"
        GroupId          = & $getText "//*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='GroupId']"
        RunLevel         = & $getText "//*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='RunLevel']"
        LogonType        = & $getText "//*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='LogonType']"
        Triggers         = $triggers
        Actions          = $actions.ToArray()
        ExecCommand      = $execCommand
        ExecArguments    = $execArguments
        ComClassId       = $comClassId
    }
}

function Get-TaskCacheEntry {
    <#
    .SYNOPSIS
        Czyta zadania z rejestru TaskCache\Tree (struktura folderow) i TaskCache\Tasks (szczegoly).
    #>
    [CmdletBinding()]
    param()

    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    $tree = $null
    try {
        $tree = $hklm.OpenSubKey("$script:TaskCacheRoot\Tree")
    }
    catch {
        Write-Verbose "TaskCache\Tree: $($_.Exception.Message)"
    }
    if (-not $tree) { return }

    # Przechodzenie drzewa iteracyjnie (stos), bez rekurencji
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{ Key = $tree; Path = '' })
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $key = $item.Key
        try {
            $id = $key.GetValue('Id')
            if ($id) {
                $index = $key.GetValue('Index')
                $sd = $key.GetValue('SD')
                $details = Get-TaskCacheTaskDetail -TaskId ([string]$id)

                [pscustomobject][ordered]@{
                    TaskPath             = $item.Path
                    TaskId               = [string]$id
                    Index                = $index
                    HasSecurityDescriptor = ($null -ne $sd)
                    HasTaskDefinition    = $details.Exists
                    RegistryLastWriteUtc =ConvertTo-IsoUtc ([ForensicTriage.Native.RegistryNative]::GetLastWriteTimeUtc($key))
                    RegisteredPath       = $details.Path
                    ActionsFromRegistry  = $details.Actions
                    CreatedUtc           = $details.CreatedUtc
                    LastRunUtc           = $details.LastRunUtc
                    LastSuccessfulRunUtc = $details.LastSuccessfulRunUtc
                }
            }

            foreach ($subName in $key.GetSubKeyNames()) {
                try {
                    $sub = $key.OpenSubKey($subName)
                    if ($sub) { $stack.Push(@{ Key = $sub; Path = "$($item.Path)\$subName" }) }
                }
                catch {
                    Write-Verbose "TaskCache\Tree$($item.Path)\$subName : $($_.Exception.Message)"
                }
            }
        }
        finally {
            $key.Close()
        }
    }
}

function Get-TaskCacheTaskDetail {
    <#
    .SYNOPSIS
        Odczytuje TaskCache\Tasks\{Id}: sciezke, akcje (binarne) i DynamicInfo (czasy utworzenia/uruchomienia).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$TaskId)

    $result = @{ Exists = $false; Path = $null; Actions = $null; CreatedUtc = $null; LastRunUtc = $null; LastSuccessfulRunUtc = $null }
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$script:TaskCacheRoot\Tasks\$TaskId")
        if (-not $key) { return $result }
        $result.Exists = $true
        $result.Path = [string]$key.GetValue('Path')

        $actionsBlob = $key.GetValue('Actions')
        if ($actionsBlob -is [byte[]]) {
            $result.Actions = ConvertFrom-TaskActionBlob -Bytes $actionsBlob
        }

        # DynamicInfo (Win10+): [0] wersja, [4] utworzenie, [12] ostatnie uruchomienie, [28] ostatni sukces
        $dynamic = $key.GetValue('DynamicInfo')
        if ($dynamic -is [byte[]]) {
            $result.CreatedUtc = ConvertFrom-FileTimeBuffer -Bytes $dynamic -Offset 4
            $result.LastRunUtc = ConvertFrom-FileTimeBuffer -Bytes $dynamic -Offset 12
            if ($dynamic.Length -ge 36) {
                $result.LastSuccessfulRunUtc = ConvertFrom-FileTimeBuffer -Bytes $dynamic -Offset 28
            }
        }
        $key.Close()
    }
    catch {
        Write-Verbose "TaskCache\Tasks\$TaskId : $($_.Exception.Message)"
    }
    return $result
}

function ConvertFrom-TaskActionBlob {
    <#
    .SYNOPSIS
        Wyciaga czytelne napisy UTF-16 z binarnej wartosci 'Actions' (TaskCache\Tasks\{Id}).
    .DESCRIPTION
        Format jest nieudokumentowany, ale polecenie, argumenty i katalog roboczy sa w nim
        zapisane jako napisy UTF-16. To pozwala odtworzyc akcje zadania, nawet gdy plik XML usunieto.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][byte[]]$Bytes,
        [int]$MinLength = 3
    )

    $strings = New-Object System.Collections.Generic.List[string]
    $current = New-Object System.Text.StringBuilder
    for ($i = 0; $i + 1 -lt $Bytes.Length; $i += 2) {
        $ch = [BitConverter]::ToChar($Bytes, $i)
        $code = [int]$ch
        if ($code -ge 0x20 -and $code -lt 0xFFFE -and -not [char]::IsControl($ch)) {
            [void]$current.Append($ch)
        }
        else {
            if ($current.Length -ge $MinLength) { $strings.Add($current.ToString()) }
            [void]$current.Clear()
        }
    }
    if ($current.Length -ge $MinLength) { $strings.Add($current.ToString()) }
    return ($strings -join ' | ')
}

function Get-TaskRiskRecord {
    <#
    .SYNOPSIS
        Laczy dane z XML, rejestru i API w jeden rekord i wylicza ocene ryzyka.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Entry,
        [AllowNull()][hashtable]$ApiPaths
    )

    $xml = $Entry.Xml
    $reg = $Entry.Registry
    $isMicrosoft = $Entry.TaskPath -like '\Microsoft\*'

    $score = 0
    $reasons = New-Object System.Collections.Generic.List[string]

    # Pozostalosc: klucz w TaskCache\Tree bez definicji w TaskCache\Tasks i bez pliku XML.
    # Zostawiaja je np. aktualizacje Windows, ktore usuwaja zadania. Takie zadanie nie moze sie uruchomic,
    # wiec nie oceniamy go jak ukrytego zadania (Index=0 i brak w API sa tu normalne).
    $isRemnant = $false
    if ($reg -and -not $xml -and $reg.PSObject.Properties['HasTaskDefinition']) {
        $isRemnant = -not $reg.HasTaskDefinition
    }

    $source = 'Xml+Registry'
    if ($xml -and -not $reg) { $source = 'XmlOnly' }
    if ($reg -and -not $xml) { $source = 'RegistryOnly' }
    if ($isRemnant) { $source = 'RegistryRemnant' }

    if ($xml -and $xml.Hidden) {
        if ($isMicrosoft) { $score += 5 } else { $score += 20 }
        $reasons.Add('Hidden=true w definicji XML')
    }
    if ($reg) {
        if (-not $reg.HasSecurityDescriptor) {
            $score += 50
            $reasons.Add('Brak wartosci SD w TaskCache\Tree (technika Tarrask - zadanie niewidoczne w schtasks/GUI)')
        }
    }
    if ($isRemnant) {
        if (-not $isMicrosoft) { $score += 10 }
        $reasons.Add('Pozostalosc w TaskCache\Tree bez definicji zadania i pliku XML (zadanie nie moze sie uruchomic)')
    }
    elseif ($reg) {
        if ($null -ne $reg.Index -and [int]$reg.Index -eq 0) {
            $score += 25
            $reasons.Add('Index=0 w TaskCache\Tree (zadanie ukryte)')
        }
        if ($null -ne $ApiPaths -and -not $ApiPaths.ContainsKey($Entry.TaskPath.ToLowerInvariant())) {
            $score += 20
            $reasons.Add('Zadanie nie jest widoczne przez API Harmonogramu (Get-ScheduledTask)')
        }
    }
    if ($source -eq 'RegistryOnly') {
        $score += 30
        $reasons.Add('Zadanie zarejestrowane w rejestrze, ale brak pliku XML')
    }
    if ($source -eq 'XmlOnly' -and $null -ne $ApiPaths) {
        $score += 10
        $reasons.Add('Plik XML bez wpisu w TaskCache (zadanie niezarejestrowane)')
    }
    if (-not $isMicrosoft) {
        $score += 5
        $reasons.Add('Zadanie spoza folderu \Microsoft\')
        if ($xml -and $xml.ComClassId) {
            $score += 15
            $reasons.Add('Akcja ComHandler poza folderem Microsoft')
        }
        if ($xml -and ($xml.UserId -match 'S-1-5-18|SYSTEM' -or $xml.RunLevel -eq 'HighestAvailable')) {
            $score += 10
            $reasons.Add('Uruchamiane jako SYSTEM / z najwyzszymi uprawnieniami')
        }
    }

    # Polecenie do analizy heurystycznej: z XML, a gdy go brak - napisy z binarnych akcji w rejestrze
    $commandText = ''
    if ($xml) { $commandText = ($xml.Actions -join ' ') }
    if ($reg -and $reg.ActionsFromRegistry) { $commandText = "$commandText $($reg.ActionsFromRegistry)" }
    $risk = Measure-SuspiciousCommand -CommandLine $commandText -BaseScore $score -BaseReasons $reasons.ToArray()

    # Przecinek zapobiega "rozwinieciu" tablic (np. 1-elementowa lista wyzwalaczy zostaje tablica)
    $p = { param($obj, $name) if ($obj) { , ($obj.$name) } else { $null } }

    [pscustomobject][ordered]@{
        TaskPath             = $Entry.TaskPath
        Source               = $source
        Enabled              = & $p $xml 'Enabled'
        Hidden               = & $p $xml 'Hidden'
        Author               = & $p $xml 'Author'
        Description          = & $p $xml 'Description'
        RegistrationDate     = & $p $xml 'RegistrationDate'
        UserId               = & $p $xml 'UserId'
        RunLevel             = & $p $xml 'RunLevel'
        Triggers             = & $p $xml 'Triggers'
        Actions              = & $p $xml 'Actions'
        ActionsFromRegistry  = & $p $reg 'ActionsFromRegistry'
        TaskId               = & $p $reg 'TaskId'
        TreeIndex            = & $p $reg 'Index'
        TreeHasSD            = & $p $reg 'HasSecurityDescriptor'
        CreatedUtc           = & $p $reg 'CreatedUtc'
        LastRunUtc           = & $p $reg 'LastRunUtc'
        LastSuccessfulRunUtc = & $p $reg 'LastSuccessfulRunUtc'
        XmlModifiedUtc       = $Entry.XmlModifiedUtc
        RegistryLastWriteUtc = & $p $reg 'RegistryLastWriteUtc'
        IsMicrosoft          = $isMicrosoft
        RiskScore            = $risk.Score
        RiskLevel            = $risk.Level
        RiskReasons          = $risk.Reasons
    }
}
