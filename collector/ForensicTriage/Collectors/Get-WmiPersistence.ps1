# Wpisy WMI instalowane przez sam Windows - oznaczamy je jako KnownGood, zeby nie zaszumialy wynikow
$script:WmiKnownGood = @(
    'SCM Event Log Filter', 'SCM Event Log Consumer',
    'BVTFilter', 'BVTConsumer'
)

function Get-WmiPersistence {
    <#
    .SYNOPSIS
        Wyszukuje trwale subskrypcje zdarzen WMI (WMI Permanent Event Consumers).
    .DESCRIPTION
        Trwala subskrypcja to trojka obiektow:
          __EventFilter (zapytanie WQL - "kiedy"),
          __EventConsumer (np. CommandLineEventConsumer / ActiveScriptEventConsumer - "co uruchomic"),
          __FilterToConsumerBinding (powiazanie obu).
        Funkcja przeszukuje root\subscription oraz pozostale przestrzenie nazw (atakujacy czasem
        uzywaja np. root\default), laczy obiekty w pary i ocenia ryzyko.
        Zwracane sa takze filtry i konsumenci "osieroceni" (bez powiazania).
    .PARAMETER MaxNamespaceDepth
        Jak gleboko schodzic w drzewie przestrzeni nazw WMI.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(0, 10)]
        [int]$MaxNamespaceDepth = 4
    )

    if (-not (Get-Command -Name Get-CimInstance -ErrorAction SilentlyContinue)) {
        throw 'Get-CimInstance jest niedostepne w tym srodowisku.'
    }

    # WMI celowo opoznia odpowiedz "Access denied" (~5 s na zapytanie), wiec bez uprawnien
    # administratora pelny skan trwalby minuty. Wtedy sprawdzamy tylko typowe lokalizacje.
    if (-not (Test-TriageIsAdministrator) -and $MaxNamespaceDepth -gt 0) {
        Write-Warning 'Brak uprawnien administratora: sprawdzono tylko root\subscription i root\default (pelny skan przestrzeni nazw wymaga administratora).'
        $MaxNamespaceDepth = 0
    }

    # Jedna sesja DCOM dla wszystkich zapytan (dziala bez uslugi WinRM)
    $session = New-CimSession -SessionOption (New-CimSessionOption -Protocol Dcom) -ErrorAction Stop
    try {
        $namespaces = @(Get-WmiNamespaceList -MaxDepth $MaxNamespaceDepth -CimSession $session)
        Write-TriageLog -Level Debug -Step 'Wmi' -Message "Przestrzenie nazw do sprawdzenia: $($namespaces.Count)"

        foreach ($ns in $namespaces) {
            try {
                # Najpierw konsumenci: jesli zapytanie sie nie uda, pomijamy reszte dla tej przestrzeni
                $consumers = @(Get-CimInstance -CimSession $session -Namespace $ns -ClassName '__EventConsumer' -ErrorAction Stop)
                $filters = @(Get-CimInstance -CimSession $session -Namespace $ns -ClassName '__EventFilter' -ErrorAction Stop)
                $bindings = @(Get-CimInstance -CimSession $session -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)
            }
            catch {
                # Przestrzen bez klas subskrypcji albo brak dostepu - to normalne, nie przerywamy
                Write-TriageLog -Level Debug -Step 'Wmi' -Message "$ns : $($_.Exception.Message)"
                continue
            }

            if (($bindings.Count + $filters.Count + $consumers.Count) -eq 0) { continue }
            Resolve-WmiSubscription -Namespace $ns -Filters $filters -Consumers $consumers -Bindings $bindings
        }
    }
    finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

function Get-WmiNamespaceList {
    <#
    .SYNOPSIS
        Zwraca liste dostepnych przestrzeni nazw WMI (zawsze root\subscription i root\default).
    .DESCRIPTION
        Przechodzenie wszerz (kolejka). Przestrzen, ktora odmowila dostepu przy wyliczaniu,
        nie trafia na liste - nie ma sensu pytac jej ponownie o subskrypcje (kazda odmowa kosztuje ~5 s).
    #>
    [CmdletBinding()]
    param(
        [int]$MaxDepth = 4,
        [Parameter(Mandatory = $true)]$CimSession
    )

    $result = New-Object System.Collections.Generic.List[string]
    $result.Add('root\subscription')
    $result.Add('root\default')

    if ($MaxDepth -le 0) { return $result.ToArray() }

    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@{ Name = 'root'; Depth = 0 })
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        try {
            $children = @(Get-CimInstance -CimSession $CimSession -Namespace $item.Name -ClassName '__NAMESPACE' -ErrorAction Stop)
        }
        catch {
            [void]$result.Remove($item.Name) # brak dostepu - pomijamy te przestrzen
            continue
        }
        if ($item.Depth -ge $MaxDepth) { continue }
        foreach ($child in $children) {
            $full = "$($item.Name)\$($child.Name)"
            if (-not $result.Contains($full)) { $result.Add($full) }
            $queue.Enqueue(@{ Name = $full; Depth = $item.Depth + 1 })
        }
    }
    return $result.ToArray()
}

function Get-WmiConsumerPayload {
    <#
    .SYNOPSIS
        Zwraca "ladunek" konsumenta: polecenie, skrypt albo inna istotna tresc.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)]$Consumer)

    $props = @{}
    foreach ($p in $Consumer.CimInstanceProperties) { $props[$p.Name] = $p.Value }
    $class = $Consumer.CimClass.CimClassName

    switch ($class) {
        'CommandLineEventConsumer' {
            return (@($props['ExecutablePath'], $props['CommandLineTemplate']) | Where-Object { $_ }) -join ' '
        }
        'ActiveScriptEventConsumer' {
            $text = $props['ScriptText']
            if (-not $text) { $text = "ScriptFile: $($props['ScriptFileName'])" }
            return "[$($props['ScriptingEngine'])] $text"
        }
        'LogFileEventConsumer' { return "File: $($props['Filename']) Text: $($props['Text'])" }
        'NTEventLogEventConsumer' { return "Source: $($props['SourceName']) EventID: $($props['EventID'])" }
        'SMTPEventConsumer' { return "To: $($props['ToLine']) Subject: $($props['Subject'])" }
        default { return '' }
    }
}

function ConvertTo-SidString {
    <#
    .SYNOPSIS
        Zamienia SID zapisany jako tablica bajtow (CreatorSID) na tekst S-1-5-...
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()]$Bytes)
    if ($null -eq $Bytes) { return $null }
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier([byte[]]$Bytes, 0)
        return $sid.Value
    }
    catch {
        return $null
    }
}

function Resolve-WmiSubscription {
    <#
    .SYNOPSIS
        Laczy filtry, konsumentow i powiazania w rekordy z ocena ryzyka (funkcja czysta - latwa do testow).
    .PARAMETER Filters
        Obiekty __EventFilter (Name, Query, QueryLanguage, CreatorSID).
    .PARAMETER Consumers
        Obiekty __EventConsumer (Name, CimClass, wlasciwosci zalezne od klasy).
    .PARAMETER Bindings
        Obiekty __FilterToConsumerBinding (Filter, Consumer - referencje z kluczem Name).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Namespace,
        [AllowEmptyCollection()][object[]]$Filters = @(),
        [AllowEmptyCollection()][object[]]$Consumers = @(),
        [AllowEmptyCollection()][object[]]$Bindings = @()
    )

    $filterByName = @{}
    foreach ($f in $Filters) { $filterByName[[string]$f.Name] = $f }
    $consumerByKey = @{}
    foreach ($c in $Consumers) { $consumerByKey["$($c.CimClass.CimClassName)|$($c.Name)"] = $c }

    $usedFilters = @{}
    $usedConsumers = @{}

    foreach ($b in $Bindings) {
        $filterName = [string]$b.Filter.Name
        $consumerKey = "$($b.Consumer.CimClass.CimClassName)|$($b.Consumer.Name)"
        $filter = $filterByName[$filterName]
        $consumer = $consumerByKey[$consumerKey]
        if ($filter) { $usedFilters[$filterName] = $true }
        if ($consumer) { $usedConsumers[$consumerKey] = $true }

        ConvertTo-WmiPersistenceRecord -Namespace $Namespace -Type 'Binding' -Filter $filter -Consumer $consumer `
            -FilterName $filterName -ConsumerName ([string]$b.Consumer.Name) -ConsumerType $b.Consumer.CimClass.CimClassName
    }

    foreach ($name in $filterByName.Keys) {
        if (-not $usedFilters.ContainsKey($name)) {
            ConvertTo-WmiPersistenceRecord -Namespace $Namespace -Type 'OrphanFilter' -Filter $filterByName[$name] -FilterName $name
        }
    }
    foreach ($key in $consumerByKey.Keys) {
        if (-not $usedConsumers.ContainsKey($key)) {
            $c = $consumerByKey[$key]
            ConvertTo-WmiPersistenceRecord -Namespace $Namespace -Type 'OrphanConsumer' -Consumer $c `
                -ConsumerName ([string]$c.Name) -ConsumerType $c.CimClass.CimClassName
        }
    }
}

function ConvertTo-WmiPersistenceRecord {
    <#
    .SYNOPSIS
        Buduje jeden rekord wyniku z ocena ryzyka.
    #>
    [CmdletBinding()]
    param(
        [string]$Namespace,
        [string]$Type,
        $Filter,
        $Consumer,
        [string]$FilterName,
        [string]$ConsumerName,
        [string]$ConsumerType
    )

    $query = $null; $language = $null; $filterSid = $null
    if ($Filter) {
        $query = [string]$Filter.Query
        $language = [string]$Filter.QueryLanguage
        $filterSid = ConvertTo-SidString $Filter.CreatorSID
    }
    $payload = $null; $consumerSid = $null
    if ($Consumer) {
        $payload = Get-WmiConsumerPayload -Consumer $Consumer
        $consumerSid = ConvertTo-SidString $Consumer.CreatorSID
    }

    $knownGood = ($script:WmiKnownGood -contains $FilterName -or $script:WmiKnownGood -contains $ConsumerName) -and
                 ($ConsumerType -notin @('CommandLineEventConsumer', 'ActiveScriptEventConsumer'))

    $score = 0
    $reasons = New-Object System.Collections.Generic.List[string]
    if (-not $knownGood) {
        if ($ConsumerType -eq 'CommandLineEventConsumer') { $score += 40; $reasons.Add('CommandLineEventConsumer uruchamia polecenie') }
        if ($ConsumerType -eq 'ActiveScriptEventConsumer') { $score += 45; $reasons.Add('ActiveScriptEventConsumer wykonuje skrypt VBS/JS') }
        if ($Type -eq 'Binding' -and $Namespace -ne 'root\subscription') { $score += 15; $reasons.Add("Subskrypcja w nietypowej przestrzeni nazw ($Namespace)") }
        if ($Type -eq 'Binding' -and (-not $Filter -or -not $Consumer)) { $score += 10; $reasons.Add('Powiazanie wskazuje na nieistniejacy filtr lub konsumenta') }
        if ($query -match 'Win32_PerfFormattedData|SystemUpTime') { $score += 15; $reasons.Add('Wyzwalacz oparty o czas pracy systemu (typowy dla malware)') }
        if ($query -match '__TimerEvent|Win32_LocalTime|Win32_UTCTime') { $score += 10; $reasons.Add('Wyzwalacz czasowy') }
        if ($query -match 'Win32_ProcessStartTrace|__InstanceCreationEvent.*Win32_Process') { $score += 10; $reasons.Add('Wyzwalacz na start procesu') }
        if ($query -match 'Win32_LogonSession|Win32_LoggedOnUser') { $score += 10; $reasons.Add('Wyzwalacz na logowanie uzytkownika') }
    }

    $risk = Measure-SuspiciousCommand -CommandLine $payload -BaseScore $score -BaseReasons $reasons.ToArray()
    if ($knownGood) {
        $risk = [pscustomobject]@{ Score = 0; Level = 'Info'; Reasons = @('Znany wpis systemu Windows') }
    }

    [pscustomobject][ordered]@{
        Namespace     = $Namespace
        Type          = $Type
        FilterName    = $FilterName
        Query         = $query
        QueryLanguage = $language
        ConsumerType  = $ConsumerType
        ConsumerName  = $ConsumerName
        Payload       = $payload
        CreatorSid    = @($filterSid, $consumerSid | Where-Object { $_ } | Select-Object -Unique) -join ', '
        KnownGood     = $knownGood
        RiskScore     = $risk.Score
        RiskLevel     = $risk.Level
        RiskReasons   = $risk.Reasons
    }
}
