function Invoke-TriageCollection {
    <#
    .SYNOPSIS
        Glowny przebieg zbierania: kolektory -> artefakty -> manifest SHA-256 -> podpis -> ZIP -> autoweryfikacja.
    .DESCRIPTION
        1. Wyszukanie certyfikatu do podpisu (przed zbieraniem - "fail fast").
        2. Utworzenie katalogu roboczego Triage_<HOST>_<czas UTC>.
        3. Uruchomienie wybranych kolektorow (kazdy w izolacji przez Invoke-TriageStep).
        4. Zapis case.json (metadane sprawy, host, statusy krokow).
        5. Utworzenie podpisanej paczki .zip i sprawdzenie jej integralnosci.
    .PARAMETER OutputPath
        Katalog, w ktorym powstanie paczka.
    .PARAMETER CaseId
        Identyfikator sprawy.
    .PARAMETER Examiner
        Osoba zbierajaca dowody.
    .PARAMETER Collectors
        Lista kolektorow: Usb, Tasks, Wmi, Prefetch, Browser.
    .PARAMETER CertificateThumbprint
        Odcisk certyfikatu z Cert:\CurrentUser\My (domyslnie wybierany automatycznie).
    .PARAMETER Certificate
        Certyfikat przekazany bezposrednio (alternatywa dla magazynu).
    .PARAMETER MaxBrowserRows
        Limit najnowszych wizyt na profil przegladarki.
    .PARAMETER KeepWorkingDirectory
        Nie usuwaj katalogu roboczego po spakowaniu.
    #>
    [CmdletBinding()]
    param(
        [string]$OutputPath = (Join-Path (Get-Location).ProviderPath 'evidence'),

        [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
        [string]$CaseId = ('CASE-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')),

        [string]$Examiner = [Environment]::UserName,

        [ValidateSet('Usb', 'Tasks', 'Wmi', 'Prefetch', 'Browser')]
        [string[]]$Collectors = @('Usb', 'Tasks', 'Wmi', 'Prefetch', 'Browser'),

        [ValidatePattern('^[0-9A-Fa-f]{40}$')]
        [string]$CertificateThumbprint,

        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [ValidateRange(1, 1000000)]
        [int]$MaxBrowserRows = 5000,

        [switch]$KeepWorkingDirectory
    )

    $started = [DateTime]::UtcNow
    $isAdmin = Test-TriageIsAdministrator
    # Nie "$isWindows" - to automatyczna zmienna tylko do odczytu w PowerShell 7
    $runningOnWindows = Test-TriageIsWindows
    $browserRowLimit = $MaxBrowserRows

    # --- 1. Certyfikat (fail fast) ---
    if (-not $Certificate) {
        $certParams = @{}
        if ($CertificateThumbprint) { $certParams.Thumbprint = $CertificateThumbprint }
        $Certificate = Get-TriageSigningCertificate @certParams
    }
    if (-not $Certificate.HasPrivateKey) {
        throw "Certyfikat $($Certificate.Thumbprint) nie ma klucza prywatnego."
    }

    # --- 2. Katalog roboczy ---
    $hostName = [Environment]::MachineName
    $safeHost = $hostName -replace '[^A-Za-z0-9_-]', '_'
    $stamp = $started.ToString('yyyyMMddTHHmmssZ')
    $packageName = "Triage_${safeHost}_$stamp"

    if (-not (Test-Path -LiteralPath $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    $OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
    $workDir = Join-Path $OutputPath $packageName
    $artifactsDir = Join-Path $workDir 'artifacts'
    $rawDir = Join-Path $workDir 'raw'
    New-Item -ItemType Directory -Path $artifactsDir, $rawDir -Force | Out-Null
    Initialize-TriageLog -Path (Join-Path $workDir 'logs\collection.jsonl')

    Write-TriageLog -Message "Sprawa $CaseId, host $hostName, badacz $Examiner"
    Write-TriageLog -Message "Katalog roboczy: $workDir"
    Write-TriageLog -Message ("Certyfikat podpisu: {0} ({1})" -f $Certificate.Subject, $Certificate.Thumbprint)
    if (-not $isAdmin) {
        Write-TriageLog -Level Warning -Message 'Brak uprawnien administratora - czesc artefaktow (Prefetch, zadania, pelny skan WMI) bedzie niedostepna.'
    }

    # Indeks artefaktow zapisywany w case.json (dla dashboardu i analityka)
    $artifactIndex = New-Object System.Collections.Generic.List[object]
    function Save-Artifact {
        param([string]$Name, [string]$Collector, [object[]]$Data, [string]$Description)
        $items = @($Data | Where-Object { $null -ne $_ })
        Export-TriageArtifact -Name $Name -InputObject $items -Directory $artifactsDir
        $artifactIndex.Add([pscustomobject][ordered]@{
                name        = $Name
                collector   = $Collector
                file        = "artifacts/$Name.json"
                records     = $items.Count
                description = $Description
            })
        return $items.Count
    }

    # --- 3. Kolektory ---
    $stepDefinitions = [ordered]@{
        Usb      = {
            $devices = @(Get-UsbDeviceHistory -RawEvidencePath $rawDir)
            $count = Save-Artifact -Name 'usb_devices' -Collector 'Usb' -Data $devices -Description 'Pamieci USB z rejestru USBSTOR (pierwsze/ostatnie podlaczenie)'
            $events = @()
            try { $events = @(Get-UsbPartitionEvent) }
            catch { Write-Warning "Dziennik Partition/Diagnostic niedostepny: $($_.Exception.Message)" }
            $count += Save-Artifact -Name 'usb_partition_events' -Collector 'Usb' -Data $events -Description 'Zdarzenia podlaczenia dyskow (Partition/Diagnostic 1006)'
            $count
        }
        Tasks    = {
            $tasks = @(Get-ScheduledTaskArtifact -RawEvidencePath $rawDir)
            Save-Artifact -Name 'scheduled_tasks' -Collector 'Tasks' -Data $tasks -Description 'Zadania harmonogramu (XML + TaskCache + API) z ocena ryzyka'
        }
        Wmi      = {
            $wmi = @(Get-WmiPersistence)
            Save-Artifact -Name 'wmi_persistence' -Collector 'Wmi' -Data $wmi -Description 'Trwale subskrypcje zdarzen WMI (filtry, konsumenci, powiazania)'
        }
        Prefetch = {
            $pf = @(Get-PrefetchArtifact -RawEvidencePath $rawDir)
            Save-Artifact -Name 'prefetch' -Collector 'Prefetch' -Data $pf -Description 'Pliki Prefetch: programy, liczba i czasy uruchomien'
        }
        Browser  = {
            $history = @(Get-BrowserHistory -RawEvidencePath $rawDir -MaxRowsPerProfile $browserRowLimit)
            Save-Artifact -Name 'browser_history' -Collector 'Browser' -Data $history -Description 'Historia odwiedzin Chrome/Edge/Brave/Firefox'
        }
    }

    $steps = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($name in $stepDefinitions.Keys) {
        if ($Collectors -notcontains $name) { continue }
        $i++
        Write-Progress -Activity 'Forensic Triage' -Status "Kolektor: $name" -PercentComplete (100 * ($i - 1) / $Collectors.Count)

        $skip = $null
        if (-not $runningOnWindows) { $skip = 'Kolektor wymaga systemu Windows' }
        $steps.Add((Invoke-TriageStep -Name $name -ScriptBlock $stepDefinitions[$name] -SkipReason $skip))
    }
    Write-Progress -Activity 'Forensic Triage' -Completed

    # --- 4. case.json ---
    $finished = [DateTime]::UtcNow
    $case = [ordered]@{
        caseId      = $CaseId
        examiner    = $Examiner
        tool        = $script:ToolName
        toolVersion = $script:ToolVersion
        host        = Get-TriageHostInfo
        collection  = [ordered]@{
            startedUtc          = ConvertTo-IsoUtc $started
            finishedUtc         = ConvertTo-IsoUtc $finished
            durationSec         = [Math]::Round(($finished - $started).TotalSeconds, 1)
            isAdministrator     = $isAdmin
            powerShellVersion   = $PSVersionTable.PSVersion.ToString()
            powerShellEdition   = [string]$PSVersionTable.PSEdition
            collectorsRequested = $Collectors
        }
        steps       = $steps.ToArray()
        artifacts   = $artifactIndex.ToArray()
    }
    $caseJson = ConvertTo-Json -InputObject $case -Depth 6
    [System.IO.File]::WriteAllText((Join-Path $workDir 'case.json'), $caseJson, (New-Object System.Text.UTF8Encoding($false)))

    # Od tej chwili log nie moze sie juz zmieniac (trafia do manifestu)
    Write-TriageLog -Message 'Tworzenie manifestu SHA-256, podpisu i archiwum...'
    Initialize-TriageLog -Path $null

    # --- 5. Paczka + autoweryfikacja ---
    $zipPath = Join-Path $OutputPath "$packageName.zip"
    $package = New-EvidencePackage -SourcePath $workDir -DestinationPath $zipPath -Certificate $Certificate -CaseId $CaseId -HostName $hostName
    Write-TriageLog -Level Success -Message ("Paczka: {0} ({1:N1} MB, {2} plikow)" -f $package.PackagePath, ($package.SizeBytes / 1MB), $package.FileCount)

    $verification = Test-EvidencePackage -Package $zipPath -ExpectedThumbprint $Certificate.Thumbprint
    if ($verification.Verdict -eq 'VERIFIED') {
        Write-TriageLog -Level Success -Message 'Autoweryfikacja paczki: VERIFIED'
        if (-not $KeepWorkingDirectory) {
            Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    else {
        Write-TriageLog -Level Error -Message "Autoweryfikacja paczki nie powiodla sie: $($verification.Problems -join '; ')"
    }

    [pscustomobject][ordered]@{
        CaseId           = $CaseId
        PackagePath      = $package.PackagePath
        Sha256           = $package.Sha256
        SizeBytes        = $package.SizeBytes
        FileCount        = $package.FileCount
        SignerThumbprint = $package.SignerThumbprint
        Verification     = $verification.Verdict
        WorkingDirectory = $workDir
        DurationSec      = [Math]::Round(([DateTime]::UtcNow - $started).TotalSeconds, 1)
        IsAdministrator  = $isAdmin
        Steps            = $steps.ToArray()
    }
}

function Get-TriageHostInfo {
    <#
    .SYNOPSIS
        Zbiera podstawowe informacje o badanym systemie (kazde pole w try - brak jednego nie przeszkadza).
    #>
    [CmdletBinding()]
    param()

    $info = [ordered]@{
        hostName      = [Environment]::MachineName
        domain        = [Environment]::UserDomainName
        currentUser   = [Environment]::UserName
        osCaption     = $null
        osVersion     = [Environment]::OSVersion.VersionString
        osBuild       = $null
        installDate   = $null
        lastBootUtc   = $null
        timeZone      = [System.TimeZoneInfo]::Local.Id
        utcOffset     = [System.TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now).ToString()
        architecture  = $env:PROCESSOR_ARCHITECTURE
    }
    if (Test-TriageIsWindows) {
        try {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            $info.osCaption = $os.Caption
            $info.osBuild = $os.BuildNumber
            $info.installDate = ConvertTo-IsoUtc $os.InstallDate
            $info.lastBootUtc = ConvertTo-IsoUtc $os.LastBootUpTime
        }
        catch {
            Write-Verbose "Win32_OperatingSystem: $($_.Exception.Message)"
        }
    }
    return $info
}
