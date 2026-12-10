BeforeDiscovery {
    $script:OnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force

    # Atrapa obiektu CIM: wlasciwosci + CimClass.CimClassName + CimInstanceProperties
    function New-MockCimInstance {
        param([string]$ClassName, [hashtable]$Properties)
        $obj = [pscustomobject]$Properties
        $obj | Add-Member -NotePropertyName CimClass -NotePropertyValue ([pscustomobject]@{ CimClassName = $ClassName })
        $cimProps = foreach ($k in $Properties.Keys) { [pscustomobject]@{ Name = $k; Value = $Properties[$k] } }
        $obj | Add-Member -NotePropertyName CimInstanceProperties -NotePropertyValue @($cimProps)
        return $obj
    }

    $script:Filter = New-MockCimInstance -ClassName '__EventFilter' -Properties @{
        Name = 'SysUpdate'; QueryLanguage = 'WQL'; CreatorSID = $null
        Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 200"
    }
    $script:Consumer = New-MockCimInstance -ClassName 'CommandLineEventConsumer' -Properties @{
        Name = 'SysUpdate'; ExecutablePath = $null; CreatorSID = $null
        CommandLineTemplate = 'powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'
    }
    $script:Binding = [pscustomobject]@{
        Filter   = [pscustomobject]@{ Name = 'SysUpdate' }
        Consumer = New-MockCimInstance -ClassName 'CommandLineEventConsumer' -Properties @{ Name = 'SysUpdate' }
    }
}

Describe 'Resolve-WmiSubscription' {
    It 'laczy filtr i konsumenta przez powiazanie i ocenia je jako High' {
        $records = @(InModuleScope ForensicTriage -Parameters @{ F = $script:Filter; C = $script:Consumer; B = $script:Binding } {
            @(Resolve-WmiSubscription -Namespace 'root\subscription' -Filters @($F) -Consumers @($C) -Bindings @($B))
        })

        $records.Count | Should -Be 1
        $r = $records[0]
        $r.Type | Should -Be 'Binding'
        $r.ConsumerType | Should -Be 'CommandLineEventConsumer'
        $r.Payload | Should -Match '-enc'
        $r.Query | Should -Match 'SystemUpTime'
        $r.RiskLevel | Should -Be 'High'
        ($r.RiskReasons -join ' ') | Should -Match 'czas pracy systemu'
        $r.KnownGood | Should -BeFalse
    }

    It 'zwraca osieroconych konsumentow i filtry' {
        $records = @(InModuleScope ForensicTriage -Parameters @{ F = $script:Filter; C = $script:Consumer } {
            @(Resolve-WmiSubscription -Namespace 'root\subscription' -Filters @($F) -Consumers @($C) -Bindings @())
        })
        $records.Type | Sort-Object | Should -Be @('OrphanConsumer', 'OrphanFilter')
    }

    It 'podbija ryzyko subskrypcji poza root\subscription' {
        $records = @(InModuleScope ForensicTriage -Parameters @{ F = $script:Filter; C = $script:Consumer; B = $script:Binding } {
            @(Resolve-WmiSubscription -Namespace 'root\default' -Filters @($F) -Consumers @($C) -Bindings @($B))
        })
        ($records[0].RiskReasons -join ' ') | Should -Match 'nietypowej przestrzeni'
    }

    It 'oznacza systemowy wpis SCM jako KnownGood (Info)' {
        $records = @(InModuleScope ForensicTriage {
            $mock = {
                param($c, $p)
                $o = [pscustomobject]$p
                $o | Add-Member CimClass ([pscustomobject]@{ CimClassName = $c })
                $o | Add-Member CimInstanceProperties @(foreach ($k in $p.Keys) { [pscustomobject]@{ Name = $k; Value = $p[$k] } })
                $o
            }
            $f = & $mock '__EventFilter' @{ Name = 'SCM Event Log Filter'; Query = 'select * from MSFT_SCMEventLogEvent'; QueryLanguage = 'WQL'; CreatorSID = $null }
            $c = & $mock 'NTEventLogEventConsumer' @{ Name = 'SCM Event Log Consumer'; SourceName = 'Service Control Manager'; EventID = 0; CreatorSID = $null }
            $b = [pscustomobject]@{ Filter = [pscustomobject]@{ Name = 'SCM Event Log Filter' }; Consumer = $c }
            @(Resolve-WmiSubscription -Namespace 'root\subscription' -Filters @($f) -Consumers @($c) -Bindings @($b))
        })
        $records[0].KnownGood | Should -BeTrue
        $records[0].RiskLevel | Should -Be 'Info'
    }
}

# SecurityIdentifier jest dostepny tylko na Windows (tam tez dziala kolektor WMI)
Describe 'ConvertTo-SidString' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
    It 'konwertuje CreatorSID z bajtow na tekst' {
        InModuleScope ForensicTriage {
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $bytes = New-Object byte[] $sid.BinaryLength
            $sid.GetBinaryForm($bytes, 0)
            ConvertTo-SidString $bytes | Should -Be 'S-1-5-18'
            ConvertTo-SidString $null | Should -BeNullOrEmpty
        }
    }
}
