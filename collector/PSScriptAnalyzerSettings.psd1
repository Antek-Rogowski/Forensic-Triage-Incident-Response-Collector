@{
    # Wszystkie domyslne reguly + kilka dodatkowych dotyczacych kompatybilnosci i stylu.
    Severity     = @('Error', 'Warning')

    IncludeDefaultRules = $true

    ExcludeRules = @(
        # Kolorowy raport w konsoli jest swiadoma czescia interfejsu narzedzia (CLI dla analityka).
        'PSAvoidUsingWriteHost'
    )

    Rules        = @{
        # Kod musi dzialac w Windows PowerShell 5.1 i PowerShell 7 (Windows + Linux dla weryfikacji).
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.4')
        }
        PSPlaceOpenBrace      = @{
            Enable             = $true
            OnSameLine         = $true
            NewLineAfter       = $true
            IgnoreOneLineBlock = $true
        }
        PSUseConsistentIndentation = @{
            Enable          = $true
            IndentationSize = 4
            Kind            = 'space'
        }
    }
}
