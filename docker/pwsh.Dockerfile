# Toolbox: PowerShell 7 na Linuksie do testow (Pester 5), analizy statycznej (PSScriptAnalyzer),
# weryfikacji paczek dowodowych i generowania paczki demonstracyjnej.
#
#   docker compose --profile tools run --rm toolbox test
#   docker compose --profile tools run --rm toolbox verify /evidence/Triage_X.zip
FROM mcr.microsoft.com/powershell:lts-debian-12

ARG PESTER_VERSION=5.6.1
ARG PSSA_VERSION=1.23.0

# Moduly instalowane do zakresu AllUsers podczas budowania obrazu (w runtime nie ma dostepu do sieci)
RUN pwsh -NoLogo -NoProfile -Command " \
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted; \
        Install-Module Pester -RequiredVersion ${PESTER_VERSION} -Scope AllUsers -Force -SkipPublisherCheck; \
        Install-Module PSScriptAnalyzer -RequiredVersion ${PSSA_VERSION} -Scope AllUsers -Force"

# Uzytkownik bez uprawnien roota
RUN useradd --create-home --uid 10001 triage
WORKDIR /opt/forensic-triage

COPY --chown=triage:triage collector/ ./collector/
COPY --chown=triage:triage tools/ ./tools/
COPY --chown=triage:triage docker/toolbox-entrypoint.ps1 ./docker/toolbox-entrypoint.ps1

USER triage
ENTRYPOINT ["pwsh", "-NoLogo", "-NoProfile", "-File", "/opt/forensic-triage/docker/toolbox-entrypoint.ps1"]
CMD ["test"]
