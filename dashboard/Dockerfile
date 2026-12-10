# Dashboard: FastAPI + PowerShell 7 (weryfikacja paczek tym samym kodem, ktorego uzywa kolektor).
# Kontekst budowania = katalog glowny repozytorium (potrzebny katalog collector/).

# ---------- Etap 1: zasoby frontendu (Tailwind CSS + Chart.js) - tylko w czasie budowania ----------
FROM node:20-alpine AS assets
WORKDIR /build/frontend
COPY dashboard/frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY dashboard/frontend/ ./
COPY dashboard/app/templates/ /build/app/templates/
COPY dashboard/app/static/js/ /build/app/static/js/
RUN npm run build \
 && mkdir -p /build/app/static/vendor \
 && cp node_modules/chart.js/dist/chart.umd.js /build/app/static/vendor/chart.umd.min.js

# ---------- Etap 2: obraz uruchomieniowy ----------
FROM mcr.microsoft.com/powershell:lts-debian-12 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    POWERSHELL_UPDATECHECK=Off \
    FT_DATA_DIR=/data \
    FT_INBOX_DIR=/inbox \
    FT_COLLECTOR_SCRIPT=/opt/forensic-triage/collector/Invoke-ForensicTriage.ps1

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/venv

COPY dashboard/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

RUN useradd --create-home --uid 10001 triage \
 && mkdir -p /data /inbox && chown triage:triage /data /inbox

WORKDIR /opt/forensic-triage
COPY collector/ ./collector/
COPY dashboard/app/ ./dashboard/app/
COPY --from=assets /build/app/static/css/ ./dashboard/app/static/css/
COPY --from=assets /build/app/static/vendor/ ./dashboard/app/static/vendor/

USER triage
WORKDIR /opt/forensic-triage/dashboard
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]

# ---------- Etap 3 (opcjonalny): testy backendu - docker build --target test ----------
FROM runtime AS test
USER root
COPY dashboard/requirements-dev.txt /tmp/requirements-dev.txt
COPY dashboard/tests/ /opt/forensic-triage/dashboard/tests/
RUN pip install --no-cache-dir -r /tmp/requirements-dev.txt
USER triage
RUN python3 -m pytest -q -p no:cacheprovider tests
