# ---- build stage: compile lxml + xmlsec against the SAME system libxml2 -------------
# (prevents the "lxml & xmlsec libxml2 library version mismatch" error with python3-saml)
FROM python:3.12-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libxml2-dev libxslt1-dev libxmlsec1-dev libxmlsec1-openssl \
      libssl-dev zlib1g-dev libltdl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /w
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
 && pip wheel --no-cache-dir --wheel-dir /wheels --no-binary lxml,xmlsec -r requirements.txt

# ---- runtime stage --------------------------------------------------------------------
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      libxml2 libxslt1.1 libxmlsec1 libxmlsec1-openssl tzdata \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data PORT=8080 \
    FORWARDED_ALLOW_IPS=127.0.0.1 TZ=America/Indiana/Vincennes
WORKDIR /app
COPY --from=build /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt && rm -rf /wheels \
 && python -c "import xmlsec, lxml.etree; from onelogin.saml2.auth import OneLogin_Saml2_Auth; print('saml libs ok')"
COPY app ./app
RUN useradd --system --uid 10001 --home /app tracker && mkdir -p /data && chown -R tracker:tracker /data
USER tracker
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)" || exit 1
# Single worker: SQLite. uvicorn trusts X-Forwarded-For only from FORWARDED_ALLOW_IPS (your proxy's IP).
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --workers 1 --proxy-headers"]


