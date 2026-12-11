# © Sebastian Hansen 2026
# CertManager – Let's Encrypt (DNS-01) mit Export nach Sophos, Windows/IIS und Linux
ARG LEGO_VERSION=v5.5.2

FROM goacme/lego:${LEGO_VERSION} AS lego

FROM python:3.12-slim-bookworm

# true = Chromium für den Host-Europe-KIS-Hook installieren (+ ca. 400 MB)
ARG WITH_BROWSER=true
# strato-certbot, fester Commit
ARG STRATO_CERTBOT_REF=13dac53af6ed160e2bbabe3dbd764d72d1043e16

# Code-Stand (Commit), wird von ./cm.sh beim Bauen gesetzt und in der Oberfläche angezeigt
ARG CM_GIT_COMMIT=
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CM_DATA_DIR=/data \
    CM_LEGO_BIN=/usr/local/bin/lego \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
    TZ=Europe/Berlin

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata tini \
 && rm -rf /var/lib/apt/lists/*

COPY --from=lego /lego /usr/local/bin/lego

WORKDIR /app
COPY app/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir "https://github.com/Buxdehuda/strato-certbot/archive/${STRATO_CERTBOT_REF}.tar.gz" \
 && if [ "$WITH_BROWSER" = "true" ]; then python -m playwright install --with-deps chromium; fi \
 && rm -rf /var/lib/apt/lists/* /root/.cache

COPY app/ /app/
ENV CM_GIT_COMMIT=${CM_GIT_COMMIT}
# a+rX: unabhängig von der umask beim git pull auf dem Host lesbar für den Benutzer certmanager
RUN chmod -R a+rX /app && chmod 0755 /app/hooks/*.py \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin certmanager \
 && mkdir -p /data && chown certmanager:certmanager /data \
 && lego --help > /dev/null

USER certmanager
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4).status==200 else 1)"

ENTRYPOINT ["/usr/bin/tini", "--"]
# Genau ein Worker: Warteschlange und Zeitplaner laufen im Prozess
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*"]
