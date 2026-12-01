# ShrikeFi 3FA server: standard-library Python, no pip packages.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SHRIKE_HOST=0.0.0.0 \
    SHRIKE_PORT=8080 \
    SHRIKE_DB=/data/shrike3fa.db \
    SHRIKE_BACKUP_DIR=/data/backups \
    SHRIKE_TRUST_PROXY=1

RUN useradd --system --uid 10001 --no-create-home shrike \
 && mkdir -p /data/backups && chown -R shrike:shrike /data
WORKDIR /app
COPY --chown=root:root server/ /app/server/
USER shrike
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]
STOPSIGNAL SIGTERM
CMD ["python", "server/app.py"]
