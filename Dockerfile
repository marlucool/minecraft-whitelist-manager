FROM python:3.12-slim

LABEL org.opencontainers.image.title="Minecraft Whitelist Manager" \
      org.opencontainers.image.description="Private web UI for a Minecraft server whitelist" \
      org.opencontainers.image.source="https://github.com/marlucool/minecraft-whitelist-manager" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOST=0.0.0.0 \
    APP_PORT=8765 \
    PENDING_FILE=/var/lib/minecraft-whitelist-manager/pending.json

RUN groupadd --gid 10001 whitelist \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin whitelist \
    && mkdir -p /var/lib/minecraft-whitelist-manager \
    && chown -R whitelist:whitelist /var/lib/minecraft-whitelist-manager

WORKDIR /app
COPY --chown=root:root app.py /app/app.py
COPY --chown=root:root README.md /app/README.md

USER whitelist
EXPOSE 8765
VOLUME ["/var/lib/minecraft-whitelist-manager"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('APP_PORT','8765') + '/healthz', timeout=4).read()" || exit 1

ENTRYPOINT ["python", "/app/app.py"]
