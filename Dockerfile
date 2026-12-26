# Sluice. Local MCP gate with dashboard, workmap, and optional SMTP sign-in.
#
# Build:
#   docker build -t sluice:latest .
#
# Run (SMTP configured, real mail):
#   docker run --rm -p 7000:7000 \
#     -e SLUICE_SMTP_HOST=smtp.gmail.com \
#     -e SLUICE_SMTP_PORT=587 \
#     -e SLUICE_SMTP_USER=noreply@example.com \
#     -e SLUICE_SMTP_PASS=xxx \
#     -e SLUICE_SMTP_FROM=noreply@example.com \
#     -v $PWD/sluice-data:/data \
#     sluice:latest
#
# Run (no SMTP, codes printed to docker logs):
#   docker run --rm -p 7000:7000 -v $PWD/sluice-data:/data sluice:latest
#   docker logs -f <container>

FROM python:3.12-slim AS build
WORKDIR /src
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md ./
COPY sluice ./sluice
# aiohttp + requests are needed by the demo tooling (tools/demo/upstream.py and
# drive.py). Baking them in costs < 1 MB and keeps the demo overlay fully
# containerised — no host Python install needed for the rehearsal.
RUN pip install --upgrade pip && pip install --prefix=/install . aiohttp requests

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENV SLUICE_DATA_DIR=/data
ENV SLUICE_CONFIG=/app/config.yaml

# non-root user
RUN groupadd -r sluice && useradd -r -g sluice -u 10001 sluice \
 && mkdir -p /data && chown -R sluice:sluice /data

COPY --from=build /install /usr/local
COPY sluice ./sluice
COPY docker/entrypoint.sh /app/entrypoint.sh
COPY docker/config.docker.yaml /app/config.yaml
# Demo tooling for rehearsals and the Apostolos session. Kept in the image so
# `docker compose -f docker-compose.yaml -f docker-compose.demo.yaml up` runs
# without mounting host paths. On production deployments nothing in tools/demo
# is referenced by the default config.
COPY tools/demo ./tools/demo
RUN chmod +x /app/entrypoint.sh

USER sluice
EXPOSE 7000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:7000/health',timeout=3).status==200 else 1)"

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["serve"]
