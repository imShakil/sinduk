FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

ARG SINDUK_VERSION=0.0.0

COPY pyproject.toml README.md ./
COPY sinduk ./sinduk

RUN SETUPTOOLS_SCM_PRETEND_VERSION_FOR_SINDUK="${SINDUK_VERSION}" pip install --no-cache-dir ".[server,web]"

# The relay runs as an ordinary user. Its database is /data/server.db, the same place in the volume
# as in images before v3, so an existing volume keeps working once its owner is fixed (see compose).
ENV HOME=/home/sinduk
RUN useradd --uid 10001 --create-home sinduk \
    && mkdir -p /home/sinduk/.config/sinduk /data \
    && ln -s /data /home/sinduk/.config/sinduk/server \
    && chown -R sinduk:sinduk /home/sinduk /data \
    && chmod 700 /home/sinduk/.config/sinduk /data
USER sinduk

VOLUME ["/data"]
EXPOSE 8742

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8742/api/v2/health').read()"

CMD ["sinduk-server", "start", "--host", "0.0.0.0", "--port", "8742"]
