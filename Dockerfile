FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

ARG SINDUK_VERSION=0.0.0

COPY pyproject.toml README.md ./
COPY sinduk ./sinduk

RUN SETUPTOOLS_SCM_PRETEND_VERSION_FOR_SINDUK="${SINDUK_VERSION}" pip install --no-cache-dir ".[server]"

VOLUME ["/root/.config/sinduk/server"]
EXPOSE 8742

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8742/api/v2/health').read()"

CMD ["sinduk-server", "start", "--host", "0.0.0.0", "--port", "8742"]
