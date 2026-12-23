FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SINDUK_SERVER_HOST=0.0.0.0 \
    SINDUK_SERVER_PORT=8742

WORKDIR /app

COPY pyproject.toml README.md ./
COPY sinduk ./sinduk

RUN pip install --no-cache-dir . waitress

VOLUME ["/root/.config/sinduk/server"]
EXPOSE 8742

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8742/api/v2/health').read()"

CMD ["sinduk", "server", "start", "--host", "0.0.0.0", "--port", "8742"]
