FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin appuser

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser agent-manifest.json ./
COPY --chown=appuser:appuser src ./src

ENV PYTHONPATH=/app/src \
    PORT=8100 \
    AGENT_LLM_MODE=off

USER appuser

EXPOSE 8100

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8100\")}/healthz')"

CMD ["sh", "-c", "uvicorn agents_service.main:app --host 0.0.0.0 --port ${PORT:-8100}"]

