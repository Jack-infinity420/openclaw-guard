FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    HOME=/data

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && useradd --create-home --uid 10001 guard \
    && mkdir -p /data \
    && chown -R guard:guard /data

COPY --chown=guard:guard src /app/src
COPY --chown=guard:guard rules /app/rules

USER guard

VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3).read()" || exit 1

CMD ["python", "-m", "openclaw_guard.web", "--host", "0.0.0.0", "--port", "8787", "--db", "/data/alerts.db"]
