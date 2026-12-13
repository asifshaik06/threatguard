FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CG_AUDIT_DB_PATH=/tmp/cg_audit.db \
    THREATGUARD_MODEL_PATH=/app/models/runtime_v2.joblib

WORKDIR /app

COPY requirements.txt ./
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip setuptools wheel \
    && pip install --no-cache-dir -r requirements.txt "moto[server]" \
    && rm -rf /root/.cache/pip /tmp/*

COPY . .

RUN adduser --disabled-password --gecos "" appuser \
    && sed -i 's/\r$//' start.sh \
    && chmod 0555 start.sh \
    && chmod -R a-w /app \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/healthz', timeout=3)"

CMD ["bash", "start.sh"]
