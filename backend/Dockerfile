FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1 \
    MALLOC_ARENA_MAX=2 \
    OMP_THREAD_LIMIT=1 \
    PATH="/app/backend/.venv/bin:$PATH" \
    PYTHONPATH="/app/backend"

RUN apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        tesseract-ocr-eng \
        tesseract-ocr-hin \
        tesseract-ocr-mar \
        libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/sh appuser \
    && mkdir -p /app/backend/var/uploads /app/backend/var/packs \
    && chown -R appuser:appuser /app

WORKDIR /app
USER appuser

COPY --chown=appuser:appuser backend/pyproject.toml backend/uv.lock /app/backend/
RUN cd /app/backend && uv sync --frozen --no-dev --no-install-project

COPY --chown=appuser:appuser backend /app/backend
COPY --chown=appuser:appuser fixtures/cases/call /app/fixtures/cases/call
COPY --chown=appuser:appuser fixtures/cases/apk/echallan_sms.apk /app/fixtures/cases/apk/echallan_sms.apk
COPY --chown=appuser:appuser fixtures/cases/chat/chat_echallan_01.json /app/fixtures/cases/chat/chat_echallan_01.json
COPY --chown=appuser:appuser fixtures/cases/image/shot_scam_invest_01.png /app/fixtures/cases/image/shot_scam_invest_01.png
COPY --chown=appuser:appuser fixtures/cases/qr/qr_01_refund_pay.png /app/fixtures/cases/qr/qr_01_refund_pay.png

WORKDIR /app/backend

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && exec gunicorn -k uvicorn.workers.UvicornWorker -w 1 -b 0.0.0.0:${PORT:-8000} scamhunter.main:app --timeout 120"]
