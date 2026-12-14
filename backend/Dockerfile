FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1 \
    PATH="/app/backend/.venv/bin:$PATH" \
    PYTHONPATH="/app/backend"

WORKDIR /app

COPY backend/pyproject.toml backend/uv.lock /app/backend/
RUN cd /app/backend && uv sync --frozen --no-dev --no-install-project

COPY backend /app/backend
COPY fixtures/cases/call /app/fixtures/cases/call
COPY fixtures/cases/chat/chat_echallan_01.json /app/fixtures/cases/chat/chat_echallan_01.json

RUN useradd --create-home --shell /bin/sh appuser \
    && mkdir -p /app/backend/var/uploads /app/backend/var/packs \
    && chown -R appuser:appuser /app

USER appuser
WORKDIR /app/backend

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && exec gunicorn -k uvicorn.workers.UvicornWorker -w 1 -b 0.0.0.0:${PORT:-8000} scamhunter.main:app --timeout 120"]
