# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin cybershield \
    && mkdir -p /app/data && chown cybershield /app/data
USER cybershield
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status != 200)"
# Migrations run first; the app refuses to start in production without its secrets (see .env.example).
CMD ["sh", "-c", "python -m alembic -c alembic.ini upgrade head && exec python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --proxy-headers --no-server-header"]
