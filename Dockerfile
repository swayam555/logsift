FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src/ src/
COPY samples/ samples/
RUN uv sync --frozen --no-dev
COPY --from=web /web/dist web/dist
RUN useradd -r -u 10001 logsift && mkdir -p /data && chown logsift /data
USER logsift
ENV HOST=0.0.0.0 PORT=8044 LOGSIFT_DB=/data/logsift.db PATH="/app/.venv/bin:$PATH"
EXPOSE 8044
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8044/api/health',timeout=2)"
CMD ["logsift", "serve"]
