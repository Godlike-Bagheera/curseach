FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Где Playwright хранит браузеры.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# Системные шрифты для PDF + libatomic1 (нужен Node.js-драйверу Playwright 1.65+).
# Без libatomic1 `playwright install` падает с "libatomic.so.1: cannot open shared object file".
RUN apt-get update && apt-get install -y --no-install-recommends \
        fonts-dejavu-core \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# 1) Хэшированные зависимости.
# 2) Playwright отдельно (разные sha256 по платформам).
# 3) Chromium + системные библиотеки.
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
    && pip install --no-cache-dir playwright==1.65.2 \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

COPY . .

ENV SCANNER_HOST=0.0.0.0 \
    SCANNER_PORT=8001 \
    API_HOST=0.0.0.0 \
    API_PORT=8000 \
    DATABASE_URL=postgresql://curseach:curseach@db:5432/curseach \
    ALLOWED_HOSTS="127.0.0.1,localhost,::1,*.github.dev,*.githubcodespaces.app,*.preview.app.github.dev" \
    SCANNER_ALLOW_PRIVATE_TARGETS=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

EXPOSE 8000 8001
VOLUME ["/data"]

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data /app /ms-playwright
USER appuser

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('SCANNER_PORT','8001')+'/healthz', timeout=4)" || exit 1

CMD ["python", "start.py", "--skip-install", "--no-browser"]
