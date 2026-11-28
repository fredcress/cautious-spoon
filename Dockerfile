FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FILIGRANE_DATA_DIR=/data

# DejaVu covers French accents and the en dash; tzdata so "today" follows TZ.
RUN apt-get update \
 && apt-get install -y --no-install-recommends fonts-dejavu-core tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY filigrane ./filigrane
# Byte-compile at build time: the root filesystem is read-only at runtime.
RUN python -m compileall -q filigrane \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin filigrane

USER 10001
EXPOSE 8430
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8430/healthz', timeout=4)"]
CMD ["python", "-m", "filigrane", "serve"]
