# Python 3.13 to match deps/requirements.txt (pip-compiled for 3.13, and the version the tests run on).
FROM python:3.13-slim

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
# Exactly the locked, hash-verified versions the test suite ran against. Wheels only:
# no sdist builds, so nothing is compiled and nothing unhashed can slip in.
COPY deps/requirements.txt deps/requirements.txt
RUN pip install --require-hashes --only-binary=:all: --no-deps -r deps/requirements.txt

COPY filigrane ./filigrane
# Byte-compile at build time: the root filesystem is read-only at runtime.
RUN python -m compileall -q filigrane \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin filigrane

USER 10001
EXPOSE 8430
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8430/healthz', timeout=4)"]
CMD ["python", "-m", "filigrane", "serve"]
