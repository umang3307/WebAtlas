# WebAtlas console, containerised.
#
# Build:  docker build -t webatlas .
# Run:    docker run --rm -p 127.0.0.1:5000:5000 -v webatlas-data:/data webatlas
# Then open http://127.0.0.1:5000
#
# The console can start crawls, so it must not be reachable from other machines. Inside the
# container it binds 0.0.0.0, and the port is published to 127.0.0.1 on the host above — keep it
# that way. See docker-compose.yml for a ready-to-use setup (and optional Ollama for the AI layer).

FROM python:3.12-slim AS base

# No build toolchain needed: every dependency ships a manylinux wheel (lxml included).
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    WEBATLAS_DB=/data/webatlas.db \
    WEBATLAS_HOST=0.0.0.0

WORKDIR /app

# Install the exact, hash-verified dependency set first (better layer caching).
COPY requirements.lock ./
RUN pip install --require-hashes --no-deps -r requirements.lock

# Then install WebAtlas itself (dependencies are already present).
COPY . .
RUN pip install --no-deps .

# Run as a non-root user; /data is a volume for the scan database.
RUN useradd --create-home --uid 10001 webatlas \
    && mkdir -p /data && chown webatlas:webatlas /data
USER webatlas
VOLUME ["/data"]
EXPOSE 5000

# No browser auto-open inside a container.
CMD ["webatlas", "ui", "--no-open", "--port", "5000", "--db", "/data/webatlas.db"]
