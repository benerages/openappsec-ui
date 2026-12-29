# python:3.13-slim, pinned by digest; Dependabot proposes updates
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OAS_CONTROL_DATA_DIR=/data

WORKDIR /app
# Only the versions and hashes in the lock files are installed, then the app itself without dependencies,
# built with the pinned setuptools (no build isolation, which would fetch an unpinned one).
COPY requirements.txt requirements-build.txt ./
RUN pip install --no-compile --require-hashes -r requirements.txt -r requirements-build.txt
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-compile --no-deps --no-build-isolation . \
    && mkdir -p /data && chown 10001:10001 /data

USER 10001:10001
EXPOSE 8090
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=4).status == 200 else 1)"]

# Exactly one process: nginx changes, the login limit and the background jobs live in it. --workers 1 also
# keeps WEB_CONCURRENCY from starting more. Requests still running at shutdown get 20 s (compose gives 30 s).
CMD ["uvicorn", "oas_waf_control.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", \
     "--workers", "1", "--timeout-graceful-shutdown", "20", "--no-server-header", "--no-proxy-headers"]
