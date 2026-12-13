"""FastAPI application factory."""

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse


def create_app(settings=None) -> FastAPI:
    app = FastAPI(title="openappsec-ui", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"

    return app
