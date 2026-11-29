from fastapi.testclient import TestClient
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import Settings
from app.main import create_app


def test_https_headers_cover_api_problem_and_health_responses() -> None:
    app = create_app(Settings(_env_file=None, app_env="test", database_url=None))
    with TestClient(app, base_url="https://tenant.test") as client:
        health = client.get("/health")
        api_problem = client.get("/api/v1/auth/session")

    assert health.status_code == 200
    assert api_problem.status_code == 503
    for response in (health, api_problem):
        assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "no-referrer"
    assert api_problem.headers["Content-Security-Policy"] == (
        "sandbox; default-src 'none'; frame-ancestors 'none'"
    )


def test_http_probe_and_swagger_keep_their_supported_context() -> None:
    app = create_app(Settings(_env_file=None, app_env="test", database_url=None))
    with TestClient(app) as client:
        health = client.get("/health")
        docs = client.get("/docs")
    assert "Strict-Transport-Security" not in health.headers
    assert docs.status_code == 200
    assert "Content-Security-Policy" not in docs.headers


def test_https_headers_cover_the_outer_error_handler() -> None:
    class FailingMiddleware:
        def __init__(self, app: ASGIApp) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == "http":
                raise RuntimeError("request failed before request context")
            await self.app(scope, receive, send)

    app = create_app(Settings(_env_file=None, app_env="test", database_url=None))
    app.add_middleware(FailingMiddleware)
    with TestClient(app, base_url="https://tenant.test", raise_server_exceptions=False) as client:
        response = client.get("/api/v1/auth/session")

    assert response.status_code == 500
    assert response.json()["code"] == "internal_error"
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Content-Security-Policy"].startswith("sandbox;")
