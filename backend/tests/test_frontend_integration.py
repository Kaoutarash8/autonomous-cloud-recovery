"""Intégration frontend/backend : config Grafana, interface servie sous /ui, CORS."""
import dataclasses

import pytest
from fastapi.testclient import TestClient

from app import main, security
from app.main import app

client = TestClient(app)


@pytest.fixture
def grafana_settings(monkeypatch):
    monkeypatch.setattr(
        main, "settings",
        dataclasses.replace(
            main.settings,
            grafana_url="http://grafana.local:3000",
            grafana_dashboard_metrics="abc123",
            grafana_dashboard_logs="",
            grafana_dashboard_traces="tr4c3",
            grafana_var_app="var-app",
            grafana_var_namespace="",
        ),
    )


def test_grafana_config_defaults_are_empty():
    body = client.get("/api/config/grafana").json()
    assert body["base_url"] == ""
    assert body["dashboards"] == {"metrics": "", "logs": "", "traces": ""}
    assert body["variables"] == {"app": None, "namespace": None}


def test_grafana_config_reflects_environment(grafana_settings):
    body = client.get("/api/config/grafana").json()
    assert body["base_url"] == "http://grafana.local:3000"
    assert body["dashboards"]["metrics"] == "abc123"
    assert body["dashboards"]["traces"] == "tr4c3"
    assert body["variables"] == {"app": "var-app", "namespace": None}


def test_grafana_config_exposes_no_secret(grafana_settings):
    text = client.get("/api/config/grafana").text.lower()
    assert "api_key" not in text and "token" not in text


def test_grafana_config_is_protected_by_api_key(monkeypatch):
    monkeypatch.setattr(
        security, "settings", dataclasses.replace(security.settings, api_key="s3cret")
    )
    assert client.get("/api/config/grafana").status_code == 401
    assert client.get("/api/config/grafana", headers={"X-API-Key": "s3cret"}).status_code == 200


def test_interface_is_served_under_ui():
    response = client.get("/ui/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Full-Stack Observability" in response.text


def test_interface_stays_public_when_api_key_is_set(monkeypatch):
    monkeypatch.setattr(
        security, "settings", dataclasses.replace(security.settings, api_key="s3cret")
    )
    assert client.get("/ui/").status_code == 200


def test_interface_is_wired_to_the_real_api():
    html = client.get("/ui/").text
    for route in ("/api/namespaces", "/api/discovery/", "/api/resources/",
                  "/api/telemetry/status", "/api/telemetry/alerts",
                  "/api/config/grafana", "/api/apps/upload", "/api/apps/github",
                  "/build-deploy"):
        assert route in html, route
    assert "Demo data" not in html


def test_no_cors_header_without_configured_origins():
    response = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in response.headers
