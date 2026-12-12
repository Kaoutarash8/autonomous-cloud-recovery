import dataclasses

import httpx
import pytest
from fastapi.testclient import TestClient

from app import security
from app.main import app
from app.services import analysis_engine, telemetry_service

client = TestClient(app)


@pytest.fixture
def with_api_key(monkeypatch):
    monkeypatch.setattr(
        security, "settings", dataclasses.replace(security.settings, api_key="s3cret")
    )


def test_api_is_open_without_api_key():
    assert client.get("/api/telemetry/status").status_code != 401


def test_api_requires_key_when_configured(with_api_key):
    assert client.get("/api/namespaces").status_code == 401
    assert client.get("/api/namespaces", headers={"X-API-Key": "wrong"}).status_code == 401


def test_valid_key_is_accepted(with_api_key, monkeypatch):
    async def fake_status():
        return {}
    monkeypatch.setattr(telemetry_service, "get_telemetry_status", fake_status)
    response = client.get("/api/telemetry/status", headers={"X-API-Key": "s3cret"})
    assert response.status_code == 200


def test_health_and_root_stay_public(with_api_key):
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200


def test_empty_source_is_no_data_not_an_error(monkeypatch):
    async def empty():
        return []
    monkeypatch.setattr(telemetry_service, "get_traces", empty)
    body = client.get("/api/telemetry/traces").json()
    assert body == {"traces": [], "status": "no_data"}


def test_unreachable_source_is_502_not_no_data(monkeypatch):
    async def down(*_a, **_k):
        raise httpx.ConnectError("refused", request=httpx.Request("GET", "http://x"))
    monkeypatch.setattr(telemetry_service, "get_traces", down)
    assert client.get("/api/telemetry/traces").status_code == 502


@pytest.mark.parametrize("value,name,expected", [
    ("cartservice", "cartservice", True),
    ("cartservice-7d9c8b6f5d-abcde", "cartservice", True),
    ("redis-0", "redis", True),
    ("adservice", "ad", False),
    ("adservice-7d9c8b6f5d-abcde", "ad", False),
    ("redis-cart-7d9c8b6f5d-abcde", "cartservice", False),
    ("", "cartservice", False),
])
def test_service_matching_is_strict(value, name, expected):
    assert analysis_engine._matches_service(value, name, []) is expected


def test_probe_uses_real_health_paths(monkeypatch):
    seen = []

    class FakeClient:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def get(self, url, headers=None):
            seen.append(url)
            return httpx.Response(200, request=httpx.Request("GET", url))

    monkeypatch.setattr(telemetry_service.httpx, "AsyncClient", FakeClient)
    import asyncio
    result = asyncio.run(telemetry_service.get_telemetry_status())
    assert all(item["status"] == "connected" for item in result.values())
    assert any(u.endswith("/-/ready") for u in seen) and any(u.endswith("/ready") for u in seen)
