from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException
from kubernetes.config.config_exception import ConfigException

from app import kube
from app.main import app
from app.services import telemetry_service

client = TestClient(app)


def ns(**kwargs):
    return SimpleNamespace(**kwargs)


def async_returning(value):
    async def _call(*_args, **_kwargs):
        return value
    return _call


def async_raising(error):
    async def _call(*_args, **_kwargs):
        raise error
    return _call


def fake_apis(core=None, apps=None):
    return ns(core=core, apps=apps)


def make_deployment(name="web", replicas=1, available=1):
    return ns(
        metadata=ns(name=name),
        spec=ns(replicas=replicas, selector=ns(match_labels={"app": name})),
        status=ns(available_replicas=available),
    )


def make_pod(name, labels):
    return ns(
        metadata=ns(name=name, labels=labels),
        spec=ns(containers=[ns(name="main")]),
        status=ns(phase="Running"),
    )


def test_health_does_not_need_kubernetes():
    assert client.get("/health").json() == {"status": "healthy"}


@pytest.mark.parametrize("path", [
    "/api/telemetry/logs/Bad%22ns",
    "/api/telemetry/logs/x%22,container%3D%22",
    "/api/resources/UPPER",
    "/api/discovery/under_score",
    "/api/analysis/observability/" + "x" * 64,
])
def test_invalid_namespace_is_rejected_before_any_use(path, monkeypatch):
    def must_not_be_called(*_a, **_k):
        raise AssertionError("no backend call should happen")

    monkeypatch.setattr(kube, "get_apis", must_not_be_called)
    monkeypatch.setattr(telemetry_service, "get_logs", must_not_be_called)
    assert client.get(path).status_code == 422


def test_kubernetes_unavailable_returns_503(monkeypatch):
    monkeypatch.setattr(kube, "_apis", None)

    def no_config():
        raise ConfigException("none")

    monkeypatch.setattr(kube.config, "load_kube_config", no_config)
    monkeypatch.setattr(kube.config, "load_incluster_config", no_config)

    response = client.get("/api/namespaces")
    assert response.status_code == 503
    assert "Kubernetes is unavailable" in response.json()["detail"]
    assert client.get("/health").status_code == 200


def test_kubernetes_api_error_keeps_its_status(monkeypatch):
    class Apps:
        def list_namespaced_deployment(self, _ns):
            raise ApiException(status=404, reason="Not Found")

    monkeypatch.setattr(kube, "get_apis", lambda: fake_apis(core=ns(), apps=Apps()))
    response = client.get("/api/discovery/missing")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}


def test_telemetry_failure_returns_502_without_internal_details(monkeypatch):
    request = httpx.Request("GET", "http://loki-internal:3100")
    monkeypatch.setattr(
        telemetry_service, "get_logs",
        async_raising(httpx.ConnectError("refused", request=request)),
    )
    response = client.get("/api/telemetry/logs/boutique")
    assert response.status_code == 502
    assert response.json()["detail"] == (
        "loki request failed: connection refused or unreachable"
    )


def test_observability_report_survives_pods_without_labels_and_a_failed_source(monkeypatch):
    class Apps:
        def list_namespaced_deployment(self, _ns):
            return ns(items=[make_deployment()])

    class Core:
        def list_namespaced_pod(self, _ns):
            return ns(items=[
                make_pod("web-1", {"app": "web"}),
                make_pod("bare-pod", None),
            ])

    monkeypatch.setattr(kube, "get_apis", lambda: fake_apis(core=Core(), apps=Apps()))
    request = httpx.Request("GET", "http://tempo:3200")
    monkeypatch.setattr(telemetry_service, "get_metrics", async_returning([]))
    monkeypatch.setattr(telemetry_service, "get_logs", async_returning([]))
    monkeypatch.setattr(
        telemetry_service, "get_traces",
        async_raising(httpx.ConnectError("refused", request=request)),
    )
    monkeypatch.setattr(telemetry_service, "get_alerts", async_returning([]))
    monkeypatch.setattr(telemetry_service, "get_cpu_usage", async_returning([]))
    monkeypatch.setattr(telemetry_service, "get_memory_usage", async_returning([]))
    monkeypatch.setattr(
        telemetry_service, "get_deployment_health",
        async_returning({"available": [], "desired": []}),
    )

    response = client.get("/api/analysis/observability/demo")
    assert response.status_code == 200
    body = response.json()

    assert body["status"] == "partial"
    assert body["sources"]["tempo"] == {
        "available": False,
        "error": "connection refused or unreachable",
    }
    assert body["sources"]["loki"]["available"] is True

    application = body["applications"][0]
    assert application["application"] == "web"
    assert application["status"] == "healthy"
    assert [p["pod"] for p in application["resources"]["pods"]] == ["web-1"]
