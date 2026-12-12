"""Tests de l'API d'analyse : statuts, persistance SQLite, concurrence, erreurs."""
import io
import threading
import zipfile
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models.operations import Stage
from app.routers import apps as apps_router
from app.services.intake import service
from app.services.intake.archive import Limits
from app.services.source_analysis import runner
from app.store.operations import OperationStore


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.fixture
def workspace(tmp_path):
    ws = service.Workspace(
        data_dir=tmp_path, max_upload_bytes=1024 * 1024,
        limits=Limits(max_files=200, max_total_bytes=5 * 1024 * 1024),
        store=OperationStore(tmp_path / "platform.db"),
    )
    app.dependency_overrides[apps_router.get_workspace] = lambda: ws
    yield ws
    app.dependency_overrides.clear()


@pytest.fixture
def client(workspace):
    return TestClient(app)


APP = {
    "shop/Dockerfile": "FROM python:3.12-slim\nEXPOSE 8080\nUSER 1000\nCMD [\"python\", \"app.py\"]\n",
    "shop/app.py": "import os\nprint(os.environ['DB_PASSWORD'])\n",
}


def upload(client, entries=APP, name="shop"):
    response = client.post("/api/apps/upload", data={"name": name},
                           files={"file": ("shop.zip", zip_bytes(entries), "application/zip")})
    assert response.status_code == 201
    return response.json()["id"]


def test_analyze_updates_status_events_and_returns_report(client):
    op_id = upload(client)
    response = client.post(f"/api/apps/{op_id}/analyze")
    assert response.status_code == 200
    report = response.json()
    assert report["verdict"] == "ready" and report["operation_id"] == op_id
    assert report["application_name"] == "shop" and report["schema_version"] == 2
    assert report["components"][0]["primary_port"] == 8080

    detail = client.get(f"/api/apps/{op_id}").json()
    assert detail["status"] == "analyzed" and detail["error"] is None
    assert [e["stage"] for e in detail["events"]] == ["received", "analyzing", "analyzed"]
    assert "ready" in detail["events"][-1]["message"]


def test_report_is_persisted_and_readable_again(client, workspace):
    op_id = upload(client)
    first = client.post(f"/api/apps/{op_id}/analyze").json()
    assert client.get(f"/api/apps/{op_id}/analysis").json() == first
    # nouvelle connexion au même fichier SQLite : la donnée a bien été écrite
    again = OperationStore(workspace.data_dir / "platform.db").get_report(op_id)
    assert again is not None and '"verdict":"ready"' in again


def test_analysis_before_running_is_404_with_code(client):
    op_id = upload(client)
    response = client.get(f"/api/apps/{op_id}/analysis")
    assert response.status_code == 404 and response.json()["detail"]["code"] == "analysis_not_found"


def test_unknown_and_malformed_ids(client):
    assert client.post("/api/apps/" + "0" * 32 + "/analyze").status_code == 404
    assert client.get("/api/apps/" + "0" * 32 + "/analysis").status_code == 404
    assert client.post("/api/apps/not-an-id/analyze").status_code == 422


def test_unsupported_application_is_analysed_not_failed(client):
    op_id = upload(client, {"notes.txt": "hello", "README.md": "# x"})
    report = client.post(f"/api/apps/{op_id}/analyze").json()
    assert report["verdict"] == "unsupported" and report["recommended_action"] == "not_supported"
    assert client.get(f"/api/apps/{op_id}").json()["status"] == "analyzed"


def test_reanalysis_is_allowed_and_replaces_the_report(client, workspace):
    op_id = upload(client)
    client.post(f"/api/apps/{op_id}/analyze")
    (workspace.source_dir(op_id) / "app.py").write_text("print(1)\n")
    second = client.post(f"/api/apps/{op_id}/analyze")
    assert second.status_code == 200
    events = [e["stage"] for e in client.get(f"/api/apps/{op_id}").json()["events"]]
    assert events == ["received", "analyzing", "analyzed", "analyzing", "analyzed"]


def test_cannot_analyse_while_running_or_after_later_stages(client, workspace):
    op_id = upload(client)
    workspace.store.transition(op_id, Stage.ANALYZING, "running")
    busy = client.post(f"/api/apps/{op_id}/analyze")
    assert busy.status_code == 409 and busy.json()["detail"]["code"] == "analysis_in_progress"

    workspace.store.transition(op_id, Stage.BUILDING, "building")
    late = client.post(f"/api/apps/{op_id}/analyze")
    assert late.status_code == 409 and late.json()["detail"]["code"] == "invalid_state"


def test_stale_analysing_operation_can_be_reclaimed(client, workspace, monkeypatch):
    op_id = upload(client)
    workspace.store.transition(op_id, Stage.ANALYZING, "crashed earlier")
    monkeypatch.setattr(runner, "STALE_AFTER", timedelta(seconds=-1))
    assert client.post(f"/api/apps/{op_id}/analyze").status_code == 200


def test_missing_sources_give_409_and_keep_status(client, workspace):
    import shutil
    op_id = upload(client)
    shutil.rmtree(workspace.source_dir(op_id))
    response = client.post(f"/api/apps/{op_id}/analyze")
    assert response.status_code == 409 and response.json()["detail"]["code"] == "source_missing"
    assert client.get(f"/api/apps/{op_id}").json()["status"] == "received"


def test_internal_crash_marks_operation_failed_without_leaking_details(client, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("secret internal path /srv/x")
    monkeypatch.setattr(runner, "analyze_source", boom)
    op_id = upload(client)
    response = client.post(f"/api/apps/{op_id}/analyze")
    assert response.status_code == 500 and "secret internal path" not in response.text
    detail = client.get(f"/api/apps/{op_id}").json()
    assert detail["status"] == "failed" and detail["error"] == "analysis_failed: RuntimeError"
    monkeypatch.undo()
    assert client.post(f"/api/apps/{op_id}/analyze").status_code == 200  # reprise possible après échec


def test_concurrent_analyses_run_only_once(workspace):
    from app.models.operations import Stage
    store = workspace.store
    store.create("a" * 32, "x", "zip", {}, "received")
    winners = []
    barrier = threading.Barrier(8)

    def attempt():
        barrier.wait()
        winners.append(store.claim("a" * 32, (Stage.RECEIVED,), Stage.ANALYZING, "go"))

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert winners.count(True) == 1
    assert [e.stage for e in store.get("a" * 32).events] == [Stage.RECEIVED, Stage.ANALYZING]


def test_deleting_the_operation_deletes_its_report(client, workspace):
    op_id = upload(client)
    client.post(f"/api/apps/{op_id}/analyze")
    assert client.delete(f"/api/apps/{op_id}").status_code == 204
    assert workspace.store.get_report(op_id) is None


def test_existing_database_without_report_table_is_upgraded(tmp_path):
    import sqlite3
    db = tmp_path / "old.db"
    OperationStore(db)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE analysis_reports")
    store = OperationStore(db)           # rouvre une base de l'étape 2
    store.create("b" * 32, "x", "zip", {}, "received")
    store.save_report("b" * 32, "ready", "1", "{}")
    assert store.get_report("b" * 32) == "{}"


def test_analysis_routes_require_api_key_when_configured(client, monkeypatch):
    import dataclasses
    from app import security
    op_id = upload(client)
    monkeypatch.setattr(security, "settings", dataclasses.replace(security.settings, api_key="k"))
    assert client.post(f"/api/apps/{op_id}/analyze").status_code == 401
    assert client.get(f"/api/apps/{op_id}/analysis").status_code == 401
    assert client.post(f"/api/apps/{op_id}/analyze", headers={"X-API-Key": "k"}).status_code == 200


def test_previous_routes_are_all_still_present():
    paths = set(TestClient(app).get("/openapi.json").json()["paths"])
    expected = {
        "/", "/health", "/api/namespaces", "/api/discovery/{namespace}", "/api/analysis/telemetry",
        "/api/resources/{namespace}", "/api/analysis/{namespace}", "/api/dependencies/{namespace}",
        "/api/configuration/{namespace}", "/api/telemetry/status", "/api/telemetry/metrics",
        "/api/telemetry/logs/{namespace}", "/api/telemetry/traces", "/api/telemetry/alerts",
        "/api/analysis/observability/{namespace}", "/api/apps", "/api/apps/upload",
        "/api/apps/{operation_id}", "/api/apps/{operation_id}/files",
        "/api/apps/{operation_id}/analyze", "/api/apps/{operation_id}/analysis",
    }
    assert expected <= paths
