import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import apps as apps_router
from app.services.intake import service
from app.services.intake.archive import Limits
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
        data_dir=tmp_path,
        max_upload_bytes=200 * 1024,
        limits=Limits(max_files=50, max_total_bytes=1024 * 1024),
        store=OperationStore(tmp_path / "platform.db"),
    )
    app.dependency_overrides[apps_router.get_workspace] = lambda: ws
    yield ws
    app.dependency_overrides.clear()


@pytest.fixture
def client(workspace):
    return TestClient(app)


def upload(client, content, filename="My Shop.zip", **data):
    return client.post(
        "/api/apps/upload",
        files={"file": (filename, content, "application/zip")},
        data=data,
    )


def test_upload_creates_an_operation_and_stores_the_sources(client, workspace):
    response = upload(client, zip_bytes({"shop/Dockerfile": "FROM python", "shop/app.py": "x"}))
    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "my-shop" and body["status"] == "received"
    assert body["source"]["file_count"] == 2
    assert body["source"]["stripped_prefix"] == "shop"
    assert len(body["source"]["sha256"]) == 64
    assert (workspace.source_dir(body["id"]) / "Dockerfile").read_text() == "FROM python"
    assert list(workspace.tmp_dir.iterdir()) == []  # aucun temporaire résiduel


def test_explicit_name_is_used_and_validated(client):
    ok = upload(client, zip_bytes({"a.txt": "x"}), name="payments")
    assert ok.json()["name"] == "payments"
    bad = upload(client, zip_bytes({"a.txt": "x"}), name="Bad_Name")
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "invalid_name"


def test_detail_list_and_files_endpoints(client):
    op_id = upload(client, zip_bytes({"Dockerfile": "x", "src/a.py": "yy"})).json()["id"]

    detail = client.get(f"/api/apps/{op_id}").json()
    assert detail["events"][0]["stage"] == "received"

    listing = client.get("/api/apps").json()
    assert [o["id"] for o in listing] == [op_id]

    files = client.get(f"/api/apps/{op_id}/files").json()
    assert files == {
        "files": [{"path": "Dockerfile", "size_bytes": 1}, {"path": "src/a.py", "size_bytes": 2}],
        "truncated": False,
    }


def test_unknown_operation_is_404_and_bad_id_is_422(client):
    assert client.get("/api/apps/" + "0" * 32).status_code == 404
    assert client.get("/api/apps/..%2F..%2Fetc").status_code in (404, 422)
    assert client.get("/api/apps/not-an-id").status_code == 422
    assert client.delete("/api/apps/" + "0" * 32).status_code == 404


def test_delete_removes_record_and_files(client, workspace):
    op_id = upload(client, zip_bytes({"a.txt": "x"})).json()["id"]
    assert client.delete(f"/api/apps/{op_id}").status_code == 204
    assert client.get(f"/api/apps/{op_id}").status_code == 404
    assert not (workspace.operations_dir / op_id).exists()


def test_not_a_zip_is_rejected_and_nothing_is_kept(client, workspace):
    response = upload(client, b"plain text")
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "not_a_zip"
    assert client.get("/api/apps").json() == []
    assert not any(workspace.operations_dir.glob("*")) if workspace.operations_dir.exists() else True


def test_path_traversal_archive_is_rejected(client, tmp_path):
    response = upload(client, zip_bytes({"ok.txt": "x", "../evil.txt": "bad"}))
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "unsafe_path"
    assert client.get("/api/apps").json() == []


def test_oversized_upload_is_413(client):
    big = zip_bytes({"data.bin": __import__("os").urandom(300 * 1024)})
    response = upload(client, big)
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "upload_too_large"


def test_decompression_bomb_is_413(client):
    response = upload(client, zip_bytes({"zeros.bin": b"\0" * (3 * 1024 * 1024)}))
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "too_large"


def test_upload_requires_api_key_when_configured(client, monkeypatch):
    import dataclasses
    from app import security
    monkeypatch.setattr(security, "settings", dataclasses.replace(security.settings, api_key="k"))
    assert upload(client, zip_bytes({"a": "x"})).status_code == 401
    ok = client.post(
        "/api/apps/upload",
        files={"file": ("a.zip", zip_bytes({"a.txt": "x"}), "application/zip")},
        headers={"X-API-Key": "k"},
    )
    assert ok.status_code == 201


@pytest.mark.parametrize("filename,expected", [
    ("My Shop.zip", "my-shop"), ("../../x/Boutique_v2.1.zip", "boutique-v2-1"),
    ("日本語.zip", "app"), (None, "app"), ("-.zip", "app"),
])
def test_app_name_derivation(filename, expected):
    assert service.derive_app_name(filename) == expected
