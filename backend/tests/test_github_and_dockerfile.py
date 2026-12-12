"""Dockerfile imposé (jamais généré) et import d'un dépôt GitHub."""
import io
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import apps as apps_router
from app.services.intake import github, service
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
        data_dir=tmp_path, max_upload_bytes=200 * 1024,
        limits=Limits(max_files=200, max_total_bytes=5 * 1024 * 1024),
        store=OperationStore(tmp_path / "platform.db"),
    )
    app.dependency_overrides[apps_router.get_workspace] = lambda: ws
    yield ws
    app.dependency_overrides.clear()


@pytest.fixture
def client(workspace):
    return TestClient(app)


def fake_github(monkeypatch, handler):
    monkeypatch.setattr(apps_router, "_github_transport", lambda: httpx.MockTransport(handler))


NO_DOCKERFILE = {"shop/app.py": "print(1)\n", "shop/requirements.txt": "flask\n"}


def test_missing_dockerfile_puts_operation_in_awaiting_input(client):
    op = client.post("/api/apps/upload", files={"file": ("shop.zip", zip_bytes(NO_DOCKERFILE))}).json()
    report = client.post(f"/api/apps/{op['id']}/analyze").json()
    assert report["verdict"] == "dockerfile_required" and report["recommended_action"] == "provide_dockerfile"
    detail = client.get(f"/api/apps/{op['id']}").json()
    assert detail["status"] == "awaiting_input"
    assert "Dockerfile is required" in detail["events"][-1]["message"]


def test_user_provides_dockerfile_then_application_becomes_ready(client, workspace):
    op = client.post("/api/apps/upload", files={"file": ("shop.zip", zip_bytes(NO_DOCKERFILE))}).json()
    client.post(f"/api/apps/{op['id']}/analyze")
    dockerfile = "FROM python:3.12-slim\nEXPOSE 8080\nUSER 1000\nCMD [\"python\", \"app.py\"]\n"
    response = client.post(f"/api/apps/{op['id']}/dockerfile", json={"content": dockerfile})
    assert response.status_code == 200 and response.json()["status"] == "received"
    assert (workspace.source_dir(op["id"]) / "Dockerfile").read_text() == dockerfile
    report = client.post(f"/api/apps/{op['id']}/analyze").json()
    assert report["verdict"] == "ready"
    assert client.get(f"/api/apps/{op['id']}").json()["status"] == "analyzed"


def test_dockerfile_directory_cannot_escape_sources(client):
    op = client.post("/api/apps/upload", files={"file": ("shop.zip", zip_bytes(NO_DOCKERFILE))}).json()
    for directory in ("..", "../..", "/etc", "missing"):
        r = client.post(f"/api/apps/{op['id']}/dockerfile", json={"content": "FROM x", "directory": directory})
        assert r.status_code == 422 and r.json()["detail"]["code"] == "invalid_directory"


def test_dockerfile_unknown_operation_and_empty_content(client):
    assert client.post("/api/apps/" + "0" * 32 + "/dockerfile", json={"content": "FROM x"}).status_code == 404
    op = client.post("/api/apps/upload", files={"file": ("shop.zip", zip_bytes(NO_DOCKERFILE))}).json()
    assert client.post(f"/api/apps/{op['id']}/dockerfile", json={"content": ""}).status_code == 422


@pytest.mark.parametrize("url, expected", [
    ("https://github.com/acme/shop", ("acme", "shop", None)),
    ("https://github.com/acme/shop.git", ("acme", "shop", None)),
    ("https://github.com/acme/shop/tree/feature/x", ("acme", "shop", "feature/x")),
])
def test_parse_valid_github_urls(url, expected):
    ref = github.parse_repo_url(url)
    assert (ref.owner, ref.repo, ref.ref) == expected


@pytest.mark.parametrize("url", [
    "http://github.com/acme/shop", "https://evil.com/acme/shop", "https://github.com.evil.com/a/b",
    "https://user:pw@github.com/acme/shop", "https://github.com/acme", "https://github.com:8443/a/b",
    "git@github.com:acme/shop.git", "https://github.com/../shop", "", "file:///etc/passwd",
])
def test_parse_rejects_bad_urls(url):
    with pytest.raises(github.GithubError) as error:
        github.parse_repo_url(url)
    assert error.value.status == 422


def test_import_from_github_creates_operation(client, workspace, monkeypatch):
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx.Response(200, content=zip_bytes({"shop-main/Dockerfile": "FROM python", "shop-main/app.py": "x"}))

    fake_github(monkeypatch, handler)
    response = client.post("/api/apps/github", json={"url": "https://github.com/acme/Shop", "ref": "main"})
    assert response.status_code == 201
    body = response.json()
    assert seen["url"] == "https://codeload.github.com/acme/Shop/zip/main"
    assert body["name"] == "shop" and body["source_type"] == "github" and body["status"] == "received"
    assert body["source"]["repository"] == "https://github.com/acme/Shop" and body["source"]["ref"] == "main"
    assert (workspace.source_dir(body["id"]) / "Dockerfile").exists()
    assert list(workspace.tmp_dir.iterdir()) == []


@pytest.mark.parametrize("status, code, http", [
    (404, "repository_not_found", 404), (302, "github_unavailable", 502), (500, "github_unavailable", 502),
])
def test_github_errors_are_mapped(client, monkeypatch, status, code, http):
    fake_github(monkeypatch, lambda request: httpx.Response(status))
    r = client.post("/api/apps/github", json={"url": "https://github.com/acme/shop"})
    assert r.status_code == http and r.json()["detail"]["code"] == code


def test_github_repository_too_large_and_not_a_zip(client, workspace, monkeypatch):
    fake_github(monkeypatch, lambda request: httpx.Response(200, content=b"x" * (300 * 1024)))
    r = client.post("/api/apps/github", json={"url": "https://github.com/acme/shop"})
    assert r.status_code == 413 and r.json()["detail"]["code"] == "repository_too_large"
    fake_github(monkeypatch, lambda request: httpx.Response(200, content=b"not a zip"))
    r = client.post("/api/apps/github", json={"url": "https://github.com/acme/shop"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "not_a_zip"
    assert list(workspace.tmp_dir.iterdir()) == []


def test_github_invalid_url_and_name(client):
    assert client.post("/api/apps/github", json={"url": "https://evil.com/a/b"}).status_code == 422
    r = client.post("/api/apps/github", json={"url": "https://github.com/a/b", "name": "Bad Name!"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "invalid_name"


def test_private_repository_uses_token_and_never_forwards_it(client, workspace, monkeypatch):
    calls = []

    def handler(request):
        calls.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://codeload.github.com/acme/shop/legacy.zip/abc"})
        return httpx.Response(200, content=zip_bytes({"shop/Dockerfile": "FROM python", "shop/app.py": "x"}))

    fake_github(monkeypatch, handler)
    r = client.post("/api/apps/github", json={"url": "https://github.com/acme/shop", "token": "ghp_secret"})
    assert r.status_code == 201 and "ghp_secret" not in r.text
    assert calls[0] == ("https://api.github.com/repos/acme/shop/zipball", "Bearer ghp_secret")
    assert calls[1][1] is None  # le jeton n'est pas transmis à l'hôte de téléchargement


def test_private_repository_without_token_explains_what_to_do(client, monkeypatch):
    fake_github(monkeypatch, lambda request: httpx.Response(404))
    r = client.post("/api/apps/github", json={"url": "https://github.com/acme/secret"})
    assert r.status_code == 404 and "token" in r.json()["detail"]["message"]


def test_rejected_token_and_untrusted_redirect(client, monkeypatch):
    fake_github(monkeypatch, lambda request: httpx.Response(401))
    r = client.post("/api/apps/github", json={"url": "https://github.com/a/b", "token": "bad"})
    assert r.status_code == 401 and r.json()["detail"]["code"] == "github_token_rejected"
    fake_github(monkeypatch, lambda request: httpx.Response(302, headers={"location": "https://evil.example/x.zip"}))
    r = client.post("/api/apps/github", json={"url": "https://github.com/a/b", "token": "t"})
    assert r.status_code == 502
