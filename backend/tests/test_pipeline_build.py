"""Tests unitaires du build Docker (sans daemon Docker ni cluster Kubernetes)."""
import importlib
import subprocess
import sys
import types
from pathlib import Path

import pytest

# Le module pipeline référence le client Kubernetes à l'import. Les tests de build
# n'utilisent pas ce client : un stub permet de tester même sans SDK installé.
_original_kubernetes = sys.modules.get("kubernetes")
_original_app_kube = sys.modules.get("app.kube")
if _original_kubernetes is None:
    sys.modules["kubernetes"] = types.ModuleType("kubernetes")
    sys.modules["kubernetes"].client = types.SimpleNamespace(ApiException=type("ApiException", (Exception,), {}))
if _original_app_kube is None:
    kube_stub = types.ModuleType("app.kube")
    kube_stub.get_apis = lambda: None
    sys.modules["app.kube"] = kube_stub

pipeline = importlib.import_module("app.services.intake.pipeline")
# Les stubs ne doivent pas contaminer la collecte des autres tests.
if _original_kubernetes is None:
    sys.modules.pop("kubernetes", None)
else:
    sys.modules["kubernetes"] = _original_kubernetes
if _original_app_kube is None:
    sys.modules.pop("app.kube", None)
else:
    sys.modules["app.kube"] = _original_app_kube
from app.models.operations import Stage
from app.services.intake.service import Workspace
from app.services.intake.archive import Limits
from app.store.operations import OperationStore


@pytest.fixture
def workspace(tmp_path):
    data = tmp_path / "data"
    store = OperationStore(data / "platform.db")
    ws = Workspace(data_dir=data, max_upload_bytes=50 * 1024 * 1024,
                   limits=Limits(max_files=100, max_total_bytes=200 * 1024 * 1024), store=store)
    op_id = "a" * 32
    store.create(op_id=op_id, name="demo-app", source_type="zip", source={}, message="received")
    store.transition(op_id, Stage.ANALYZED, "analysis passed")
    source = ws.source_dir(op_id)
    source.mkdir(parents=True, exist_ok=True)
    (source / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    return ws, op_id


def test_build_success_records_image_logs_and_built_status(workspace, monkeypatch):
    ws, op_id = workspace
    def fake_run(command, **kwargs):
        assert command[:4] == ["docker", "build", "--tag", f"observability-demo-app:{op_id[:12]}"]
        assert kwargs["timeout"] == pipeline.settings.docker_build_timeout_seconds
        return subprocess.CompletedProcess(command, 0, stdout="built output", stderr="")
    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)

    result = pipeline.build_image(ws, op_id)

    assert result["success"] is True
    assert result["image"] == f"observability-demo-app:{op_id[:12]}"
    assert "built output" in result["logs"]
    operation = ws.store.get(op_id)
    assert operation.status == Stage.BUILT
    assert operation.source["build"]["success"] is True
    assert operation.source["build"]["image"] == result["image"]


def test_build_nonzero_exit_records_failure(workspace, monkeypatch):
    ws, op_id = workspace
    monkeypatch.setattr(pipeline.subprocess, "run", lambda command, **kwargs:
        subprocess.CompletedProcess(command, 1, stdout="output", stderr="build error"))

    with pytest.raises(pipeline.PipelineError) as error:
        pipeline.build_image(ws, op_id)

    assert error.value.code == "docker_build_failed"
    operation = ws.store.get(op_id)
    assert operation.status == Stage.FAILED
    assert operation.source["build"]["success"] is False
    assert "build error" in operation.source["build"]["logs"]


def test_build_timeout_handles_bytes_output(workspace, monkeypatch):
    ws, op_id = workspace
    def timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 1, output=b"stdout", stderr=b"stderr")
    monkeypatch.setattr(pipeline.subprocess, "run", timeout)

    with pytest.raises(pipeline.PipelineError) as error:
        pipeline.build_image(ws, op_id)

    assert error.value.code == "docker_build_timeout"
    operation = ws.store.get(op_id)
    assert operation.status == Stage.FAILED
    assert "stdout" in operation.source["build"]["logs"]
    assert "stderr" in operation.source["build"]["logs"]


def test_build_rejects_context_outside_source(workspace):
    ws, op_id = workspace
    with pytest.raises(pipeline.PipelineError) as error:
        pipeline.build_image(ws, op_id, "../../")
    assert error.value.code == "invalid_context"
