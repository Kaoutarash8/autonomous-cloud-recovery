"""Build Docker et déploiement Kubernetes du scénario B."""

import logging
import re
import subprocess
import tempfile
import time
from pathlib import Path

from kubernetes import client

from app.config import settings
from app.kube import get_apis, KubernetesUnavailable
from app.models.operations import Stage
from app.services.intake.service import Workspace

logger = logging.getLogger("uvicorn.error")

NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class PipelineError(Exception):
    def __init__(self, code: str, message: str, status: int = 500):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _mark_failed(workspace, operation_id, message, error):
    try:
        workspace.store.transition(
            operation_id,
            Stage.FAILED,
            message,
            error=error,
        )
    except Exception:
        logger.exception("Could not mark operation %s as FAILED", operation_id)


def build_image(workspace: Workspace, operation_id: str, directory: str = ".") -> dict:
    op = workspace.store.get(operation_id)
    if op is None:
        raise PipelineError("not_found", "Operation not found.", 404)

    source = workspace.source_dir(operation_id).resolve()
    context = (source / directory).resolve()

    if not context.is_relative_to(source) or not context.is_dir():
        raise PipelineError("invalid_context", "Build context must be an existing folder inside source.", 422)

    dockerfile = context / "Dockerfile"
    if not dockerfile.is_file() or dockerfile.is_symlink():
        raise PipelineError("dockerfile_missing", "A regular Dockerfile is required in the build context.", 422)

    image = f"{settings.image_prefix}-{op.name}:{operation_id[:12]}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,180}:[a-zA-Z0-9._-]{1,128}", image):
        raise PipelineError("invalid_image_reference", "Generated image reference is invalid.", 422)

    if not workspace.store.claim(
        operation_id,
        (Stage.ANALYZED, Stage.FAILED, Stage.AWAITING_INPUT, Stage.BUILT),
        Stage.BUILDING,
        "Docker image build started.",
    ):
        raise PipelineError("invalid_state", f"Operation is currently '{op.status.value}'.", 409)

    try:
        result = subprocess.run(
            [settings.docker_binary, "build", "--tag", image, "--file", str(dockerfile), str(context)],
            cwd=str(context),
            capture_output=True,
            text=True,
            timeout=settings.docker_build_timeout_seconds,
            check=False,
        )

        logs = ((result.stdout or "") + "\n" + (result.stderr or ""))[-12000:]

        if result.returncode:
            workspace.store.transition(
                operation_id,
                Stage.FAILED,
                "Docker image build failed.",
                error=f"docker_build_failed (exit {result.returncode})",
            )
            workspace.store.update_source(operation_id, {
                "build": {
                    "image": image,
                    "success": False,
                    "exit_code": result.returncode,
                    "logs": logs,
                }
            })
            raise PipelineError(
                "docker_build_failed",
                f"Docker build failed (exit {result.returncode}). Logs: {logs}",
                500,
            )

        workspace.store.update_source(operation_id, {
            "build": {"image": image, "success": True, "logs": logs}
        })
        workspace.store.transition(
            operation_id,
            Stage.BUILT,
            f"Docker image built successfully: {image}.",
        )
        return {"operation_id": operation_id, "image": image, "success": True, "logs": logs}

    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")

        logs = (stdout + "\n" + stderr)[-12000:]
        workspace.store.transition(
            operation_id,
            Stage.FAILED,
            "Docker image build timed out.",
            error="docker_build_timeout",
        )
        workspace.store.update_source(operation_id, {
            "build": {"image": image, "success": False, "logs": logs}
        })
        raise PipelineError(
            "docker_build_timeout",
            "Docker build exceeded its configured timeout.",
            504,
        ) from error

    except FileNotFoundError as error:
        workspace.store.transition(
            operation_id,
            Stage.FAILED,
            "Docker executable unavailable.",
            error="docker_unavailable",
        )
        raise PipelineError(
            "docker_unavailable",
            "Docker CLI not found; install Docker or configure DOCKER_BINARY.",
            503,
        ) from error


def deploy_image(
    workspace: Workspace,
    operation_id: str,
    namespace: str = "default",
    port: int = 8080,
    replicas: int = 1,
) -> dict:
    op = workspace.store.get(operation_id)
    if op is None:
        raise PipelineError("not_found", "Operation not found.", 404)

    build = op.source.get("build", {})
    image = build.get("image")

    if not build.get("success") or not image:
        raise PipelineError("image_not_built", "Build a Docker image successfully before deployment.", 409)

    if not NAME_RE.fullmatch(namespace):
        raise PipelineError("invalid_namespace", "Namespace must follow DNS-1123 naming.", 422)

    if not 1 <= port <= 65535 or not 1 <= replicas <= 10:
        raise PipelineError("invalid_parameters", "Port must be 1..65535 and replicas 1..10.", 422)

    if not workspace.store.claim(
        operation_id,
        (Stage.BUILT, Stage.FAILED),
        Stage.DEPLOYING,
        "Kubernetes deployment started.",
    ):
        raise PipelineError("invalid_state", f"Operation is currently '{op.status.value}'.", 409)

    name = op.name
    labels = {
        "app.kubernetes.io/name": name,
        "observability-platform/operation": operation_id[:12],
    }

    try:
        # Exporter l'image en archive puis la charger dans Kind.
        with tempfile.TemporaryDirectory(prefix="observability-kind-") as temp_dir:
            archive = str(Path(temp_dir) / "image.tar")

            save_result = subprocess.run(
                [
                    settings.docker_binary,
                    "image",
                    "save",
                    "--platform",
                    "linux/amd64",
                    "--output",
                    archive,
                    image,
                ],
                capture_output=True,
                text=True,
                timeout=settings.deployment_timeout_seconds,
                check=False,
            )

            save_logs = ((save_result.stdout or "") + "\n" + (save_result.stderr or ""))[-12000:]

            if save_result.returncode != 0:
                _mark_failed(
                    workspace,
                    operation_id,
                    "Docker image export failed.",
                    "docker_image_export_failed",
                )
                raise PipelineError(
                    "docker_image_export_failed",
                    f"Docker image export failed. Logs: {save_logs}",
                    502,
                )

            kind_result = subprocess.run(
                [
                    settings.kind_binary,
                    "load",
                    "image-archive",
                    archive,
                    "--name",
                    settings.kind_cluster_name,
                ],
                capture_output=True,
                text=True,
                timeout=settings.deployment_timeout_seconds,
                check=False,
            )

            kind_logs = (
                save_logs
                + "\n"
                + (kind_result.stdout or "")
                + "\n"
                + (kind_result.stderr or "")
            )[-12000:]

            if kind_result.returncode != 0:
                _mark_failed(
                    workspace,
                    operation_id,
                    "Could not load Docker image archive into Kind.",
                    "kind_image_load_failed",
                )
                raise PipelineError(
                    "kind_image_load_failed",
                    f"Kind image loading failed. Logs: {kind_logs}",
                    502,
                )

        apis = get_apis()

        # Le namespace doit exister : aucune création automatique.
        apis.core.read_namespace(namespace)

        container = client.V1Container(
            name=name,
            image=image,
            ports=[client.V1ContainerPort(container_port=port)],
            image_pull_policy="IfNotPresent",
        )
        pod_spec = client.V1PodSpec(containers=[container])
        template = client.V1PodTemplateSpec(
            metadata=client.V1ObjectMeta(labels=labels),
            spec=pod_spec,
        )
        deployment_spec = client.V1DeploymentSpec(
            replicas=replicas,
            selector=client.V1LabelSelector(match_labels=labels),
            template=template,
        )
        deployment = client.V1Deployment(
            metadata=client.V1ObjectMeta(name=name, labels=labels),
            spec=deployment_spec,
        )

        try:
            apis.apps.create_namespaced_deployment(namespace, deployment)
        except client.ApiException as error:
            if error.status != 409:
                raise
            apis.apps.patch_namespaced_deployment(name, namespace, deployment)

        service = client.V1Service(
            metadata=client.V1ObjectMeta(name=name, labels=labels),
            spec=client.V1ServiceSpec(
                selector=labels,
                ports=[client.V1ServicePort(port=port, target_port=port)],
                type="ClusterIP",
            ),
        )

        try:
            apis.core.create_namespaced_service(namespace, service)
        except client.ApiException as error:
            if error.status != 409:
                raise
            apis.core.patch_namespaced_service(name, namespace, service)

        workspace.store.update_source(operation_id, {
            "deployment": {
                "namespace": namespace,
                "deployment": name,
                "service": name,
                "port": port,
                "replicas": replicas,
                "image": image,
                "kind_image_load_logs": kind_logs,
            }
        })
        workspace.store.transition(
            operation_id,
            Stage.VERIFYING,
            "Deployment and Service resources created.",
        )

        deadline = time.monotonic() + settings.deployment_timeout_seconds
        ready = False

        while time.monotonic() < deadline:
            current = apis.apps.read_namespaced_deployment(name, namespace)
            ready_replicas = current.status.ready_replicas or 0

            if ready_replicas >= replicas:
                ready = True
                break

            time.sleep(2)

        if not ready:
            _mark_failed(
                workspace,
                operation_id,
                "Deployment rollout timed out.",
                "deployment_rollout_timeout",
            )
            raise PipelineError(
                "deployment_rollout_timeout",
                "Kubernetes Deployment did not become ready before timeout.",
                504,
            )

        workspace.store.transition(
            operation_id,
            Stage.DEPLOYED,
            "Deployment rollout verified and ready.",
        )
        return {
            "operation_id": operation_id,
            "namespace": namespace,
            "deployment": name,
            "service": name,
            "image": image,
            "port": port,
            "replicas": replicas,
        }

    except PipelineError:
        raise

    except subprocess.TimeoutExpired as error:
        _mark_failed(
            workspace,
            operation_id,
            "Kind image loading timed out.",
            "kind_image_load_timeout",
        )
        raise PipelineError(
            "kind_image_load_timeout",
            "Kind image loading exceeded its configured timeout.",
            504,
        ) from error

    except FileNotFoundError as error:
        _mark_failed(
            workspace,
            operation_id,
            "Kind executable unavailable.",
            "kind_unavailable",
        )
        raise PipelineError(
            "kind_unavailable",
            "Kind CLI not found. Install Kind or configure KIND_BINARY.",
            503,
        ) from error

    except KubernetesUnavailable as error:
        _mark_failed(
            workspace,
            operation_id,
            "Kubernetes configuration unavailable.",
            "kubernetes_unavailable",
        )
        raise PipelineError(
            "kubernetes_unavailable",
            str(error),
            503,
        ) from error

    except client.ApiException as error:
        _mark_failed(
            workspace,
            operation_id,
            "Kubernetes deployment failed.",
            f"kubernetes_deploy_failed: {error.status}",
        )
        raise PipelineError(
            "kubernetes_deploy_failed",
            error.reason or "Kubernetes API error.",
            error.status if error.status and 400 <= error.status <= 599 else 502,
        ) from error

    except Exception as error:
        logger.exception("Unexpected deployment error for operation %s", operation_id)
        _mark_failed(
            workspace,
            operation_id,
            "Unexpected deployment error.",
            "deployment_unexpected_error",
        )
        raise PipelineError(
            "deployment_unexpected_error",
            "An unexpected error occurred during deployment.",
            500,
        ) from error
