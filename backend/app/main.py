import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Annotated

from pathlib import Path as FsPath

from fastapi import Depends, FastAPI, HTTPException, Path
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from kubernetes import client
from urllib3.exceptions import HTTPError as Urllib3HTTPError

from app import kube, security
from app.config import settings
from app.kube import KubernetesUnavailable, run_k8s
from app.routers import analysis as analysis_router
from app.routers import apps as apps_router
from app.services import telemetry_service
from app.services.analysis_engine import (
    analyze_metrics,
    analyze_resource_usage,
    build_observability_report
)
from app.services.observability_configurator import extract_signals, generate_config
from app.services.technology_detector import analyze_image
from app.validation import NAMESPACE_MAX_LENGTH, NAMESPACE_PATTERN

logger = logging.getLogger("uvicorn.error")

# Un namespace reçu dans l'URL est validé (format DNS-1123) avant tout usage,
# y compris dans les requêtes PromQL et LogQL.
Namespace = Annotated[
    str,
    Path(
        min_length=1,
        max_length=NAMESPACE_MAX_LENGTH,
        pattern=NAMESPACE_PATTERN,
        description="Kubernetes namespace name"
    )
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not security.api_key_enabled():
        logger.warning("API_KEY is not set: /api/* routes are unauthenticated.")
    try:
        await run_k8s(kube.get_apis)
    except KubernetesUnavailable as error:
        logger.warning("%s The API starts anyway; Kubernetes routes return 503.", error)
    yield


app = FastAPI(
    title="Observability Platform",
    description="Cloud-Native Observability Management Platform",
    version="0.6.0",
    lifespan=lifespan,
    dependencies=[Depends(security.require_api_key)]
)


# CORS : uniquement si des origines sont déclarées (CORS_ORIGINS). Servi par la
# plateforme elle-même sous /ui, le frontend est de même origine et n'en a pas besoin.
if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["X-API-Key", "Content-Type"],
    )


# ---------------------------------------------------------------------------
# Gestion centralisée des erreurs Kubernetes
# ---------------------------------------------------------------------------
app.include_router(apps_router.router)
app.include_router(analysis_router.router)


@app.exception_handler(KubernetesUnavailable)
async def kubernetes_unavailable_handler(_request, error: KubernetesUnavailable):
    return JSONResponse(status_code=503, content={"detail": str(error)})


@app.exception_handler(client.ApiException)
async def kubernetes_api_error_handler(_request, error: client.ApiException):
    status = error.status if isinstance(error.status, int) and 400 <= error.status <= 599 else 502
    return JSONResponse(
        status_code=status,
        content={"detail": error.reason or "Kubernetes API error"}
    )


@app.exception_handler(Urllib3HTTPError)
async def kubernetes_connection_error_handler(_request, error: Urllib3HTTPError):
    logger.warning("Kubernetes API connection failed: %r", error)
    return JSONResponse(
        status_code=503,
        content={"detail": "Kubernetes API unreachable"}
    )


def _source_error(source: str, error: Exception) -> HTTPException:
    logger.warning("%s request failed: %r", source, error)
    return HTTPException(
        status_code=502,
        detail=f"{source} request failed: {telemetry_service.describe_error(error)}"
    )


# ---------------------------------------------------------------------------
# Routes générales
# ---------------------------------------------------------------------------

@app.get("/")
def root():
    return {"message": "Observability Platform API", "status": "running"}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/api/config/grafana")
def grafana_config():
    """Configuration d'intégration Grafana lue par le frontend (aucun secret)."""
    return {
        "base_url": settings.grafana_url,
        "dashboards": {
            "metrics": settings.grafana_dashboard_metrics,
            "logs": settings.grafana_dashboard_logs,
            "traces": settings.grafana_dashboard_traces,
        },
        "variables": {
            "app": settings.grafana_var_app or None,
            "namespace": settings.grafana_var_namespace or None,
        },
    }


# ---------------------------------------------------------------------------
# Découverte Kubernetes
# ---------------------------------------------------------------------------

@app.get("/api/namespaces")
def discover_namespaces():
    apis = kube.get_apis()
    return [
        {"name": ns.metadata.name, "status": ns.status.phase}
        for ns in apis.core.list_namespace().items
    ]


@app.get("/api/discovery/{namespace}")
def discover_applications(namespace: Namespace):
    apis = kube.get_apis()
    deployments = apis.apps.list_namespaced_deployment(namespace)
    pods = apis.core.list_namespaced_pod(namespace)
    services = apis.core.list_namespaced_service(namespace)

    return {
        "namespace": namespace,
        "summary": {
            "deployments": len(deployments.items),
            "pods": len(pods.items),
            "services": len(services.items)
        },
        "deployments": [
            {
                "name": d.metadata.name,
                "replicas": d.status.replicas or 0,
                "ready_replicas": d.status.ready_replicas or 0,
                "images": [c.image for c in d.spec.template.spec.containers]
            }
            for d in deployments.items
        ],
        "pods": [
            {"name": p.metadata.name, "status": p.status.phase}
            for p in pods.items
        ],
        "services": [
            {"name": s.metadata.name, "type": s.spec.type}
            for s in services.items
        ]
    }


@app.get("/api/analysis/telemetry")
async def analyze_telemetry():
    try:
        return analyze_metrics(await telemetry_service.get_metrics())
    except Exception as error:
        raise _source_error("prometheus", error) from error


@app.get("/api/resources/{namespace}")
async def analyze_resources(namespace: Namespace):
    apis = await run_k8s(kube.get_apis)
    pods = (await run_k8s(apis.core.list_namespaced_pod, namespace)).items

    try:
        cpu = await telemetry_service.get_cpu_usage(namespace)
        memory = await telemetry_service.get_memory_usage(namespace)
    except Exception as error:
        raise _source_error("prometheus", error) from error

    return {
        "namespace": namespace,
        "resource_analysis": analyze_resource_usage(cpu, memory, pods)
    }


@app.get("/api/analysis/{namespace}")
def analyze_applications(namespace: Namespace):
    apis = kube.get_apis()
    deployments = apis.apps.list_namespaced_deployment(namespace)
    results = []

    for deployment in deployments.items:
        for container in deployment.spec.template.spec.containers:
            ports = [p.container_port for p in (container.ports or [])]
            env_names = [e.name for e in (container.env or [])]
            result = analyze_image(
                container.image, deployment.metadata.name,
                ports=ports, env_names=env_names
            )
            result["labels"] = deployment.metadata.labels or {}
            result["ports"] = ports
            result["environment_variables"] = env_names
            results.append(result)

    return {
        "namespace": namespace,
        "analyzed_containers": len(results),
        "technologies": results
    }


@app.get("/api/dependencies/{namespace}")
def discover_dependencies(namespace: Namespace):
    apis = kube.get_apis()
    deployments = apis.apps.list_namespaced_deployment(namespace)
    dependencies = []

    for deployment in deployments.items:
        for container in deployment.spec.template.spec.containers:
            for env in (container.env or []):
                if env.name.endswith("_ADDR") and env.value:
                    target = env.value.split(":")[0].split(".")[0]
                    dependencies.append({
                        "source": deployment.metadata.name,
                        "target": target,
                        "type": "service_dependency",
                        "evidence": env.name
                    })

    return {"namespace": namespace, "dependencies": dependencies}


@app.get("/api/configuration/{namespace}")
def configure_observability(namespace: Namespace):
    apis = kube.get_apis()
    deployments = apis.apps.list_namespaced_deployment(namespace)
    return {
        "namespace": namespace,
        "configurations": [
            generate_config(extract_signals(d))
            for d in deployments.items
        ]
    }


# ---------------------------------------------------------------------------
# Télémétrie
# ---------------------------------------------------------------------------

@app.get("/api/telemetry/status")
async def telemetry_status():
    return await telemetry_service.get_telemetry_status()


@app.get("/api/telemetry/metrics")
async def telemetry_metrics():
    try:
        metrics = await telemetry_service.get_metrics()
        return {"metrics": metrics, "status": telemetry_service.data_status(metrics)}
    except Exception as error:
        raise _source_error("prometheus", error) from error


@app.get("/api/telemetry/logs/{namespace}")
async def telemetry_logs(namespace: Namespace):
    try:
        logs = await telemetry_service.get_logs(namespace)
        return {"logs": logs, "status": telemetry_service.data_status(logs)}
    except Exception as error:
        raise _source_error("loki", error) from error


@app.get("/api/telemetry/traces")
async def telemetry_traces():
    try:
        traces = await telemetry_service.get_traces()
        return {"traces": traces, "status": telemetry_service.data_status(traces)}
    except Exception as error:
        raise _source_error("tempo", error) from error


@app.get("/api/telemetry/alerts")
async def telemetry_alerts():
    try:
        alerts = await telemetry_service.get_alerts()
        return {"alerts": alerts, "status": telemetry_service.data_status(alerts)}
    except Exception as error:
        raise _source_error("alertmanager", error) from error


# ---------------------------------------------------------------------------
# Rapport d'observabilité
# ---------------------------------------------------------------------------

@app.get("/api/analysis/observability/{namespace}")
async def analyze_observability(namespace: Namespace):
    apis = await run_k8s(kube.get_apis)
    deployments_response, pods_response = await asyncio.gather(
        run_k8s(apis.apps.list_namespaced_deployment, namespace),
        run_k8s(apis.core.list_namespaced_pod, namespace)
    )
    deployments = deployments_response.items
    pods = pods_response.items

    tasks = [
        telemetry_service.get_metrics(),
        telemetry_service.get_logs(namespace, limit=200),
        telemetry_service.get_traces(limit=100),
        telemetry_service.get_alerts(),
        telemetry_service.get_cpu_usage(namespace),
        telemetry_service.get_memory_usage(namespace),
        telemetry_service.get_deployment_health(namespace)
    ]

    results = await asyncio.gather(*tasks, return_exceptions=True)

    names = [
        "prometheus", "loki", "tempo", "alertmanager",
        "cpu", "memory", "deployment_metrics"
    ]

    data = {}
    errors = {}

    for name, result in zip(names, results):
        if isinstance(result, Exception):
            errors[name] = telemetry_service.describe_error(result)
            data[name] = {} if name == "deployment_metrics" else []
        else:
            data[name] = result

    source_errors = {
        name: errors[name]
        for name in ("prometheus", "loki", "tempo", "alertmanager")
        if name in errors
    }

    report = build_observability_report(
        namespace=namespace,
        metrics=data["prometheus"],
        logs=data["loki"],
        traces=data["tempo"],
        cpu_metrics=data["cpu"],
        memory_metrics=data["memory"],
        deployments=deployments,
        pods=pods,
        deployment_metrics=data["deployment_metrics"],
        alerts=data["alertmanager"],
        source_errors=source_errors
    )

    report["resource_data_available"] = (
        "cpu" not in errors and "memory" not in errors
    )
    report["deployment_metrics_error"] = errors.get("deployment_metrics")

    return report


# ---------------------------------------------------------------------------
# Interface web (frontend statique servi sous /ui, même origine que l'API)
# ---------------------------------------------------------------------------

def _frontend_dir() -> FsPath:
    if settings.frontend_dir:
        return FsPath(settings.frontend_dir)
    return FsPath(__file__).resolve().parents[2] / "frontend"


_FRONTEND = _frontend_dir()

if (_FRONTEND / "interface.html").is_file():
    @app.get("/ui/", include_in_schema=False)
    def ui_index():
        return FileResponse(_FRONTEND / "interface.html")

    app.mount("/ui", StaticFiles(directory=_FRONTEND), name="ui")
