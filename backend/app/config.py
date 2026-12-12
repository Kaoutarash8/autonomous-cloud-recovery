"""Configuration centralisée de la plateforme."""
import os
from dataclasses import dataclass


def _env_str(name: str, default: str) -> str:
    value = os.getenv(name)
    return value.strip() if value and value.strip() else default


def _env_url(name: str, default: str) -> str:
    return _env_str(name, default).rstrip("/")


def _env_positive_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if value <= 0:
        raise ValueError(f"{name} must be greater than 0, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    prometheus_url: str
    loki_url: str
    tempo_url: str
    alertmanager_url: str
    loki_tenant_id: str
    http_timeout_seconds: int
    probe_timeout_seconds: int
    log_window_minutes: int
    cpu_rate_window_minutes: int
    api_key: str
    data_dir: str
    max_upload_bytes: int
    max_extracted_bytes: int
    max_archive_files: int
    docker_binary: str
    docker_build_timeout_seconds: int
    image_prefix: str
    deployment_timeout_seconds: int
    kind_binary: str
    kind_cluster_name: str
    grafana_url: str = ""
    grafana_dashboard_metrics: str = ""
    grafana_dashboard_logs: str = ""
    grafana_dashboard_traces: str = ""
    grafana_var_app: str = ""
    grafana_var_namespace: str = ""
    cors_origins: tuple = ()
    frontend_dir: str = ""


def load_settings() -> Settings:
    return Settings(
        prometheus_url=_env_url("PROMETHEUS_URL", "http://localhost:9090"),
        loki_url=_env_url("LOKI_URL", "http://localhost:3100"),
        tempo_url=_env_url("TEMPO_URL", "http://localhost:3200"),
        alertmanager_url=_env_url("ALERTMANAGER_URL", "http://localhost:9093"),
        loki_tenant_id=_env_str("LOKI_TENANT_ID", "fake"),
        http_timeout_seconds=_env_positive_int("HTTP_TIMEOUT_SECONDS", 20),
        probe_timeout_seconds=_env_positive_int("PROBE_TIMEOUT_SECONDS", 5),
        log_window_minutes=_env_positive_int("LOG_WINDOW_MINUTES", 60),
        cpu_rate_window_minutes=_env_positive_int("CPU_RATE_WINDOW_MINUTES", 5),
        api_key=_env_str("API_KEY", ""),
        data_dir=_env_str("DATA_DIR", "./data"),
        max_upload_bytes=_env_positive_int("MAX_UPLOAD_MB", 50) * 1024 * 1024,
        max_extracted_bytes=_env_positive_int("MAX_EXTRACTED_MB", 200) * 1024 * 1024,
        max_archive_files=_env_positive_int("MAX_ARCHIVE_FILES", 5000),
        docker_binary=_env_str("DOCKER_BINARY", "docker"),
        docker_build_timeout_seconds=_env_positive_int("DOCKER_BUILD_TIMEOUT_SECONDS", 900),
        image_prefix=_env_str("IMAGE_PREFIX", "observability"),
        deployment_timeout_seconds=_env_positive_int("DEPLOYMENT_TIMEOUT_SECONDS", 180),
        kind_binary=_env_str("KIND_BINARY", "kind"),
        kind_cluster_name=_env_str("KIND_CLUSTER_NAME", "observability"),
        grafana_url=_env_url("GRAFANA_URL", ""),
        grafana_dashboard_metrics=_env_str("GRAFANA_DASHBOARD_METRICS", ""),
        grafana_dashboard_logs=_env_str("GRAFANA_DASHBOARD_LOGS", ""),
        grafana_dashboard_traces=_env_str("GRAFANA_DASHBOARD_TRACES", ""),
        grafana_var_app=_env_str("GRAFANA_VAR_APP", ""),
        grafana_var_namespace=_env_str("GRAFANA_VAR_NAMESPACE", ""),
        cors_origins=tuple(
            o.strip().rstrip("/")
            for o in _env_str("CORS_ORIGINS", "").split(",") if o.strip()
        ),
        frontend_dir=_env_str("FRONTEND_DIR", ""),
    )


settings = load_settings()
