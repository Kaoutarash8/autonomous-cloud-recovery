"""État de la couverture d'observabilité d'une application.

Ce module ne dit que ce qu'il peut établir. Pour chaque signal :

- ``enabled`` vaut True si un élément de configuration le prouve,
  False si la configuration de l'application montre qu'il n'est pas branché,
  None si cela ne peut pas être établi depuis l'API Kubernetes seule.
- ``status`` donne la raison (``detected``, ``not_detected``, ``disabled``,
  ``unverified``).

La disponibilité réelle des données (présentes dans Prometheus, Loki, Tempo)
est un sujet distinct, traité par le rapport d'observabilité.
"""

_TRACE_ENV_NAMES = {
    "COLLECTOR_SERVICE_ADDR",
    "ENABLE_TRACING",
    "JAEGER_AGENT_HOST",
    "JAEGER_ENDPOINT",
}
_FALSE_VALUES = {"", "0", "false", "off", "no"}


def extract_signals(deployment) -> dict:
    """Extrait d'un objet Deployment Kubernetes les faits utiles à la couverture."""
    template = deployment.spec.template
    metadata = getattr(template, "metadata", None)
    annotations = (getattr(metadata, "annotations", None) or {}) if metadata else {}
    env = {}
    ports = []
    for container in template.spec.containers:
        for item in (container.env or []):
            env[item.name] = item.value
        for port in (container.ports or []):
            ports.append(port.container_port)
    return {
        "name": deployment.metadata.name,
        "pod_annotations": dict(annotations),
        "env": env,
        "ports": ports,
    }


def _traces(env: dict) -> dict:
    otel = sorted(n for n in env if n.startswith("OTEL_"))
    named = sorted(n for n in env if n in _TRACE_ENV_NAMES)
    evidence = otel + named
    endpoint = (
        env.get("OTEL_EXPORTER_OTLP_ENDPOINT")
        or env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        or env.get("COLLECTOR_SERVICE_ADDR")
    )

    result = {
        "source": "Tempo",
        "collector": "OpenTelemetry Collector",
        "evidence": evidence,
        "exporter_endpoint": endpoint,
    }
    if not evidence:
        return {**result, "enabled": False, "status": "not_detected",
                "instrumentation_required": True}

    toggle = env.get("ENABLE_TRACING")
    if "ENABLE_TRACING" in env and str(toggle).strip().lower() in _FALSE_VALUES:
        return {**result, "enabled": False, "status": "disabled",
                "instrumentation_required": False}

    # Une variable OTEL_SERVICE_NAME seule ne prouve pas l'envoi des spans.
    if endpoint is None:
        return {**result, "enabled": None, "status": "unverified",
                "instrumentation_required": False}
    return {**result, "enabled": True, "status": "detected",
            "instrumentation_required": False}


def _metrics(annotations: dict) -> dict:
    scrape = str(annotations.get("prometheus.io/scrape", "")).lower() == "true"
    result = {
        "source": "Prometheus",
        "resource_metrics": "cAdvisor via kubelet (not verified here)",
        "app_metrics_path": annotations.get("prometheus.io/path"),
        "app_metrics_port": annotations.get("prometheus.io/port"),
    }
    if scrape:
        return {**result, "enabled": True, "status": "detected"}
    return {**result, "enabled": False, "status": "not_detected"}


def _logs() -> dict:
    return {
        "source": "Loki",
        "collector": "Grafana Alloy",
        "enabled": None,
        "status": "unverified",
        "note": "stdout/stderr collection depends on the cluster-wide collector; "
                "check Loki for actual data",
    }


def generate_config(deployment: dict) -> dict:
    """``deployment`` : au minimum ``{"name": ...}``, idéalement ``extract_signals``."""
    env = deployment.get("env") or {}
    annotations = deployment.get("pod_annotations") or {}
    return {
        "application": deployment["name"],
        "metrics": _metrics(annotations),
        "logs": _logs(),
        "traces": _traces(env),
    }
