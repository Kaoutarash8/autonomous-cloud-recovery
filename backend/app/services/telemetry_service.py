import httpx
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.validation import validate_namespace

PROMETHEUS_URL = settings.prometheus_url
LOKI_URL = settings.loki_url
TEMPO_URL = settings.tempo_url
ALERTMANAGER_URL = settings.alertmanager_url

LOKI_TENANT_ID = settings.loki_tenant_id
LOKI_HEADERS = {"X-Scope-OrgID": LOKI_TENANT_ID}


# ---------------------------------------------------------------------------
# Construction sûre des requêtes PromQL / LogQL
# ---------------------------------------------------------------------------

def escape_label_value(value: str) -> str:
    """Échappe une valeur placée entre guillemets dans PromQL ou LogQL."""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def _namespace_matcher(namespace: str) -> str:
    # Le namespace est validé (format DNS-1123) puis échappé : double sécurité.
    return f'namespace="{escape_label_value(validate_namespace(namespace))}"'


def cpu_usage_query(namespace: str) -> str:
    selector = f'{{{_namespace_matcher(namespace)},container!="",container!="POD"}}'
    return (
        "sum by (namespace, pod, container) "
        f"(rate(container_cpu_usage_seconds_total{selector}"
        f"[{settings.cpu_rate_window_minutes}m]))"
    )


def memory_usage_query(namespace: str) -> str:
    selector = f'{{{_namespace_matcher(namespace)},container!="",container!="POD"}}'
    return (
        "sum by (namespace, pod, container) "
        f"(container_memory_working_set_bytes{selector})"
    )


def deployment_replicas_query(metric: str, namespace: str) -> str:
    return f"{metric}{{{_namespace_matcher(namespace)}}}"


def logs_query(namespace: str) -> str:
    return f"{{{_namespace_matcher(namespace)}}}"


def describe_error(error: BaseException) -> str:
    """Message court et sans détail interne pour une erreur de source."""
    if isinstance(error, httpx.HTTPStatusError):
        return f"HTTP {error.response.status_code}"
    if isinstance(error, httpx.TimeoutException):
        return "timeout"
    if isinstance(error, httpx.ConnectError):
        return "connection refused or unreachable"
    if isinstance(error, httpx.HTTPError):
        return type(error).__name__
    message = str(error).strip()
    if message:
        return f"{type(error).__name__}: {message[:200]}"
    return type(error).__name__


# ---------------------------------------------------------------------------
# Accès aux sources
# ---------------------------------------------------------------------------

async def fetch_json(url: str, params=None, headers=None):
    async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
        response = await client.get(url, params=params, headers=headers)
        response.raise_for_status()
        return response.json()


async def query_prometheus(query: str):
    data = await fetch_json(
        f"{PROMETHEUS_URL}/api/v1/query",
        {"query": query}
    )
    return data.get("data", {}).get("result", [])


async def get_metrics():
    return await query_prometheus("up")


async def get_cpu_usage(namespace: str):
    return await query_prometheus(cpu_usage_query(namespace))


async def get_memory_usage(namespace: str):
    return await query_prometheus(memory_usage_query(namespace))


async def get_deployment_health(namespace: str):
    available = await query_prometheus(
        deployment_replicas_query("kube_deployment_status_replicas_available", namespace)
    )
    desired = await query_prometheus(
        deployment_replicas_query("kube_deployment_spec_replicas", namespace)
    )

    return {
        "available": available,
        "desired": desired
    }


async def get_logs(namespace: str, limit: int = 200):
    query = logs_query(namespace)
    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=settings.log_window_minutes)

    data = await fetch_json(
        f"{LOKI_URL}/loki/api/v1/query_range",
        {
            "query": query,
            "start": str(int(start.timestamp() * 1_000_000_000)),
            "end": str(int(end.timestamp() * 1_000_000_000)),
            "limit": limit,
            "direction": "backward"
        },
        headers=LOKI_HEADERS
    )

    return [
        {
            "stream": item.get("stream", {}),
            "values": item.get("values", [])
        }
        for item in data.get("data", {}).get("result", [])
    ]


async def get_traces(limit: int = 100):
    data = await fetch_json(
        f"{TEMPO_URL}/api/search",
        {"limit": limit}
    )
    return data.get("traces", [])


async def get_alerts():
    return await fetch_json(f"{ALERTMANAGER_URL}/api/v2/alerts")


# Chemin de santé propre à chaque source (la racine "/" n'est pas un contrôle fiable).
PROBE_PATHS = {
    "prometheus": "/-/ready",
    "loki": "/ready",
    "tempo": "/ready",
    "alertmanager": "/-/ready",
}


async def get_telemetry_status():
    services = {
        "prometheus": PROMETHEUS_URL,
        "loki": LOKI_URL,
        "tempo": TEMPO_URL,
        "alertmanager": ALERTMANAGER_URL
    }

    results = {}

    async with httpx.AsyncClient(timeout=settings.probe_timeout_seconds) as client:
        for name, url in services.items():
            probe = PROBE_PATHS[name]
            try:
                headers = LOKI_HEADERS if name == "loki" else None
                response = await client.get(f"{url}{probe}", headers=headers)
                results[name] = {
                    "status": "connected" if response.is_success else "error",
                    "http_code": response.status_code,
                    "probe": probe
                }
            except httpx.HTTPError as error:
                results[name] = {
                    "status": "unavailable",
                    "error": describe_error(error),
                    "probe": probe
                }

    return results


def data_status(items) -> str:
    """``ok`` si la source a répondu avec des données, ``no_data`` sinon.

    Une source injoignable n'arrive jamais ici : elle lève une exception et
    l'API répond 502. ``no_data`` signifie donc « source joignable mais vide ».
    """
    return "ok" if items else "no_data"
