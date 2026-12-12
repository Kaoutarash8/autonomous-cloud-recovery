"""Signaux d'observabilité déjà présents dans l'application (utiles à l'étape 6)."""
import re
from typing import Iterable

from app.models.analysis import ObservabilitySignals

_LIBS = {
    "metrics": (
        ("prometheus_client", "prometheus-client", "prom-client", "micrometer", "prometheus-net",
         "github.com/prometheus/client_golang", "io.prometheus", "starlette-exporter",
         "prometheus-fastapi-instrumentator", "express-prom-bundle"),
        "Prometheus client",
    ),
    "tracing": (
        ("opentelemetry", "@opentelemetry/", "go.opentelemetry.io", "io.opentelemetry", "dd-trace",
         "ddtrace", "jaeger-client", "zipkin", "opentracing", "elastic-apm"),
        "OpenTelemetry/tracing",
    ),
    "logging": (
        ("structlog", "python-json-logger", "pino", "winston", "bunyan", "github.com/uber-go/zap",
         "go.uber.org/zap", "github.com/sirupsen/logrus", "github.com/rs/zerolog", "serilog",
         "logstash-logback-encoder", "log4j-layout-template-json"),
        "Structured logging",
    ),
}
_HEALTH_RE = re.compile(r"""['"`](/(?:health|healthz|healthcheck|ready|readyz|readiness|live|livez|liveness|metrics)"""
                        r"""(?:/[\w-]*)?)['"`]""")
_GRPC_HEALTH_RE = re.compile(r"grpc[._/]health|health_pb2|HealthCheckService|grpc_health_probe")


def detect(dependencies: Iterable[str], texts: Iterable[tuple[str, str]]) -> ObservabilitySignals:
    deps = [d.lower() for d in dependencies]
    result = ObservabilitySignals()
    for field, (prefixes, _label) in _LIBS.items():
        matches = sorted({d for d in deps if any(d == p or d.startswith(p) for p in prefixes)})
        getattr(result, field).extend(matches[:8])

    endpoints: set[str] = set()
    for _path, text in texts:
        endpoints.update(m.group(1) for m in _HEALTH_RE.finditer(text))
        if _GRPC_HEALTH_RE.search(text):
            endpoints.add("grpc.health.v1")
    result.health_endpoints = sorted(endpoints)[:10]
    return result
