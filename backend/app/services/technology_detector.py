"""Détection de technologies à partir d'une image de conteneur et de signaux.

La détection ne se fait plus par sous-chaîne dans l'image complète : l'image
est décomposée (registre, dépôt, nom, tag) et comparée à des noms connus.
Ports et variables d'environnement servent de signaux complémentaires, avec
une confiance plus faible.
"""
import re

# nom d'image (dernier segment) -> (technologie, type de composant)
_KNOWN_IMAGES = {
    "redis": ("Redis", "Cache"),
    "valkey": ("Valkey", "Cache"),
    "memcached": ("Memcached", "Cache"),
    "postgres": ("PostgreSQL", "Database"),
    "postgresql": ("PostgreSQL", "Database"),
    "mysql": ("MySQL", "Database"),
    "mariadb": ("MariaDB", "Database"),
    "mongo": ("MongoDB", "Database"),
    "mongodb": ("MongoDB", "Database"),
    "elasticsearch": ("Elasticsearch", "Search engine"),
    "rabbitmq": ("RabbitMQ", "Message broker"),
    "kafka": ("Kafka", "Message broker"),
    "nginx": ("Nginx", "Web server"),
    "httpd": ("Apache HTTP Server", "Web server"),
    "envoy": ("Envoy", "Proxy"),
    "traefik": ("Traefik", "Proxy"),
    "prometheus": ("Prometheus", "Observability"),
    "alertmanager": ("Alertmanager", "Observability"),
    "grafana": ("Grafana", "Observability"),
    "loki": ("Loki", "Observability"),
    "tempo": ("Tempo", "Observability"),
    "alloy": ("Grafana Alloy", "Observability"),
}

# images de base de langages (le dernier segment doit être exactement ce nom)
_RUNTIME_IMAGES = {
    "python": "Python", "pypy": "Python",
    "node": "Node.js", "nodejs": "Node.js",
    "openjdk": "Java", "eclipse-temurin": "Java", "temurin": "Java",
    "amazoncorretto": "Java", "maven": "Java", "gradle": "Java",
    "golang": "Go",
    "aspnet": ".NET", "dotnet": ".NET",
    "ruby": "Ruby", "php": "PHP",
}

# port -> (technologie, type) ; signal faible
_PORT_HINTS = {
    6379: ("Redis", "Cache"),
    11211: ("Memcached", "Cache"),
    5432: ("PostgreSQL", "Database"),
    3306: ("MySQL", "Database"),
    27017: ("MongoDB", "Database"),
    5672: ("RabbitMQ", "Message broker"),
    9092: ("Kafka", "Message broker"),
    9200: ("Elasticsearch", "Search engine"),
}

# préfixe de variable d'environnement -> technologie ; signal faible
_ENV_HINTS = (
    (("NODE_ENV", "NPM_CONFIG_"), "Node.js"),
    (("JAVA_OPTS", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "SPRING_"), "Java"),
    (("DOTNET_", "ASPNETCORE_"), ".NET"),
    (("PYTHONUNBUFFERED", "PYTHONPATH", "GUNICORN_", "UVICORN_"), "Python"),
    (("GOMAXPROCS", "GOGC", "GOMEMLIMIT"), "Go"),
)


def parse_image(image: str) -> dict:
    """Décompose ``registry/repo/name:tag@digest``."""
    ref = (image or "").strip().lower()
    ref = ref.split("@", 1)[0]
    last_segment = ref.rsplit("/", 1)[-1]
    tag = None
    if ":" in last_segment:
        tag = last_segment.split(":", 1)[1] or None
        ref = ref[: len(ref) - len(last_segment)] + last_segment.split(":", 1)[0]
    segments = [s for s in ref.split("/") if s]
    return {
        "name": segments[-1] if segments else "",
        "segments": segments,
        "tag": tag,
    }


def _is_exporter(name: str) -> bool:
    return "exporter" in re.split(r"[^a-z0-9]+", name)


def _is_otel_collector(name: str) -> bool:
    return (
        name.startswith("opentelemetry-collector")
        or name.startswith("otel-collector")
        or name.startswith("otelcol")
    )


def _match_image(parsed: dict):
    """Retourne (technologie, type, confiance, preuve) ou None."""
    name = parsed["name"]
    segments = parsed["segments"]

    if _is_exporter(name):
        return ("Prometheus exporter", "Observability", "High",
                f"Image '{name}' is an exporter")
    if _is_otel_collector(name):
        return ("OpenTelemetry Collector", "Observability", "High",
                f"Image '{name}' is an OpenTelemetry Collector")

    if name in _KNOWN_IMAGES:
        technology, component = _KNOWN_IMAGES[name]
        return (technology, component, "High",
                f"Image name '{name}' matches {technology}")

    if "dotnet" in segments:
        return (".NET", "Runtime", "Medium",
                "Image from the dotnet registry namespace")
    if name in _RUNTIME_IMAGES:
        technology = _RUNTIME_IMAGES[name]
        return (technology, "Runtime", "Medium",
                f"Base image '{name}' indicates {technology}")
    return None


def analyze_image(image: str, deployment_name: str, ports=None, env_names=None) -> dict:
    ports = list(ports or [])
    env_names = list(env_names or [])
    parsed = parse_image(image)

    technology = "Unknown"
    component_type = "Application service"
    confidence = "Low"
    signals = []

    match = _match_image(parsed)
    if match:
        technology, component_type, confidence, evidence = match
        signals.append(evidence)
        hint = next((_PORT_HINTS[p] for p in ports if p in _PORT_HINTS), None)
        if hint and hint[0] == technology:
            signals.append(f"Port consistent with {technology}")
    else:
        port = next((p for p in ports if p in _PORT_HINTS), None)
        if port is not None:
            technology, component_type = _PORT_HINTS[port]
            signals.append(f"Port {port} commonly used by {technology} (image not recognised)")
        else:
            for prefixes, tech in _ENV_HINTS:
                hit = next(
                    (n for n in env_names if any(n == p or n.startswith(p) for p in prefixes)),
                    None,
                )
                if hit:
                    technology = tech
                    component_type = "Runtime"
                    signals.append(f"Environment variable {hit} suggests {tech}")
                    break
        if technology == "Unknown":
            signals.append("No specific technology identified in the image, ports or environment")

    return {
        "deployment": deployment_name,
        "image": image,
        "version": parsed["tag"],
        "technology": technology,
        "component_type": component_type,
        "confidence": confidence,
        "evidence": "; ".join(signals),
    }
