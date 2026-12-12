import pytest

from app.services.technology_detector import analyze_image, parse_image


def test_parse_image_handles_registry_tag_and_digest():
    parsed = parse_image("gcr.io/proj/cartservice:v0.10.0@sha256:abc")
    assert parsed == {
        "name": "cartservice",
        "segments": ["gcr.io", "proj", "cartservice"],
        "tag": "v0.10.0",
    }


def test_parse_image_registry_with_port_is_not_a_tag():
    parsed = parse_image("localhost:5000/team/app")
    assert parsed["name"] == "app" and parsed["tag"] is None


@pytest.mark.parametrize("image,technology,component", [
    ("redis:alpine", "Redis", "Cache"),
    ("bitnami/postgresql:16", "PostgreSQL", "Database"),
    ("docker.io/library/nginx:1.27", "Nginx", "Web server"),
    ("node:20-slim", "Node.js", "Runtime"),
    ("python:3.12-slim", "Python", "Runtime"),
    ("mcr.microsoft.com/dotnet/aspnet:8.0", ".NET", "Runtime"),
    ("otel/opentelemetry-collector-contrib:0.100", "OpenTelemetry Collector", "Observability"),
])
def test_known_images(image, technology, component):
    result = analyze_image(image, "dep")
    assert (result["technology"], result["component_type"]) == (technology, component)


def test_node_exporter_is_not_nodejs():
    result = analyze_image("quay.io/prometheus/node-exporter:v1.8", "dep")
    assert result["technology"] == "Prometheus exporter"


def test_application_image_with_unrelated_name_stays_unknown():
    result = analyze_image("gcr.io/demo/cartservice:v1", "cartservice")
    assert result["technology"] == "Unknown"
    assert result["confidence"] == "Low"


def test_port_and_env_are_weaker_signals_than_the_image():
    by_port = analyze_image("private/db:1", "db", ports=[5432])
    assert (by_port["technology"], by_port["confidence"]) == ("PostgreSQL", "Low")
    by_env = analyze_image("private/svc:1", "svc", env_names=["JAVA_TOOL_OPTIONS"])
    assert (by_env["technology"], by_env["confidence"]) == ("Java", "Low")
    by_image = analyze_image("redis:7", "r", ports=[6379])
    assert by_image["confidence"] == "High"
