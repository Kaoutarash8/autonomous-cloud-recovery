import httpx
import pytest

from app.services import telemetry_service as t
from app.validation import validate_namespace


@pytest.mark.parametrize("name", ["boutique", "a", "my-app-2", "x" * 63])
def test_valid_namespaces_are_accepted(name):
    assert validate_namespace(name) == name


@pytest.mark.parametrize("name", [
    "", "Boutique", "-bad", "bad-", "bad_name", "bad.name", "x" * 64,
    'x",container="', "a b", "ns\n", "ns}{",
])
def test_invalid_namespaces_are_rejected(name):
    with pytest.raises(ValueError):
        validate_namespace(name)


def test_queries_are_identical_to_the_previous_ones_for_valid_namespaces():
    assert t.cpu_usage_query("boutique") == (
        'sum by (namespace, pod, container) '
        '(rate(container_cpu_usage_seconds_total'
        '{namespace="boutique",container!="",container!="POD"}[5m]))'
    )
    assert t.memory_usage_query("boutique") == (
        'sum by (namespace, pod, container) '
        '(container_memory_working_set_bytes'
        '{namespace="boutique",container!="",container!="POD"})'
    )
    assert t.deployment_replicas_query(
        "kube_deployment_spec_replicas", "boutique"
    ) == 'kube_deployment_spec_replicas{namespace="boutique"}'
    assert t.logs_query("boutique") == '{namespace="boutique"}'


@pytest.mark.parametrize("builder", [
    t.cpu_usage_query, t.memory_usage_query, t.logs_query,
    lambda ns: t.deployment_replicas_query("kube_deployment_spec_replicas", ns),
])
def test_query_builders_refuse_injection(builder):
    with pytest.raises(ValueError):
        builder('x",container="')


def test_escape_label_value():
    assert t.escape_label_value('a"b') == 'a\\"b'
    assert t.escape_label_value("a\\b") == "a\\\\b"
    assert t.escape_label_value("a\nb") == "a\\nb"
    assert t.escape_label_value("plain") == "plain"


def test_describe_error_does_not_leak_urls():
    request = httpx.Request("GET", "http://internal-host:9090/api")
    status_error = httpx.HTTPStatusError(
        "boom http://internal-host:9090", request=request,
        response=httpx.Response(404, request=request),
    )
    assert t.describe_error(status_error) == "HTTP 404"
    assert t.describe_error(httpx.ConnectError("x", request=request)) == (
        "connection refused or unreachable"
    )
    assert t.describe_error(httpx.ReadTimeout("x", request=request)) == "timeout"
    assert t.describe_error(ValueError("")) == "ValueError"
    assert t.describe_error(ValueError("bad")) == "ValueError: bad"
