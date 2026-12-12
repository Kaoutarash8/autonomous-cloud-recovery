from types import SimpleNamespace as ns

from app.services.observability_configurator import extract_signals, generate_config


def deployment(env=None, annotations=None):
    container = ns(
        env=[ns(name=k, value=v) for k, v in (env or {}).items()],
        ports=[ns(container_port=8080)],
    )
    return ns(
        metadata=ns(name="web"),
        spec=ns(template=ns(
            metadata=ns(annotations=annotations),
            spec=ns(containers=[container]),
        )),
    )


def test_plain_deployment_does_not_claim_traces_or_metrics():
    config = generate_config(extract_signals(deployment()))
    assert config["traces"]["enabled"] is False
    assert config["traces"]["status"] == "not_detected"
    assert config["traces"]["instrumentation_required"] is True
    assert config["metrics"]["enabled"] is False
    assert config["logs"]["enabled"] is None and config["logs"]["status"] == "unverified"


def test_online_boutique_style_tracing_is_detected():
    env = {"ENABLE_TRACING": "1", "COLLECTOR_SERVICE_ADDR": "opentelemetrycollector:4317"}
    config = generate_config(extract_signals(deployment(env)))
    assert config["traces"]["enabled"] is True
    assert config["traces"]["exporter_endpoint"] == "opentelemetrycollector:4317"


def test_tracing_explicitly_disabled():
    env = {"ENABLE_TRACING": "0", "COLLECTOR_SERVICE_ADDR": "otel:4317"}
    config = generate_config(extract_signals(deployment(env)))
    assert config["traces"]["enabled"] is False
    assert config["traces"]["status"] == "disabled"


def test_service_name_alone_is_not_proof_of_export():
    config = generate_config(extract_signals(deployment({"OTEL_SERVICE_NAME": "web"})))
    assert config["traces"]["enabled"] is None
    assert config["traces"]["status"] == "unverified"


def test_prometheus_scrape_annotation():
    ann = {"prometheus.io/scrape": "true", "prometheus.io/port": "9102"}
    config = generate_config(extract_signals(deployment(annotations=ann)))
    assert config["metrics"]["enabled"] is True
    assert config["metrics"]["app_metrics_port"] == "9102"


def test_legacy_call_with_name_only_still_works():
    assert generate_config({"name": "x"})["application"] == "x"
