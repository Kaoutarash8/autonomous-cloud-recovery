import json
import math
import re
from datetime import datetime, timezone


def analyze_metrics(metrics):
    targets = []

    for item in metrics:
        labels = item.get("metric", {})
        value = float(item.get("value", [0, "0"])[1])

        targets.append({
            "target": labels.get("instance", "unknown"),
            "job": labels.get("job", "unknown"),
            "namespace": labels.get("namespace", "unknown"),
            "status": "UP" if value == 1 else "DOWN"
        })

    total = len(targets)
    up = sum(1 for item in targets if item["status"] == "UP")

    return {
        "total_targets": total,
        "healthy_targets": up,
        "unhealthy_targets": total - up,
        "availability_percent": round(up / total * 100, 2) if total else None,
        "targets": targets
    }


def analyze_resource_usage(cpu_metrics, memory_metrics, pods):
    cpu_data = {}
    memory_data = {}

    for item in cpu_metrics:
        labels = item.get("metric", {})
        key = (labels.get("pod"), labels.get("container"))
        cpu_data[key] = float(item.get("value", [0, "0"])[1])

    for item in memory_metrics:
        labels = item.get("metric", {})
        key = (labels.get("pod"), labels.get("container"))
        memory_data[key] = float(item.get("value", [0, "0"])[1])

    results = []

    for pod in pods:
        containers = []

        for container in pod.spec.containers:
            key = (pod.metadata.name, container.name)
            cpu = cpu_data.get(key)
            memory = memory_data.get(key)

            containers.append({
                "container": container.name,
                "cpu_cores": round(cpu, 5) if cpu is not None else None,
                "cpu_millicores": round(cpu * 1000, 2) if cpu is not None else None,
                "memory_mib": round(memory / (1024 * 1024), 2)
                if memory is not None else None
            })

        results.append({
            "pod": pod.metadata.name,
            "status": pod.status.phase,
            "containers": containers
        })

    cpu_values = [
        c["cpu_cores"]
        for p in results for c in p["containers"]
        if c["cpu_cores"] is not None
    ]
    memory_values = [
        c["memory_mib"]
        for p in results for c in p["containers"]
        if c["memory_mib"] is not None
    ]

    return {
        "total_pods": len(results),
        "running_pods": sum(p["status"] == "Running" for p in results),
        "non_running_pods": sum(p["status"] != "Running" for p in results),
        "total_cpu_cores": round(sum(cpu_values), 5) if cpu_values else None,
        "total_memory_mib": round(sum(memory_values), 2) if memory_values else None,
        "pods": results
    }


def analyze_logs(log_streams):
    counts = {
        "error": 0, "warning": 0, "info": 0,
        "debug": 0, "unknown": 0
    }
    services = {}
    errors = []
    trace_ids = set()
    total = 0

    for stream_item in log_streams:
        labels = stream_item.get("stream", {})
        service = (
            labels.get("service_name")
            or labels.get("service")
            or labels.get("container")
            or labels.get("pod")
            or "unknown"
        )

        for entry in stream_item.get("values", []):
            if len(entry) < 2:
                continue

            timestamp, raw = entry[0], str(entry[1])
            total += 1

            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    parsed = {}
            except (json.JSONDecodeError, TypeError):
                parsed = {}

            message = str(parsed.get("message") or parsed.get("msg") or raw)
            level = str(
                parsed.get("severity")
                or parsed.get("level")
                or labels.get("detected_level")
                or ""
            ).lower()

            if any(x in level for x in ("fatal", "critical", "error")):
                category = "error"
            elif "warn" in level:
                category = "warning"
            elif "debug" in level:
                category = "debug"
            elif "info" in level:
                category = "info"
            else:
                upper = message.upper()
                category = (
                    "error" if any(x in upper for x in ("FATAL", "CRITICAL", "ERROR"))
                    else "warning" if "WARN" in upper
                    else "unknown"
                )

            counts[category] += 1
            services[service] = services.get(service, 0) + 1

            for key in ("trace_id", "traceId", "traceID"):
                value = parsed.get(key)
                if isinstance(value, str) and value:
                    trace_ids.add(value)

            trace_ids.update(re.findall(
                r'trace[_-]?id["\s:=]+([a-fA-F0-9]{16,32})',
                raw,
                re.IGNORECASE
            ))

            if category == "error" and len(errors) < 10:
                errors.append({
                    "service": service,
                    "timestamp": timestamp,
                    "message": message[:500]
                })

    return {
        "total_logs": total,
        "severity_counts": counts,
        "services": services,
        "error_samples": errors,
        "_trace_ids": sorted(trace_ids)
    }


def analyze_traces(traces):
    ids = set()
    services = set()
    durations = []

    for trace in traces:
        trace_id = trace.get("traceID") or trace.get("traceId")
        if trace_id:
            ids.add(str(trace_id))

        service = trace.get("rootServiceName")
        if service:
            services.add(service)

        duration = trace.get("durationMs", trace.get("duration_ms"))
        try:
            if duration is not None:
                durations.append(float(duration))
        except (TypeError, ValueError):
            pass

    durations.sort()

    return {
        "total_traces": len(traces),
        "services": sorted(services),
        "average_duration_ms": round(sum(durations) / len(durations), 2)
        if durations else None,
        "maximum_duration_ms": round(max(durations), 2) if durations else None,
        "p95_duration_ms": round(durations[math.ceil(0.95 * len(durations)) - 1], 2)
        if durations else None,
        "_trace_ids": sorted(ids)
    }


def _is_pod_of(value, deployment_name):
    """Vrai si ``value`` est le nom d'un pod généré pour ce déploiement.

    Deployment -> ReplicaSet -> pod : ``<nom>-<hash>-<suffixe>``.
    StatefulSet : ``<nom>-<ordinal>``.
    """
    return bool(re.fullmatch(
        rf"{re.escape(deployment_name)}-([a-z0-9]{{6,10}}-[a-z0-9]{{5}}|\d+)",
        value
    ))


def _matches_service(value, deployment_name, pod_names):
    """Correspondance stricte : nom exact, pod connu ou pod généré.

    Une simple sous-chaîne attribuait par exemple les pods de ``adservice``
    à un déploiement nommé ``ad``.
    """
    value = str(value or "").lower().strip()
    if not value:
        return False
    name = deployment_name.lower()

    return (
        value == name
        or value in {p.lower() for p in pod_names}
        or _is_pod_of(value, name)
    )


def build_observability_report(
    namespace,
    metrics,
    logs,
    traces,
    cpu_metrics,
    memory_metrics,
    deployments,
    pods,
    deployment_metrics,
    alerts,
    source_errors=None
):
    source_errors = source_errors or {}

    metrics_report = analyze_metrics(metrics)
    logs_report = analyze_logs(logs)
    traces_report = analyze_traces(traces)

    log_trace_ids = set(logs_report.pop("_trace_ids"))
    tempo_trace_ids = set(traces_report.pop("_trace_ids"))
    matched_ids = sorted(log_trace_ids & tempo_trace_ids)

    available_metrics = {
        x.get("metric", {}).get("deployment"):
        float(x.get("value", [0, "0"])[1])
        for x in deployment_metrics.get("available", [])
    }
    desired_metrics = {
        x.get("metric", {}).get("deployment"):
        float(x.get("value", [0, "0"])[1])
        for x in deployment_metrics.get("desired", [])
    }

    applications = []

    for deployment in deployments:
        name = deployment.metadata.name
        selector = deployment.spec.selector.match_labels or {}

        app_pods = [
            pod for pod in pods
            if all(
                (pod.metadata.labels or {}).get(k) == v
                for k, v in selector.items()
            )
        ]

        resources = analyze_resource_usage(
            cpu_metrics, memory_metrics, app_pods
        )

        desired = desired_metrics.get(name)
        available = available_metrics.get(name)

        if desired is None:
            desired = float(deployment.spec.replicas or 0)
        if available is None:
            available = float(deployment.status.available_replicas or 0)

        if desired == 0:
            app_status = "scaled_to_zero"
        elif available >= desired:
            app_status = "healthy"
        elif available > 0:
            app_status = "degraded"
        else:
            app_status = "unavailable"

        pod_names = [p.metadata.name for p in app_pods]

        app_logs = [
            stream for stream in logs
            if _matches_service(
                stream.get("stream", {}).get("pod", "")
                or stream.get("stream", {}).get("service_name", ""),
                name,
                pod_names
            )
        ]

        app_traces = [
            trace for trace in traces
            if _matches_service(
                trace.get("rootServiceName", ""),
                name,
                pod_names
            )
        ]

        app_alerts = []
        for alert in alerts:
            labels = alert.get("labels", {})
            if labels.get("namespace") != namespace:
                continue

            target_values = [
                labels.get(k, "")
                for k in ("deployment", "app", "service", "pod", "instance")
            ]

            if any(_matches_service(v, name, pod_names) for v in target_values):
                app_alerts.append(alert)

        app_log_report = analyze_logs(app_logs)
        app_trace_report = analyze_traces(app_traces)
        app_log_report.pop("_trace_ids", None)
        app_trace_report.pop("_trace_ids", None)

        applications.append({
            "application": name,
            "status": app_status,
            "replicas": {
                "desired": int(desired),
                "available": int(available),
                "unavailable": max(0, int(desired - available))
            },
            "resources": resources,
            "logs": app_log_report,
            "traces": app_trace_report,
            "alerts": {
                "total": len(app_alerts),
                "items": app_alerts
            }
        })

    namespace_alerts = [
        alert for alert in alerts
        if alert.get("labels", {}).get("namespace") == namespace
    ]

    source_status = {
        name: {
            "available": name not in source_errors,
            "error": source_errors.get(name)
        }
        for name in ("prometheus", "loki", "tempo", "alertmanager")
    }

    successful_sources = sum(
        item["available"] for item in source_status.values()
    )

    findings = []

    for app in applications:
        if app["status"] in ("degraded", "unavailable"):
            findings.append({
                "severity": "warning",
                "application": app["application"],
                "source": "Kubernetes",
                "message": (
                    f'{app["replicas"]["available"]}/'
                    f'{app["replicas"]["desired"]} replicas available.'
                )
            })

        if app["logs"]["severity_counts"]["error"]:
            findings.append({
                "severity": "warning",
                "application": app["application"],
                "source": "Loki",
                "message": f'{app["logs"]["severity_counts"]["error"]} error logs detected.'
            })

        if app["alerts"]["total"]:
            findings.append({
                "severity": "warning",
                "application": app["application"],
                "source": "Alertmanager",
                "message": f'{app["alerts"]["total"]} associated alert(s).'
            })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "namespace": namespace,
        "status": "complete" if successful_sources == 4 else "partial",
        "sources": source_status,
        "cluster_metrics": metrics_report,
        "namespace_summary": {
            "applications": len(applications),
            "healthy": sum(a["status"] == "healthy" for a in applications),
            "degraded": sum(a["status"] == "degraded" for a in applications),
            "unavailable": sum(a["status"] == "unavailable" for a in applications),
            "total_logs": logs_report["total_logs"],
            "total_traces_returned": traces_report["total_traces"],
            "alerts": len(namespace_alerts)
        },
        "namespace_logs": logs_report,
        "namespace_traces": traces_report,
        "namespace_alerts": namespace_alerts,
        "applications": applications,
        "data_presence": {
            "prometheus": "ok" if metrics else "no_data",
            "loki": "ok" if logs else "no_data",
            "tempo": "ok" if traces else "no_data",
            "alertmanager": "ok" if alerts else "no_data",
            "note": (
                "no_data means the source answered but returned nothing. "
                "A source that did not answer is reported in 'sources'. "
                "For Alertmanager, no_data simply means no active alert."
            )
        },
        "correlation": {
            "matched_trace_ids": len(matched_ids),
            "trace_ids": matched_ids[:10]
        },
        "scope_note": (
            "Cluster target availability is global. Application health and "
            "resources are scoped to deployments in the requested namespace. "
            "Logs are filtered using pod labels. Traces are attributed only "
            "when Tempo returns a matching root service name. Alerts without "
            "a namespace label are not attributed to an application."
        )
    }
