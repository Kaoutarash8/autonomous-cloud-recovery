"""Fichiers docker-compose et manifestes Kubernetes présents dans l'archive."""
import re
from dataclasses import dataclass, field
from typing import Optional

import yaml

from app.models.analysis import ExternalService, PortInfo
from app.services.source_analysis.scanner import SourceTree
from app.services.technology_detector import analyze_image

COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
_K8S_KIND = re.compile(r"^kind:\s*(Deployment|StatefulSet|DaemonSet|Service|Ingress|CronJob|Job|Pod)\s*$",
                       re.MULTILINE)
_K8S_API = re.compile(r"^apiVersion:\s*\S+", re.MULTILINE)
_YAML_ALIASES = re.compile(r"(?<![\w'\"])\*\w+")
_DATA_COMPONENTS = {"Cache", "Database", "Message broker", "Search engine"}
_MAX_SERVICE_ALIASES = 20


@dataclass
class ComposeService:
    name: str
    image: Optional[str] = None
    build_context: Optional[str] = None     # relatif à la racine de l'application
    ports: list[int] = field(default_factory=list)
    env_names: list[str] = field(default_factory=list)


def _load(text: str) -> Optional[dict]:
    # Garde-fou contre les « bombes YAML » : on refuse les documents riches en alias.
    if len(_YAML_ALIASES.findall(text)) > _MAX_SERVICE_ALIASES:
        return None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


def _port_numbers(entries) -> list[int]:
    ports: list[int] = []
    for entry in entries or []:
        value = None
        if isinstance(entry, dict):
            value = entry.get("target")
        elif isinstance(entry, (str, int)):
            value = str(entry).split("/")[0].split(":")[-1]
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def parse_compose(tree: SourceTree, path: str) -> list[ComposeService]:
    text = tree.read_text(path)
    data = _load(text) if text else None
    services = data.get("services") if data else None
    if not isinstance(services, dict):
        return []
    base = path.rsplit("/", 1)[0] if "/" in path else ""
    result = []
    for name, spec in services.items():
        if not isinstance(spec, dict):
            continue
        build = spec.get("build")
        context = build if isinstance(build, str) else (build or {}).get("context") if isinstance(build, dict) else None
        resolved = None
        if isinstance(context, str) and not context.startswith(("http", "git@", "/")):
            parts = [p for p in (base.split("/") if base else [])]
            for piece in context.split("/"):
                if piece == "..":
                    if parts:
                        parts.pop()
                elif piece not in ("", "."):
                    parts.append(piece)
            resolved = "/".join(parts)
        env = spec.get("environment")
        env_names = list(env) if isinstance(env, dict) else [
            str(e).split("=", 1)[0] for e in env if isinstance(e, str)] if isinstance(env, list) else []
        result.append(ComposeService(
            name=str(name), image=spec.get("image") if isinstance(spec.get("image"), str) else None,
            build_context=resolved, ports=_port_numbers(spec.get("ports")) or _port_numbers(spec.get("expose")),
            env_names=env_names,
        ))
    return result


def compose_ports(services: list[ComposeService], comp_path: str, file_path: str) -> list[PortInfo]:
    """Ports déclarés dans compose pour le service dont le contexte de build est ce composant."""
    return [
        PortInfo(port=p, source=file_path, confidence="high",
                 evidence=f"compose service '{s.name}' exposes {p}")
        for s in services if s.build_context is not None and s.build_context == comp_path
        for p in s.ports
    ]


def compose_external_services(services: list[ComposeService], file_path: str) -> list[ExternalService]:
    """Services de données (Redis, PostgreSQL...) déclarés par image dans compose."""
    found = []
    for service in services:
        if not service.image:
            continue
        result = analyze_image(service.image, service.name)
        if result["component_type"] in _DATA_COMPONENTS and result["confidence"] == "High":
            found.append(ExternalService(
                name=result["technology"], kind=result["component_type"].lower(), confidence="high",
                evidence=[f"compose service '{service.name}' uses image {service.image}"],
                suggested_image=service.image,
            ))
    return found


def find_kubernetes_manifests(tree: SourceTree) -> list[str]:
    """YAML qui ressemblent à des manifestes Kubernetes (détection textuelle, sans parser)."""
    found = []
    for f in tree.files:
        if f.suffix not in (".yaml", ".yml") or f.name in COMPOSE_NAMES:
            continue
        text = tree.read_text(f.path)
        if text and _K8S_API.search(text) and _K8S_KIND.search(text):
            found.append(f.path)
        if len(found) >= 50:
            break
    return found
