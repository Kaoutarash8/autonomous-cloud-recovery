"""Plan de conteneurisation et verdict d'un composant."""
from typing import Optional

from app.models.analysis import (
    ContainerizationPlan, DockerfileInfo, EnvVar, ExternalService, Finding, PortInfo, Severity, Verdict,
)
from app.services.source_analysis.stacks.base import StackInfo

def build_plan(
    stack: Optional[StackInfo],
    dockerfile: Optional[DockerfileInfo],
    comp_path: str,
    ports: list[PortInfo],
    primary_port: Optional[int],
    env_vars: list[EnvVar],
    services: list[ExternalService],
) -> ContainerizationPlan:
    plan = ContainerizationPlan(
        strategy="use_existing_dockerfile", build_context=comp_path or ".", port=primary_port,
        secrets_to_provide=[v.name for v in env_vars if v.sensitive],
        services_to_provision=[s.name for s in services if s.needs_provisioning],
    )
    if dockerfile is not None:
        plan.base_image = dockerfile.base_images[-1] if dockerfile.base_images else None
        plan.start_command = dockerfile.entrypoint or dockerfile.cmd
    else:
        # La plateforme ne génère pas de Dockerfile : elle l'exige.
        plan.strategy = "dockerfile_required"
        plan.missing.append("dockerfile")

    if plan.port is None and dockerfile is not None:
        plan.missing.append("port")
    return plan


def decide(
    stack: Optional[StackInfo],
    dockerfile: Optional[DockerfileInfo],
    plan: ContainerizationPlan,
    findings: list[Finding],
) -> Verdict:
    if dockerfile is None:
        return Verdict.UNSUPPORTED if stack is None else Verdict.DOCKERFILE_REQUIRED
    has_errors = any(f.severity == Severity.ERROR for f in findings)
    return Verdict.NEEDS_REVIEW if has_errors or plan.missing else Verdict.READY
