"""Modèles du rapport d'analyse d'une application reçue (étape 3).

Le rapport est un contrat stable : il est stocké tel quel dans SQLite, renvoyé
par l'API et consommé par les étapes suivantes (build, déploiement).
La plateforme ne génère jamais de Dockerfile : l'application doit en fournir un. ``SCHEMA_VERSION`` est incrémenté si sa forme change.
Aucune valeur de variable d'environnement ni de secret n'y figure : seulement
des noms.
"""
from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field

SCHEMA_VERSION = 2

Confidence = Literal["high", "medium", "low"]


class Verdict(str, Enum):
    """Résultat de l'analyse, du moins favorable au plus favorable."""
    UNSUPPORTED = "unsupported"                # rien de reconnaissable dans les sources
    DOCKERFILE_REQUIRED = "dockerfile_required"  # pas de Dockerfile : l'utilisateur doit le fournir
    NEEDS_REVIEW = "needs_review"              # Dockerfile présent, mais erreurs à corriger
    READY = "ready"                            # Dockerfile fourni et cohérent


VERDICT_RANK = {
    Verdict.UNSUPPORTED: 0,
    Verdict.DOCKERFILE_REQUIRED: 1,
    Verdict.NEEDS_REVIEW: 2,
    Verdict.READY: 3,
}


class Severity(str, Enum):
    ERROR = "error"      # bloque la suite automatique
    WARNING = "warning"  # à examiner
    INFO = "info"


class Finding(BaseModel):
    code: str
    severity: Severity
    message: str
    path: Optional[str] = None


class LanguageShare(BaseModel):
    name: str
    files: int
    bytes: int
    share: float = Field(description="Part des octets de code source (0 à 1)")


class Entrypoint(BaseModel):
    kind: str = Field(description="dockerfile, procfile, package_script, main_file, main_class, project")
    file: Optional[str] = None
    command: Optional[str] = None
    evidence: str


class PortInfo(BaseModel):
    port: int
    source: str
    evidence: str
    confidence: Confidence


class EnvVar(BaseModel):
    name: str
    kind: Literal["config", "secret", "endpoint", "port"]
    sensitive: bool
    sources: list[str]


class ExternalService(BaseModel):
    name: str
    kind: str
    confidence: Confidence
    evidence: list[str]
    suggested_image: Optional[str] = None
    needs_provisioning: bool = True


class DockerfileInfo(BaseModel):
    path: str
    stages: int
    base_images: list[str]
    exposed_ports: list[int]
    user: Optional[str] = None
    runs_as_root: bool
    entrypoint: Optional[str] = None
    cmd: Optional[str] = None
    healthcheck: bool
    dockerignore_present: bool
    other_dockerfiles: list[str] = Field(default_factory=list)


class ObservabilitySignals(BaseModel):
    metrics: list[str] = Field(default_factory=list)
    tracing: list[str] = Field(default_factory=list)
    logging: list[str] = Field(default_factory=list)
    health_endpoints: list[str] = Field(default_factory=list)


class ContainerizationPlan(BaseModel):
    strategy: Literal["use_existing_dockerfile", "dockerfile_required"]
    build_context: str = "."
    base_image: Optional[str] = None
    start_command: Optional[str] = None
    port: Optional[int] = None
    missing: list[str] = Field(
        default_factory=list,
        description="Informations indispensables non trouvées (dockerfile, port)",
    )
    secrets_to_provide: list[str] = Field(default_factory=list)
    services_to_provision: list[str] = Field(default_factory=list)


class ComponentAnalysis(BaseModel):
    name: str
    path: str = Field(description="Dossier relatif à la racine de l'application ('.' = racine)")
    verdict: Verdict
    primary_language: Optional[str] = None
    runtime: Optional[str] = None
    runtime_version: Optional[str] = None
    package_manager: Optional[str] = None
    frameworks: list[str] = Field(default_factory=list)
    languages: list[LanguageShare] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    dependency_count: int = 0
    dependencies: list[str] = Field(default_factory=list)
    entrypoint: Optional[Entrypoint] = None
    ports: list[PortInfo] = Field(default_factory=list)
    primary_port: Optional[int] = None
    environment_variables: list[EnvVar] = Field(default_factory=list)
    external_services: list[ExternalService] = Field(default_factory=list)
    dockerfile: Optional[DockerfileInfo] = None
    observability: ObservabilitySignals = Field(default_factory=ObservabilitySignals)
    containerization: ContainerizationPlan
    findings: list[Finding] = Field(default_factory=list)
    file_count: int = 0


class TopLevelEntry(BaseModel):
    name: str
    type: Literal["file", "directory"]


class StructureInfo(BaseModel):
    file_count: int
    total_bytes: int
    top_level: list[TopLevelEntry]
    extensions: dict[str, int]
    ignored_directories: list[str]
    has_readme: bool
    has_tests: bool
    ci_files: list[str]
    compose_files: list[str]
    kubernetes_manifests: list[str]
    truncated: bool


class AnalysisCounts(BaseModel):
    components: int
    ready: int = 0
    dockerfile_required: int = 0
    needs_review: int = 0
    unsupported: int = 0


class AnalysisReport(BaseModel):
    schema_version: int = SCHEMA_VERSION
    analyzer_version: str
    operation_id: str
    application_name: str
    analyzed_at: datetime
    verdict: Verdict
    recommended_action: Literal[
        "use_existing_dockerfiles",
        "provide_dockerfile",
        "provide_missing_information",
        "not_supported",
    ]
    summary: str
    counts: AnalysisCounts
    structure: StructureInfo
    components: list[ComponentAnalysis]
    external_services: list[ExternalService] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
