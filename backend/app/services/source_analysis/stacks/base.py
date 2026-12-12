"""Types communs aux détecteurs de pile technique."""
import re
from dataclasses import dataclass, field
from typing import Optional

from app.models.analysis import Entrypoint
from app.services.source_analysis.components import Component
from app.services.source_analysis.scanner import SourceTree, is_generated, is_test_path

# Port d'écoute par défaut d'un framework lorsque le code n'en configure aucun.
FRAMEWORK_DEFAULT_PORTS = {
    "Spring Boot": 8080, "Flask": 5000, "Django": 8000, "FastAPI": 8000,
    "Streamlit": 8501, "Gradio": 7860, "Rails": 3000, "Laravel": 8000,
    "ASP.NET Core": 8080, "Next.js": 3000, "NestJS": 3000,
}


@dataclass
class Ctx:
    """Accès aux fichiers d'un composant par chemin relatif à son dossier."""
    tree: SourceTree
    comp: Component

    def full(self, rel: str) -> str:
        return f"{self.comp.path}/{rel}" if self.comp.path else rel

    def exists(self, rel: str) -> bool:
        return self.tree.exists(self.full(rel))

    def read(self, rel: str) -> Optional[str]:
        return self.tree.read_text(self.full(rel))

    def rel_files(self, *, source_only: bool = False) -> list[str]:
        paths = [self.comp.rel(f) for f in self.comp.files]
        if source_only:
            paths = [p for p in paths if not is_generated(p) and not is_test_path(p)]
        return paths

    def top_level(self, suffix: str) -> list[str]:
        return [p for p in self.rel_files() if "/" not in p and p.lower().endswith(suffix)]


@dataclass
class StackInfo:
    runtime: str
    language: str
    version: Optional[str] = None
    package_manager: Optional[str] = None
    frameworks: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    entrypoint: Optional[Entrypoint] = None
    start_command: Optional[str] = None
    build_commands: list[str] = field(default_factory=list)
    needs_dependency_manifest: bool = False
    default_port: Optional[int] = None


def first_version(text: Optional[str]) -> Optional[str]:
    """Première version ``X`` ou ``X.Y`` trouvée dans une contrainte (``>=3.10,<4``)."""
    if not text:
        return None
    match = re.search(r"(\d+(?:\.\d+)?)", text)
    return match.group(1) if match else None


def match_frameworks(deps: list[str], table: dict[str, str]) -> list[str]:
    found = []
    for dep in deps:
        label = table.get(dep)
        if label is None:
            label = next((v for k, v in table.items() if k.endswith("*") and dep.startswith(k[:-1])), None)
        if label and label not in found:
            found.append(label)
    return found


def default_port_for(frameworks: list[str]) -> Optional[int]:
    return next((FRAMEWORK_DEFAULT_PORTS[f] for f in frameworks if f in FRAMEWORK_DEFAULT_PORTS), None)
