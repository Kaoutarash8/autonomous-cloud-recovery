"""Découpage d'une application en composants (un service = un composant).

Un composant est un dossier qui contient un Dockerfile ou un fichier de
manifeste reconnu. Une archive de microservices donne donc plusieurs
composants, un dépôt simple en donne un seul.
"""
import re
from dataclasses import dataclass, field

from app.services.source_analysis.scanner import NON_COMPONENT_DIRS, SourceFile, SourceTree

MAX_COMPONENTS = 25

MANIFEST_NAMES = frozenset({
    "requirements.txt", "pyproject.toml", "pipfile", "setup.py",
    "package.json", "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "gemfile", "composer.json", "cargo.toml",
})
MANIFEST_SUFFIXES = (".csproj", ".fsproj")

# Extension -> (langage affiché, runtime)
SOURCE_LANGUAGES = {
    ".py": ("Python", "python"),
    ".js": ("JavaScript", "node"), ".mjs": ("JavaScript", "node"),
    ".cjs": ("JavaScript", "node"), ".jsx": ("JavaScript", "node"),
    ".ts": ("TypeScript", "node"), ".tsx": ("TypeScript", "node"),
    ".java": ("Java", "java"), ".kt": ("Kotlin", "java"),
    ".go": ("Go", "go"),
    ".cs": ("C#", "dotnet"), ".fs": ("F#", "dotnet"),
    ".rb": ("Ruby", "ruby"),
    ".php": ("PHP", "php"),
    ".rs": ("Rust", "rust"),
}

_GENERIC_DIRS = {"src", "app", "source", "code", "main", "server", "service"}


@dataclass
class Component:
    path: str                      # "" pour la racine
    name: str = ""
    files: list[SourceFile] = field(default_factory=list)

    @property
    def display_path(self) -> str:
        return self.path or "."

    def rel(self, file: SourceFile) -> str:
        """Chemin d'un fichier relatif au dossier du composant."""
        return file.path[len(self.path) + 1:] if self.path else file.path


def _is_marker(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered == "dockerfile"
        or lowered.startswith("dockerfile.")
        or lowered in MANIFEST_NAMES
        or lowered.endswith(MANIFEST_SUFFIXES)
    )


def _in_non_component_dir(directory: str) -> bool:
    return any(part.lower() in NON_COMPONENT_DIRS for part in directory.split("/") if part)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:63].strip("-")


def _component_name(path: str, app_name: str) -> str:
    parts = [p for p in path.split("/") if p]
    while parts and parts[-1].lower() in _GENERIC_DIRS:
        parts.pop()
    return _slug(parts[-1]) if parts and _slug(parts[-1]) else app_name


def discover_components(tree: SourceTree, app_name: str) -> tuple[list[Component], bool]:
    """Retourne (composants, tronqué). Les fichiers vont au composant le plus profond."""
    candidates: set[str] = set()
    for f in tree.files:
        if _is_marker(f.name) and not _in_non_component_dir(f.directory):
            candidates.add(f.directory)

    # Des sources à la racine sans aucun manifeste forment un composant à part entière.
    if "" not in candidates and any(
        f.directory == "" and f.suffix in SOURCE_LANGUAGES or f.path == "index.html"
        for f in tree.files
    ):
        candidates.add("")

    ordered = sorted(candidates, key=lambda p: (p.count("/") if p else -1, p))
    truncated = len(ordered) > MAX_COMPONENTS
    ordered = ordered[:MAX_COMPONENTS]

    components = {p: Component(path=p) for p in ordered}
    by_depth = sorted(components, key=lambda p: -(p.count("/") + 1 if p else 0))
    for f in tree.files:
        for candidate in by_depth:
            if not candidate or f.path.startswith(candidate + "/"):
                components[candidate].files.append(f)
                break
        # sinon : fichier hors de tout composant (ex. docs), non analysé

    used: set[str] = set()
    result = []
    for path in ordered:
        comp = components[path]
        base = _component_name(path, app_name)
        name, n = base, 2
        while name in used:
            name, n = f"{base}-{n}", n + 1
        used.add(name)
        comp.name = name
        result.append(comp)
    return result, truncated
