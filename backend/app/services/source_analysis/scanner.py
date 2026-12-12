"""Parcours en lecture seule d'une arborescence d'application.

Règles de sécurité :
- aucun fichier n'est exécuté, importé ni interprété comme du code ;
- les liens symboliques ne sont jamais suivis ;
- chaque fichier lu est plafonné en taille, le total lu est borné, et les
  fichiers binaires sont ignorés ;
- les dossiers de dépendances ou de build (node_modules, .git, venv...) ne
  sont pas parcourus, seulement signalés.
"""
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
    "vendor", "target", "build", "dist", "bin", "obj", ".gradle", ".idea",
    ".vscode", ".next", ".nuxt", ".cache", "coverage", ".terraform",
})
# Parmi les dossiers ignorés, ceux qu'il vaut mieux ne pas livrer dans l'archive.
UNWANTED_IN_ARCHIVE = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages", ".terraform",
})

TEST_DIRS = frozenset({"tests", "test", "__tests__", "spec", "specs", "e2e"})
NON_COMPONENT_DIRS = TEST_DIRS | {
    "docs", "doc", "examples", "example", "samples", "sample", "fixtures",
    "benchmarks", "benchmark", ".github", ".circleci",
}

_GENERATED_SUFFIXES = (".pb.go", "_pb2.py", "_pb2_grpc.py", ".min.js", ".designer.cs", ".g.cs")
_GENERATED_DIRS = frozenset({"genproto", "generated", "__generated__"})


@dataclass(frozen=True)
class ScanLimits:
    max_files: int = 20_000
    max_depth: int = 12
    max_file_bytes: int = 256 * 1024
    max_read_bytes: int = 32 * 1024 * 1024


@dataclass(frozen=True)
class SourceFile:
    path: str   # relatif à la racine, séparateur "/"
    size: int

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def directory(self) -> str:
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""

    @property
    def suffix(self) -> str:
        name = self.name
        return name[name.rfind("."):].lower() if "." in name[1:] else ""


def is_generated(path: str) -> bool:
    lowered = path.lower()
    if lowered.endswith(_GENERATED_SUFFIXES):
        return True
    return any(part in _GENERATED_DIRS for part in lowered.split("/")[:-1])


def is_test_path(path: str) -> bool:
    parts = path.lower().split("/")
    name = parts[-1]
    return (
        any(p in TEST_DIRS for p in parts[:-1])
        or name.startswith("test_")
        or name.endswith(("_test.go", "_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts",
                          "tests.cs", "test.java", "tests.java"))
    )


class SourceTree:
    """Inventaire des fichiers d'une application et lecture bornée de leur texte."""

    def __init__(self, root: Path, limits: ScanLimits = ScanLimits()):
        self.root = Path(root).resolve()
        self.limits = limits
        self.files: list[SourceFile] = []
        self.ignored_dirs: list[str] = []
        self.symlinks: list[str] = []
        self.truncated = False
        self._index: dict[str, SourceFile] = {}
        self._cache: dict[str, Optional[str]] = {}
        self._bytes_read = 0
        self._walk()

    # -- inventaire ---------------------------------------------------------

    def _walk(self) -> None:
        stack = [(self.root, "", 0)]
        while stack:
            directory, rel, depth = stack.pop()
            try:
                with os.scandir(directory) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                path = f"{rel}/{entry.name}" if rel else entry.name
                try:
                    if entry.is_symlink():
                        self.symlinks.append(path)
                    elif entry.is_dir(follow_symlinks=False):
                        if entry.name.lower() in IGNORED_DIRS:
                            self.ignored_dirs.append(path)
                        elif depth + 1 > self.limits.max_depth:
                            self.truncated = True
                        else:
                            stack.append((Path(entry.path), path, depth + 1))
                    elif entry.is_file(follow_symlinks=False):
                        if len(self.files) >= self.limits.max_files:
                            self.truncated = True
                            stack.clear()
                            break
                        self.files.append(
                            SourceFile(path, entry.stat(follow_symlinks=False).st_size)
                        )
                except OSError:
                    continue
        self.files.sort(key=lambda f: f.path)
        self.ignored_dirs.sort()
        self._index = {f.path: f for f in self.files}

    def exists(self, path: str) -> bool:
        return path in self._index

    def get(self, path: str) -> Optional[SourceFile]:
        return self._index.get(path)

    def dir_exists(self, path: str) -> bool:
        prefix = path.rstrip("/") + "/"
        return any(p.startswith(prefix) for p in self._index) or any(
            d == path.rstrip("/") for d in self.ignored_dirs
        )

    # -- lecture ------------------------------------------------------------

    def read_text(self, path: str) -> Optional[str]:
        """Texte du fichier, ou ``None`` s'il est absent, binaire, trop gros ou illisible."""
        if path in self._cache:
            return self._cache[path]
        text = self._read(path)
        self._cache[path] = text
        return text

    def _read(self, path: str) -> Optional[str]:
        info = self._index.get(path)
        if info is None or info.size > self.limits.max_file_bytes:
            return None
        if self._bytes_read + info.size > self.limits.max_read_bytes:
            self.truncated = True
            return None
        target = self.root.joinpath(*path.split("/"))
        try:
            if target.is_symlink() or not target.resolve().is_relative_to(self.root):
                return None
            data = target.read_bytes()
        except OSError:
            return None
        self._bytes_read += len(data)
        if b"\x00" in data[:4096]:
            return None
        return data.decode("utf-8-sig", errors="replace")
