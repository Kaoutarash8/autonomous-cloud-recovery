"""Variables d'environnement lues par l'application (noms uniquement, jamais les valeurs)."""
import re
from collections import defaultdict
from typing import Iterable

from app.models.analysis import EnvVar

_NAME = r"([A-Za-z_][A-Za-z0-9_]{1,63})"
_Q = r"""['"]"""
_READ_PATTERNS = [
    re.compile(rf"os\.environ\s*\[\s*{_Q}{_NAME}{_Q}\s*\]"),
    re.compile(rf"os\.environ\.get\(\s*{_Q}{_NAME}{_Q}"),
    re.compile(rf"\bgetenv\(\s*{_Q}{_NAME}{_Q}", re.IGNORECASE),            # os.getenv, System.getenv, getenv
    re.compile(rf"\b(?:Get|Lookup)env\(\s*\"{_NAME}\""),                    # Go
    re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]{1,63})"),             # Node
    re.compile(rf"process\.env\[\s*{_Q}{_NAME}{_Q}\s*\]"),
    re.compile(r"Environment\.GetEnvironmentVariable\(\s*\"" + _NAME + r"\""),  # .NET
    re.compile(rf"\bENV(?:\.fetch\(|\[)\s*{_Q}{_NAME}{_Q}"),                # Ruby
    re.compile(rf"\$_(?:ENV|SERVER)\[\s*{_Q}{_NAME}{_Q}\s*\]"),             # PHP
    re.compile(r"env::var\(\s*\"" + _NAME + r"\""),                         # Rust
]
_PLACEHOLDER = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,63})(?::[^}]*)?\}")       # Spring, compose, appsettings
_ENV_FILE_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.MULTILINE)
_DOCKERFILE_ENV = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE | re.IGNORECASE)

_SENSITIVE = re.compile(r"(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL|ACCESS_?KEY|AUTH)", re.I)
_ENDPOINT = re.compile(r"(_ADDR|_ADDRESS|_URL|_URI|_HOST|_ENDPOINT|_DSN)$", re.I)
_PORT_VAR = re.compile(r"(^|_)PORT$", re.I)

# Variables fournies par l'environnement d'exécution, sans intérêt pour la configuration.
_IGNORED = {"PATH", "HOME", "PWD", "USER", "HOSTNAME", "TERM", "LANG", "SHELL", "TMPDIR", "TEMP", "TMP",
            "NODE_ENV", "DEBUG", "CI"}


def classify(name: str) -> str:
    if _SENSITIVE.search(name):
        return "secret"
    if _PORT_VAR.search(name):
        return "port"
    if _ENDPOINT.search(name):
        return "endpoint"
    return "config"


def scan_text(path: str, text: str) -> set[str]:
    names: set[str] = set()
    base = path.split("/")[-1]
    if base.startswith(".env"):
        names.update(_ENV_FILE_LINE.findall(text))
    elif base.lower().startswith("dockerfile"):
        names.update(_DOCKERFILE_ENV.findall(text))
    else:
        for pattern in _READ_PATTERNS:
            names.update(pattern.findall(text))
        if base.endswith((".properties", ".yml", ".yaml", ".json", ".conf", ".toml")):
            names.update(_PLACEHOLDER.findall(text))
    return {n for n in names if n not in _IGNORED}


def build_env_vars(found: Iterable[tuple[str, set[str]]]) -> list[EnvVar]:
    """``found`` : (chemin du fichier, noms trouvés). Retourne une liste triée par nom."""
    sources: dict[str, list[str]] = defaultdict(list)
    for path, names in found:
        for name in names:
            if path not in sources[name]:
                sources[name].append(path)
    return [
        EnvVar(name=name, kind=classify(name), sensitive=bool(_SENSITIVE.search(name)),
               sources=sorted(paths)[:5])
        for name, paths in sorted(sources.items())
    ]
