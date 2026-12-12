"""Détection des ports d'écoute à partir du code et des fichiers de configuration."""
import re
from typing import Iterable, Optional

from app.models.analysis import PortInfo

# Ports de bases de données et de brokers : dans un fichier de code, ce sont presque
# toujours des ports de *clients*, pas le port d'écoute de l'application.
_CLIENT_PORTS = {1433, 1521, 2181, 3306, 5432, 5672, 6379, 9042, 9092, 9200, 11211, 27017}

_PORT = r"(\d{2,5})"
# (motif, source, confiance) — la valeur du port est dans le groupe 1.
_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(rf"\.listen\(\s*{_PORT}\b"), "listen call", "high"),
    (re.compile(rf"""(?:ListenAndServe\w*|net\.Listen|\.Listen)\(\s*(?:"tcp"\s*,\s*)?[`"'][^`"']*:{_PORT}[`"']"""),
     "listen call", "high"),
    (re.compile(rf"""add_(?:insecure|secure)_port\(\s*['"][^'"]*:{_PORT}['"]"""), "gRPC server port", "high"),
    (re.compile(rf"""(?:uvicorn\.run|app\.run|serve|run_simple)\([^)]*\bport\s*=\s*{_PORT}"""), "run() call", "high"),
    (re.compile(rf"""UseUrls\(\s*['"][^'"]*:{_PORT}"""), "UseUrls", "high"),
    (re.compile(rf"""ASPNETCORE_URLS[^\n]*?:{_PORT}"""), "ASPNETCORE_URLS", "high"),
    (re.compile(rf"""^\s*server\.port\s*[=:]\s*{_PORT}\b""", re.MULTILINE), "server.port", "high"),
    (re.compile(rf"""^\s*port\s*:\s*{_PORT}\s*$""", re.MULTILINE), "port setting", "medium"),
    (re.compile(rf"""['"]PORT['"]\s*,\s*['"]?{_PORT}\b"""), "default of PORT variable", "medium"),
    (re.compile(rf"""\bPORT\b\s*(?:\|\||\?\?|or)\s*['"]?{_PORT}\b"""), "default of PORT variable", "medium"),
    (re.compile(rf"""(?<![A-Za-z0-9])(?:\w*(?:Port|_port|_PORT)|port|PORT)\b\s*(?::=|=|:)\s*['"]?{_PORT}['"]?"""
                rf"""\s*[,;)]?\s*(?:$|//|#)""", re.MULTILINE), "port assignment", "medium"),
    (re.compile(rf"--port[= ]{_PORT}\b"), "--port option", "medium"),
]

_ENV_FILE_PORT = re.compile(rf"^\s*PORT\s*=\s*['\"]?{_PORT}['\"]?\s*(?:#.*)?$", re.MULTILINE)


def _valid(value: str) -> Optional[int]:
    port = int(value)
    return port if 1 <= port <= 65535 else None


def scan_text(path: str, text: str, *, config_file: bool = False) -> list[PortInfo]:
    """Ports trouvés dans un fichier. ``path`` est relatif à la racine de l'application."""
    found: dict[int, PortInfo] = {}
    patterns = [(_ENV_FILE_PORT, "PORT in env file", "medium")] if path.split("/")[-1].startswith(".env") \
        else _PATTERNS
    for pattern, label, confidence in patterns:
        for match in pattern.finditer(text):
            port = _valid(match.group(1))
            if port is None:
                continue
            if label in {"port assignment", "port setting", "default of PORT variable"} \
                    and port in _CLIENT_PORTS and not config_file:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            snippet = text[match.start():match.end()].strip().splitlines()[0][:80]
            candidate = PortInfo(port=port, source=f"{path}:{line_no}",
                                 evidence=f"{label}: {snippet}", confidence=confidence)
            if port not in found or _rank(confidence) > _rank(found[port].confidence):
                found[port] = candidate
    return list(found.values())


def _rank(confidence: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}[confidence]


def merge_ports(groups: Iterable[Iterable[PortInfo]]) -> list[PortInfo]:
    """Fusionne par numéro de port en gardant la meilleure confiance ; ordre : confiance décroissante."""
    merged: dict[int, PortInfo] = {}
    for group in groups:
        for info in group:
            if info.port not in merged or _rank(info.confidence) > _rank(merged[info.port].confidence):
                merged[info.port] = info
    return sorted(merged.values(), key=lambda p: (-_rank(p.confidence), p.port))
