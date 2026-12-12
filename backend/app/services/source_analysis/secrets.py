"""Repérage d'éventuels secrets dans l'archive. Seuls le type et le chemin sont rapportés."""
import re

from app.models.analysis import Finding, Severity
from app.services.source_analysis.scanner import SourceTree

_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
)
_SCANNED_SUFFIXES = {".py", ".js", ".ts", ".java", ".go", ".cs", ".rb", ".php", ".rs", ".json", ".yaml", ".yml",
                     ".properties", ".toml", ".ini", ".cfg", ".conf", ".config", ".xml", ".sh", ".txt", ".pem",
                     ".key", ".env", ".md", ""}
_KEYSTORES = {".pfx", ".p12", ".jks", ".keystore"}
_SENSITIVE_ENV = re.compile(r"(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL|ACCESS_?KEY)", re.I)
_ENV_ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.MULTILINE)
_PLACEHOLDER = re.compile(r"^(['\"]?)(|changeme|change[-_ ]me|xxx+|\*+|your[-_ ].*|<.*>|\$\{.*\}|example.*|todo)\1$",
                          re.IGNORECASE)
_MAX_FINDINGS = 20


def scan(tree: SourceTree) -> list[Finding]:
    findings: list[Finding] = []

    def add(code: str, message: str, path: str) -> None:
        if len(findings) < _MAX_FINDINGS:
            findings.append(Finding(code=code, severity=Severity.WARNING, message=message, path=path))

    for f in tree.files:
        if f.suffix in _KEYSTORES:
            add("keystore_file", "Keystore or certificate bundle in the archive.", f.path)
            continue
        base = f.name.lower()
        is_env = base == ".env" or (base.startswith(".env.") and not base.endswith(("example", "sample", "template")))
        if f.suffix not in _SCANNED_SUFFIXES and not is_env:
            continue
        text = tree.read_text(f.path)
        if not text:
            continue
        for label, pattern in _PATTERNS:
            if pattern.search(text):
                add("possible_secret", f"Possible {label} committed in the archive (value not shown).", f.path)
                break
        if is_env:
            for name, value in _ENV_ASSIGN.findall(text):
                if _SENSITIVE_ENV.search(name) and not _PLACEHOLDER.match(value.split("#")[0].strip()):
                    add("secret_in_env_file",
                        f"Env file defines a value for sensitive variable '{name}' (value not shown).", f.path)
                    break
    return findings
