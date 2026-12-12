"""Validation des identifiants Kubernetes reçus par l'API.

Un nom de namespace est un label DNS-1123 : minuscules, chiffres et tirets,
63 caractères au maximum. Tout ce qui ne respecte pas ce format est rejeté
avant d'être utilisé dans une requête Kubernetes, PromQL ou LogQL.
"""
import re

NAMESPACE_PATTERN = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
NAMESPACE_MAX_LENGTH = 63

_NAMESPACE_RE = re.compile(NAMESPACE_PATTERN)


def validate_namespace(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > NAMESPACE_MAX_LENGTH
        or not _NAMESPACE_RE.fullmatch(value)
    ):
        raise ValueError(f"Invalid namespace name: {value!r}")
    return value
