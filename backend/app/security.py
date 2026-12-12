"""Authentification de l'API par clé.

Si la variable d'environnement ``API_KEY`` est définie, toutes les routes
``/api/*`` exigent l'en-tête ``X-API-Key``. ``/`` et ``/health`` restent
publiques (sondes Kubernetes). Sans ``API_KEY`` l'API reste ouverte, ce qui
est toléré en développement local uniquement (un avertissement est journalisé).
"""
import hmac

from fastapi import HTTPException, Request

from app.config import settings


def api_key_enabled() -> bool:
    return bool(settings.api_key)


def require_api_key(request: Request) -> None:
    expected = settings.api_key
    if not expected or not request.url.path.startswith("/api/"):
        return
    provided = request.headers.get("X-API-Key", "")
    if not hmac.compare_digest(provided.encode(), expected.encode()):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
