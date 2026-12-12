"""Téléchargement d'un dépôt GitHub (public ou privé) sous forme d'archive zip.

Seuls ``codeload.github.com`` (public) et ``api.github.com`` (privé, avec jeton) sont
contactés, avec un propriétaire, un dépôt et une référence validés : l'URL fournie par l'utilisateur n'est jamais
appelée telle quelle (pas de SSRF), et les redirections ne sont pas suivies.
L'archive téléchargée passe ensuite par la même extraction sécurisée qu'un upload.
"""
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import httpx

CODELOAD_HOST = "https://codeload.github.com"
API_HOST = "https://api.github.com"
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_GITHUB_HOSTS = {"github.com", "www.github.com"}


class GithubError(Exception):
    """Import GitHub refusé. ``code`` est stable, ``status`` est le HTTP suggéré."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str
    ref: str | None  # None = branche par défaut

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def parse_repo_url(url: str, ref: str | None = None) -> RepoRef:
    """Valide une URL ``https://github.com/<owner>/<repo>[.git][/tree/<ref>]``."""
    bad = GithubError(422, "invalid_github_url",
                      "Expected a URL like https://github.com/<owner>/<repository>.")
    parsed = urlparse((url or "").strip())
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _GITHUB_HOSTS \
            or parsed.username or parsed.password or parsed.port:
        raise bad
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise bad
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not _OWNER_RE.fullmatch(owner) or not _REPO_RE.fullmatch(repo) or repo in (".", ".."):
        raise bad
    url_ref = "/".join(parts[3:]) if len(parts) > 3 and parts[2] == "tree" else None
    chosen = (ref or "").strip() or url_ref
    if chosen and (not _REF_RE.fullmatch(chosen) or ".." in chosen.split("/")):
        raise GithubError(422, "invalid_ref", "Invalid branch, tag or commit name.")
    return RepoRef(owner, repo, chosen)


def _stream_to_file(client, request_url, headers, dest, max_bytes, digest):
    """Télécharge ``request_url`` dans ``dest`` ; retourne (statut, octets, location)."""
    size = 0
    with client.stream("GET", request_url, headers=headers) as response:
        if response.status_code != 200:
            return response.status_code, 0, response.headers.get("location")
        with open(dest, "wb") as out:
            for chunk in response.iter_bytes(64 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise GithubError(413, "repository_too_large",
                                      f"The repository exceeds the limit of {max_bytes // (1024 * 1024)} MiB.")
                digest.update(chunk)
                out.write(chunk)
    return 200, size, None


def download_archive(
    repo: RepoRef, dest: Path, *, max_bytes: int, token: str | None = None,
    timeout: float = 30.0, transport: httpx.BaseTransport | None = None,
) -> tuple[int, str]:
    """Télécharge le zip du dépôt dans ``dest`` (taille bornée). Retourne (octets, sha256).

    Sans ``token`` : dépôt public via ``codeload.github.com``. Avec ``token`` (dépôt privé) :
    API GitHub, puis une unique redirection vers ``codeload.github.com`` suivie *sans*
    le jeton. Le jeton n'est ni journalisé ni conservé.
    """
    digest = hashlib.sha256()
    not_found = GithubError(
        404, "repository_not_found",
        "Repository or reference not found, or it is private: provide an access token "
        "with read permission on the repository.",
    ) if not token else GithubError(
        404, "repository_not_found",
        "Repository or reference not found, or the token has no read access to it.",
    )
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            if token:
                url = f"{API_HOST}/repos/{repo.owner}/{repo.repo}/zipball" + (f"/{repo.ref}" if repo.ref else "")
                headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                           "X-GitHub-Api-Version": "2022-11-28"}
                status, _, location = _stream_to_file(client, url, headers, dest, max_bytes, digest)
                if status in (301, 302, 307):
                    if not location or urlparse(location).scheme != "https" \
                            or (urlparse(location).hostname or "") != "codeload.github.com":
                        raise GithubError(502, "github_unavailable", "Unexpected redirect from GitHub.")
                    status, size, _ = _stream_to_file(client, location, None, dest, max_bytes, digest)
                else:
                    size = 0
            else:
                url = f"{CODELOAD_HOST}/{repo.owner}/{repo.repo}/zip/{repo.ref or 'HEAD'}"
                status, size, _ = _stream_to_file(client, url, None, dest, max_bytes, digest)
            if status in (401, 403) and token:
                raise GithubError(401, "github_token_rejected",
                                  "GitHub rejected the token (invalid, expired or insufficient permissions).")
            if status == 404 or status in (401, 403):
                raise not_found
            if status != 200:
                raise GithubError(502, "github_unavailable", f"GitHub answered with HTTP {status}.")
    except httpx.HTTPError as error:
        dest.unlink(missing_ok=True)
        raise GithubError(502, "github_unreachable", "GitHub could not be reached.") from error
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return size, digest.hexdigest()
