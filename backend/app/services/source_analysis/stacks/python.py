"""Détection d'une application Python."""
import re
import sys
import tomllib
from typing import Optional

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import (
    Ctx, StackInfo, default_port_for, first_version, match_frameworks,
)

FRAMEWORKS = {
    "fastapi": "FastAPI", "flask": "Flask", "django": "Django", "starlette": "Starlette",
    "aiohttp": "aiohttp", "tornado": "Tornado", "sanic": "Sanic", "bottle": "Bottle",
    "streamlit": "Streamlit", "gradio": "Gradio", "grpcio": "gRPC", "celery": "Celery",
    "falcon": "Falcon", "pyramid": "Pyramid",
}
_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_MAIN_NAMES = ("main.py", "app.py", "server.py", "run.py", "wsgi.py", "manage.py", "__main__.py")
_STDLIB = set(getattr(sys, "stdlib_module_names", ()))
_IMPORT_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w]*)|import\s+([A-Za-z_][\w]*))", re.MULTILINE)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        match = _NAME_RE.match(line)
        if match:
            names.append(_norm(match.group(1)))
    return names


def _toml(text: Optional[str]) -> dict:
    try:
        return tomllib.loads(text) if text else {}
    except tomllib.TOMLDecodeError:
        return {}


def third_party_imports(ctx: Ctx, py_files: list[str]) -> set[str]:
    """Modules importés ni de la bibliothèque standard ni locaux au composant."""
    local = {p.split("/")[0].removesuffix(".py") for p in ctx.rel_files()}
    found = set()
    for rel in py_files:
        text = ctx.read(rel) or ""
        for match in _IMPORT_RE.finditer(text):
            module = match.group(1) or match.group(2)
            if module not in _STDLIB and module not in local and module != "__future__":
                found.add(module)
    return found


def detect(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="python", language="Python")
    deps: list[str] = []
    py_files = [p for p in ctx.rel_files(source_only=True) if p.endswith(".py")]

    reqs = [p for p in ctx.top_level(".txt") if re.fullmatch(r"requirements[-_\w.]*\.txt", p.lower())]
    for rel in sorted(reqs):
        info.manifests.append(rel)
        deps += _parse_requirements(ctx.read(rel) or "")

    pyproject = _toml(ctx.read("pyproject.toml")) if ctx.exists("pyproject.toml") else {}
    if ctx.exists("pyproject.toml"):
        info.manifests.append("pyproject.toml")
        project = pyproject.get("project", {})
        poetry = pyproject.get("tool", {}).get("poetry", {})
        deps += [_norm(m.group(1)) for d in project.get("dependencies", []) if (m := _NAME_RE.match(d))]
        deps += [_norm(k) for k in poetry.get("dependencies", {}) if k.lower() != "python"]
        info.version = first_version(project.get("requires-python") or poetry.get("dependencies", {}).get("python"))
        info.package_manager = "poetry" if poetry else "pip"
    if ctx.exists("Pipfile"):
        info.manifests.append("Pipfile")
        deps += [_norm(k) for k in _toml(ctx.read("Pipfile")).get("packages", {})]
        info.package_manager = "pipenv"
    if ctx.exists("setup.py"):
        info.manifests.append("setup.py")
        block = re.search(r"install_requires\s*=\s*\[(.*?)\]", ctx.read("setup.py") or "", re.DOTALL)
        if block:
            deps += [_norm(m.group(1)) for m in re.finditer(r"['\"]([A-Za-z0-9][\w.-]*)", block.group(1))]

    for lock in ("poetry.lock", "Pipfile.lock", "uv.lock", "requirements.lock"):
        if ctx.exists(lock):
            info.lockfiles.append(lock)
    if info.package_manager is None:
        info.package_manager = "pip"
    if ctx.exists("uv.lock"):
        info.package_manager = "uv"

    for version_file in (".python-version", "runtime.txt"):
        if info.version is None and ctx.exists(version_file):
            info.version = first_version(ctx.read(version_file))

    info.dependencies = sorted(set(deps))
    # Un requirements.in liste les dépendances directes ; requirements.txt (compilé) contient aussi
    # les transitives, qui ne disent rien du framework réellement utilisé.
    direct = _parse_requirements(ctx.read("requirements.in") or "") if ctx.exists("requirements.in") else []
    if direct:
        info.manifests.append("requirements.in")
    info.frameworks = match_frameworks(sorted(set(direct)) or info.dependencies, FRAMEWORKS)
    info.default_port = default_port_for(info.frameworks)

    # Un projet sans manifeste n'est installable que s'il n'importe aucune bibliothèque tierce.
    if not info.manifests and third_party_imports(ctx, py_files):
        info.needs_dependency_manifest = True

    info.build_commands = (
        ["pip install --no-cache-dir -r requirements.txt"] if "requirements.txt" in info.manifests
        else ["pip install --no-cache-dir ."] if "pyproject.toml" in info.manifests else []
    )
    _entrypoint(ctx, info, py_files)
    return info


def _entrypoint(ctx: Ctx, info: StackInfo, py_files: list[str]) -> None:
    if ctx.exists("Procfile"):
        for line in (ctx.read("Procfile") or "").splitlines():
            if line.startswith("web:"):
                cmd = line.split(":", 1)[1].strip()
                info.entrypoint = Entrypoint(kind="procfile", file="Procfile", command=cmd,
                                             evidence="Procfile 'web' process")
                info.start_command = cmd
                return

    top = [p for p in py_files if "/" not in p]
    with_main = [p for p in top if re.search(r"""if\s+__name__\s*==\s*['"]__main__['"]""", ctx.read(p) or "")]
    asgi = {}
    for p in top:
        m = re.search(r"^(\w+)\s*=\s*(FastAPI|Flask|Starlette|Sanic)\(", ctx.read(p) or "", re.MULTILINE)
        if m:
            asgi[p] = (m.group(1), m.group(2))

    if asgi:
        p = sorted(asgi, key=lambda x: (x not in _MAIN_NAMES, x))[0]
        var, kind = asgi[p]
        module = p.removesuffix(".py")
        if kind in ("FastAPI", "Starlette"):
            cmd = f"uvicorn {module}:{var} --host 0.0.0.0 --port $PORT"
            if "uvicorn" not in info.dependencies:
                info.dependencies.append("uvicorn")
        else:
            cmd = f"gunicorn --bind 0.0.0.0:$PORT {module}:{var}"
            if "gunicorn" not in info.dependencies:
                info.dependencies.append("gunicorn")
        info.entrypoint = Entrypoint(kind="main_file", file=p, command=cmd,
                                     evidence=f"{var} = {kind}(...) in {p}")
        info.start_command = cmd
        return

    if ctx.exists("manage.py"):
        wsgi = next((p for p in py_files if p.endswith("/wsgi.py")), None)
        cmd = (f"gunicorn --bind 0.0.0.0:$PORT {wsgi[:-3].replace('/', '.')}:application"
               if wsgi else "python manage.py runserver 0.0.0.0:$PORT")
        info.entrypoint = Entrypoint(kind="main_file", file="manage.py", command=cmd,
                                     evidence="Django manage.py" + (f" and {wsgi}" if wsgi else ""))
        info.start_command = cmd
        return

    candidates = with_main or []
    if candidates:
        ranked = sorted(candidates, key=lambda x: (x not in _MAIN_NAMES, "server" not in x, x))
        chosen = ranked[0]
        note = "" if len(candidates) == 1 else f" (parmi {len(candidates)} candidats)"
        info.entrypoint = Entrypoint(kind="main_file", file=chosen, command=f"python {chosen}",
                                     evidence=f"__main__ guard in {chosen}{note}")
        info.start_command = f"python {chosen}"
        return

    package_main = next((p for p in py_files if p.endswith("/__main__.py") and p.count("/") == 1), None)
    if package_main:
        module = package_main.split("/")[0]
        info.entrypoint = Entrypoint(kind="main_file", file=package_main, command=f"python -m {module}",
                                     evidence=f"{package_main} found")
        info.start_command = f"python -m {module}"
