"""Détection Ruby, PHP, Rust et site statique (reconnus, génération non prise en charge sauf statique)."""
import json
import re
import tomllib

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import Ctx, StackInfo, default_port_for, first_version


def detect_ruby(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="ruby", language="Ruby", package_manager="bundler")
    if ctx.exists("Gemfile"):
        info.manifests.append("Gemfile")
        text = ctx.read("Gemfile") or ""
        info.dependencies = sorted(set(re.findall(r"^\s*gem\s+['\"]([\w.\-]+)['\"]", text, re.MULTILINE)))
        version = re.search(r"^\s*ruby\s+['\"]([\d.]+)", text, re.MULTILINE)
        info.version = first_version(version.group(1)) if version else None
    if ctx.exists("Gemfile.lock"):
        info.lockfiles.append("Gemfile.lock")
    if "rails" in info.dependencies:
        info.frameworks.append("Rails")
    if "sinatra" in info.dependencies:
        info.frameworks.append("Sinatra")
    info.default_port = default_port_for(info.frameworks)
    if ctx.exists("config.ru"):
        info.entrypoint = Entrypoint(kind="main_file", file="config.ru", evidence="Rack config.ru found")
    return info


def detect_php(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="php", language="PHP", package_manager="composer")
    if ctx.exists("composer.json"):
        info.manifests.append("composer.json")
        try:
            data = json.loads(ctx.read("composer.json") or "")
        except ValueError:
            data = {}
        require = data.get("require", {}) if isinstance(data, dict) else {}
        info.dependencies = sorted(k for k in require if k != "php" and not k.startswith("ext-"))
        info.version = first_version(require.get("php") if isinstance(require.get("php"), str) else None)
    if ctx.exists("composer.lock"):
        info.lockfiles.append("composer.lock")
    if "laravel/framework" in info.dependencies:
        info.frameworks.append("Laravel")
    if any(d.startswith("symfony/") for d in info.dependencies):
        info.frameworks.append("Symfony")
    info.default_port = default_port_for(info.frameworks)
    for candidate in ("public/index.php", "index.php"):
        if ctx.exists(candidate):
            info.entrypoint = Entrypoint(kind="main_file", file=candidate, evidence=f"{candidate} found")
            break
    return info


def detect_rust(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="rust", language="Rust", package_manager="cargo")
    if ctx.exists("Cargo.toml"):
        info.manifests.append("Cargo.toml")
        try:
            data = tomllib.loads(ctx.read("Cargo.toml") or "")
        except tomllib.TOMLDecodeError:
            data = {}
        info.dependencies = sorted(data.get("dependencies", {}))
        info.version = first_version(data.get("package", {}).get("rust-version"))
    if ctx.exists("Cargo.lock"):
        info.lockfiles.append("Cargo.lock")
    if ctx.exists("src/main.rs"):
        info.entrypoint = Entrypoint(kind="main_file", file="src/main.rs", evidence="src/main.rs found")
    return info


def detect_static(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="static", language="HTML", package_manager=None)
    info.frameworks.append("Static site")
    if ctx.exists("index.html"):
        info.entrypoint = Entrypoint(kind="main_file", file="index.html", evidence="index.html found")
    info.default_port = 80
    return info
