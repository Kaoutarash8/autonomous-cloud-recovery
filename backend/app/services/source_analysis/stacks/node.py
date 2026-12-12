"""Détection d'une application Node.js / TypeScript."""
import json
from typing import Optional

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import (
    Ctx, StackInfo, default_port_for, first_version, match_frameworks,
)

FRAMEWORKS = {
    "express": "Express", "fastify": "Fastify", "koa": "Koa", "@nestjs/core": "NestJS",
    "next": "Next.js", "nuxt": "Nuxt", "react": "React", "vue": "Vue", "svelte": "Svelte",
    "@angular/core": "Angular", "@grpc/grpc-js": "gRPC", "grpc": "gRPC", "hapi": "hapi",
    "@hapi/hapi": "hapi", "typescript": "TypeScript",
}
_LOCKFILES = {
    "package-lock.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "bun.lockb": "bun",
}
_MAIN_FILES = ("server.js", "index.js", "app.js", "main.js", "server.ts", "index.ts", "app.ts", "main.ts")


def _load(ctx: Ctx) -> Optional[dict]:
    try:
        data = json.loads(ctx.read("package.json") or "")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def detect(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="node", language="TypeScript" if ctx.exists("tsconfig.json") else "JavaScript")
    pkg = _load(ctx) if ctx.exists("package.json") else None
    if ctx.exists("package.json"):
        info.manifests.append("package.json")
    pkg = pkg or {}

    info.dependencies = sorted({
        *(pkg.get("dependencies") or {}), *(pkg.get("optionalDependencies") or {}),
    })
    all_deps = sorted({*info.dependencies, *(pkg.get("devDependencies") or {})})
    info.frameworks = match_frameworks(all_deps, FRAMEWORKS)
    info.default_port = default_port_for(info.frameworks)

    for lock, manager in _LOCKFILES.items():
        if ctx.exists(lock):
            info.lockfiles.append(lock)
            info.package_manager = info.package_manager or manager
    info.package_manager = info.package_manager or "npm"

    engines = pkg.get("engines") if isinstance(pkg.get("engines"), dict) else {}
    info.version = first_version(engines.get("node")) or first_version(
        ctx.read(".nvmrc") if ctx.exists(".nvmrc") else None
    )

    ci = "npm ci" if "package-lock.json" in info.lockfiles else "npm install"
    info.build_commands = [{"yarn": "yarn install --frozen-lockfile", "pnpm": "pnpm install --frozen-lockfile"}
                           .get(info.package_manager, ci)]
    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    if "build" in scripts:
        info.build_commands.append(f"{info.package_manager} run build")

    main = pkg.get("main") if isinstance(pkg.get("main"), str) else None
    if isinstance(scripts.get("start"), str):
        info.entrypoint = Entrypoint(kind="package_script", file="package.json",
                                     command=f"{info.package_manager} start",
                                     evidence=f"scripts.start = {scripts['start'][:80]!r}")
        info.start_command = f"{info.package_manager} start"
    elif main and ctx.exists(main):
        info.entrypoint = Entrypoint(kind="main_file", file=main, command=f"node {main}",
                                     evidence=f"package.json main = {main!r}")
        info.start_command = f"node {main}"
    else:
        found = next((f for f in _MAIN_FILES if ctx.exists(f)), None)
        if found:
            info.entrypoint = Entrypoint(kind="main_file", file=found, command=f"node {found}",
                                         evidence=f"Conventional entry file {found}")
            info.start_command = f"node {found}"
    return info
