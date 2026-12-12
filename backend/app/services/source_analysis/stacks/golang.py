"""Détection d'une application Go."""
import re

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import Ctx, StackInfo, first_version, match_frameworks

FRAMEWORKS = {
    "github.com/gin-gonic/gin": "Gin", "github.com/labstack/echo*": "Echo",
    "github.com/gofiber/fiber*": "Fiber", "github.com/gorilla/mux": "gorilla/mux",
    "github.com/go-chi/chi*": "chi", "google.golang.org/grpc": "gRPC",
}


def detect(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="go", language="Go", package_manager="go modules")
    mod = ctx.read("go.mod") if ctx.exists("go.mod") else None
    if mod is not None:
        info.manifests.append("go.mod")
        version = re.search(r"^go\s+(\d+(?:\.\d+)?)", mod, re.MULTILINE)
        info.version = first_version(version.group(1)) if version else None
        deps = re.findall(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w./\-~]+)\s+v[\w.\-+]+", mod, re.MULTILINE)
        info.dependencies = sorted(set(deps))
    if ctx.exists("go.sum"):
        info.lockfiles.append("go.sum")
    info.frameworks = match_frameworks(info.dependencies, FRAMEWORKS)

    mains = [
        p for p in ctx.rel_files(source_only=True)
        if p.endswith(".go") and re.search(r"^package\s+main\b", ctx.read(p) or "", re.MULTILINE)
        and re.search(r"^func\s+main\s*\(", ctx.read(p) or "", re.MULTILINE)
    ]
    if mains:
        root_level = [p for p in mains if "/" not in p]
        chosen = (root_level or sorted(mains))[0]
        package = "." if "/" not in chosen else "./" + chosen.rsplit("/", 1)[0]
        info.entrypoint = Entrypoint(kind="main_file", file=chosen, command=None,
                                     evidence=f"package main with func main() in {chosen}")
        info.build_commands = [f"CGO_ENABLED=0 go build -o /app/server {package}"]
        info.start_command = "/app/server"
    return info
