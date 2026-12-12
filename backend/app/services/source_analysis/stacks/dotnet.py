"""Détection d'une application .NET."""
import re

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import Ctx, StackInfo, default_port_for, first_version


def detect(ctx: Ctx) -> StackInfo:
    info = StackInfo(runtime="dotnet", language="C#", package_manager="nuget")
    projects = sorted(p for p in ctx.rel_files() if p.count("/") == 0 and p.lower().endswith((".csproj", ".fsproj")))
    if projects and projects[0].lower().endswith(".fsproj"):
        info.language = "F#"
    deps: list[str] = []
    web = False
    exe = False
    project_text = ""
    for project in projects:
        info.manifests.append(project)
        text = ctx.read(project) or ""
        project_text = project_text or text
        deps += [d.lower() for d in re.findall(r'<PackageReference\s+Include="([^"]+)"', text)]
        web = web or 'Sdk="Microsoft.NET.Sdk.Web"' in text
        exe = exe or bool(re.search(r"<OutputType>\s*(?:Exe|WinExe)\s*</OutputType>", text))
        framework = re.search(r"<TargetFramework>\s*net(?:coreapp)?(\d+(?:\.\d+)?)", text)
        if framework and info.version is None:
            info.version = framework.group(1) if "." in framework.group(1) else framework.group(1) + ".0"
    if ctx.exists("packages.lock.json"):
        info.lockfiles.append("packages.lock.json")
    info.dependencies = sorted(set(deps))
    if web or any(d.startswith("microsoft.aspnetcore") for d in info.dependencies) \
            or any(p.endswith("Startup.cs") for p in ctx.rel_files()):
        info.frameworks.append("ASP.NET Core")
    if any(d.startswith(("grpc.aspnetcore", "grpc.core", "grpc.net")) for d in info.dependencies):
        info.frameworks.append("gRPC")
    info.default_port = default_port_for(info.frameworks)

    if projects and (web or exe or ctx.exists("Program.cs")):
        info.entrypoint = Entrypoint(
            kind="project", file=projects[0], command=None,
            evidence=f"{projects[0]} " + ("(Web SDK)" if web else "(OutputType Exe)" if exe else "with Program.cs"),
        )
        info.build_commands = [f"dotnet publish {projects[0]} -c Release -o /app"]
        info.start_command = f"dotnet {projects[0].rsplit('.', 1)[0]}.dll"
    return info
