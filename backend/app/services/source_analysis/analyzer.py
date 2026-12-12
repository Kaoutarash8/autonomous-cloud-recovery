"""Orchestration de l'analyse statique d'une application extraite.

``analyze_source`` est une fonction pure du contenu du dossier : elle lit, ne
modifie rien, n'exécute rien, et ne dépend ni de Kubernetes ni de SQLite.
"""
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.models.analysis import (
    AnalysisCounts, AnalysisReport, ComponentAnalysis, Entrypoint, Finding, LanguageShare, PortInfo,
    Severity, StructureInfo, TopLevelEntry, Verdict, VERDICT_RANK,
)
from app.services.source_analysis import (
    compose, containerization, dockerfile as dockerfile_module, envvars, ports as ports_module,
    secrets, services, signals,
)
from app.services.source_analysis.components import SOURCE_LANGUAGES, Component, discover_components
from app.services.source_analysis.scanner import (
    UNWANTED_IN_ARCHIVE, ScanLimits, SourceFile, SourceTree, is_generated, is_test_path,
)
from app.services.source_analysis.stacks import detect_stack
from app.services.source_analysis.stacks.base import FRAMEWORK_DEFAULT_PORTS, Ctx, StackInfo

ANALYZER_VERSION = "2.0.0"
_MAX_DEPENDENCIES = 100

_MANIFEST_RUNTIME = {
    "requirements.txt": "python", "pyproject.toml": "python", "pipfile": "python", "setup.py": "python",
    "package.json": "node", "pom.xml": "java", "build.gradle": "java", "build.gradle.kts": "java",
    "go.mod": "go", "gemfile": "ruby", "composer.json": "php", "cargo.toml": "rust",
}
_SCAN_SUFFIXES = set(SOURCE_LANGUAGES) | {".properties", ".yml", ".yaml", ".toml", ".conf"}
_CONFIG_NAMES = re.compile(r"^(application[\w.-]*\.(properties|ya?ml)|appsettings[\w.-]*\.json|\.env[\w.-]*|"
                           r"dockerfile[\w.-]*|procfile|config\.(ya?ml|json|toml))$", re.IGNORECASE)
_CI_PATHS = (".github/workflows", ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "cloudbuild.yaml",
             ".circleci/config.yml")


def _language_shares(ctx: Ctx, files: list[SourceFile]) -> list[LanguageShare]:
    sizes: Counter = Counter()
    counts: Counter = Counter()
    for f in files:
        if is_generated(f.path):
            continue
        language = SOURCE_LANGUAGES.get(f.suffix)
        if language:
            sizes[language[0]] += f.size
            counts[language[0]] += 1
    total = sum(sizes.values()) or 1
    return [LanguageShare(name=n, files=counts[n], bytes=b, share=round(b / total, 3))
            for n, b in sizes.most_common()]


def _runtime_bytes(files: list[SourceFile]) -> Counter:
    sizes: Counter = Counter()
    for f in files:
        if is_generated(f.path):
            continue
        language = SOURCE_LANGUAGES.get(f.suffix)
        if language:
            sizes[language[1]] += f.size
    return sizes


def _choose_runtime(ctx: Ctx, files: list[SourceFile], has_dockerfile_bases: Optional[str]) -> Optional[str]:
    rel_names = {ctx.comp.rel(f).lower() for f in files if "/" not in ctx.comp.rel(f)}
    manifest_runtimes = {_MANIFEST_RUNTIME[n] for n in rel_names if n in _MANIFEST_RUNTIME}
    if any(n.endswith((".csproj", ".fsproj")) for n in rel_names):
        manifest_runtimes.add("dotnet")
    sizes = _runtime_bytes(files)
    if manifest_runtimes:
        return max(manifest_runtimes, key=lambda r: (sizes.get(r, 0), r))
    if sizes:
        return sizes.most_common(1)[0][0]
    if "index.html" in rel_names:
        return "static"
    return has_dockerfile_bases


def _scan_targets(ctx: Ctx, files: list[SourceFile]) -> list[SourceFile]:
    targets = []
    for f in files:
        if is_generated(f.path) or (is_test_path(f.path) and f.name.lower() != "dockerfile"):
            continue
        if f.suffix in _SCAN_SUFFIXES or _CONFIG_NAMES.match(f.name):
            targets.append(f)
    return targets


def _analyze_component(
    tree: SourceTree, comp: Component, compose_files: dict[str, list[compose.ComposeService]]
) -> ComponentAnalysis:
    ctx = Ctx(tree, comp)
    findings: list[Finding] = []
    rel_files = [comp.rel(f) for f in comp.files]

    docker_name, other_dockerfiles = dockerfile_module.find_dockerfiles(tree, comp.path, rel_files)
    bases_runtime = None
    if docker_name:
        text = tree.read_text(ctx.full(docker_name)) or ""
        bases = [s.base for s in dockerfile_module.split_stages(dockerfile_module.parse_instructions(text))]
        bases_runtime = dockerfile_module.runtime_from_bases(bases)

    runtime = _choose_runtime(ctx, comp.files, bases_runtime)
    stack: Optional[StackInfo] = detect_stack(runtime, ctx) if runtime else None
    shares = _language_shares(ctx, comp.files)
    if len({s.name for s in shares if s.share >= 0.2}) > 1:
        findings.append(Finding(
            code="multiple_languages", severity=Severity.INFO, path=comp.display_path,
            message="Several languages are present; analysis follows '" + (stack.language if stack else "?") + "'."))

    dockerfile_info = None
    if docker_name:
        dockerfile_info, docker_findings = dockerfile_module.analyze(
            tree, comp.path, docker_name, other_dockerfiles, runtime)
        findings += docker_findings

    # Lecture unique des fichiers utiles pour ports, variables, services et signaux.
    texts: list[tuple[str, str]] = []
    env_found: list[tuple[str, set[str]]] = []
    port_groups: list[list[PortInfo]] = []
    for f in _scan_targets(ctx, comp.files):
        text = tree.read_text(f.path)
        if not text:
            continue
        texts.append((f.path, text))
        env_found.append((f.path, envvars.scan_text(f.path, text)))
        port_groups.append(ports_module.scan_text(
            f.path, text, config_file=f.suffix in (".properties", ".yml", ".yaml", ".toml", ".conf")
            or f.name.startswith(".env")))

    env_vars = envvars.build_env_vars(env_found)

    # Ports : Dockerfile, compose, puis code, puis port par défaut du framework.
    declared: list[PortInfo] = []
    if dockerfile_info:
        declared += [PortInfo(port=p, source=dockerfile_info.path, confidence="high",
                              evidence=f"EXPOSE {p}") for p in dockerfile_info.exposed_ports]
        for source, text in texts:
            if source == dockerfile_info.path:
                declared += [PortInfo(port=int(m.group(1)), source=source, confidence="high",
                                      evidence=f"ENV PORT={m.group(1)}")
                             for m in re.finditer(r"^\s*ENV\s+\w*PORT[= ]\s*(\d{2,5})\s*$", text,
                                                  re.MULTILINE | re.IGNORECASE)
                             if 1 <= int(m.group(1)) <= 65535]
    for file_path, parsed in compose_files.items():
        declared += compose.compose_ports(parsed, comp.path, file_path)
    all_ports = ports_module.merge_ports([declared, *port_groups])
    if not all_ports and stack and stack.default_port and dockerfile_info is None:
        all_ports = [PortInfo(port=stack.default_port, source="framework", confidence="medium",
                              evidence="Default port of " + next(
                                  (f for f in stack.frameworks if f in FRAMEWORK_DEFAULT_PORTS), "the framework"))]
    source_priority = {"high": 0, "medium": 1, "low": 2}
    primary = None
    if all_ports:
        primary = sorted(all_ports, key=lambda p: (source_priority[p.confidence],
                                                   0 if p.port in {d.port for d in declared} else 1,
                                                   p.port))[0].port
        high_ports = {p.port for p in all_ports if p.confidence == "high"}
        if len(high_ports) > 1:
            findings.append(Finding(code="multiple_ports", severity=Severity.INFO, path=comp.display_path,
                                    message=f"Several ports detected {sorted(high_ports)}; {primary} is used by default."))

    dependencies = stack.dependencies if stack else []
    external = services.merge_services([
        services.detect_services(dependencies, env_vars, texts),
        *[compose.compose_external_services(parsed, p) for p, parsed in compose_files.items()
          if any(s.build_context == comp.path for s in parsed)],
    ])
    obs = signals.detect(dependencies, texts)

    if stack is not None and stack.runtime not in ("static",) and not stack.manifests \
            and stack.runtime in ("node", "java", "go", "dotnet", "ruby", "php", "rust"):
        findings.append(Finding(code="no_dependency_manifest", severity=Severity.ERROR, path=comp.display_path,
                                message=f"No {stack.runtime} manifest found; dependencies cannot be installed."))
    if stack is not None and stack.needs_dependency_manifest:
        findings.append(Finding(code="no_dependency_manifest", severity=Severity.ERROR, path=comp.display_path,
                                message="Source imports third-party Python modules but no requirements.txt, "
                                        "pyproject.toml or Pipfile was found."))
    if stack is not None and stack.manifests and not stack.lockfiles and stack.runtime in ("node", "python"):
        findings.append(Finding(code="no_lockfile", severity=Severity.INFO, path=comp.display_path,
                                message="No lockfile: dependency versions are not pinned for reproducible builds."))

    entrypoint: Optional[Entrypoint] = stack.entrypoint if stack else None
    if dockerfile_info and (dockerfile_info.entrypoint or dockerfile_info.cmd):
        entrypoint = Entrypoint(kind="dockerfile", file=dockerfile_info.path,
                                command=dockerfile_info.entrypoint or dockerfile_info.cmd,
                                evidence="ENTRYPOINT/CMD of the Dockerfile")

    plan = containerization.build_plan(stack, dockerfile_info, comp.path, all_ports, primary, env_vars, external)
    if "port" in plan.missing:
        findings.append(Finding(code="port_unknown", severity=Severity.WARNING, path=comp.display_path,
                                message="No listening port detected; it must be provided to create the Service."
                                        + (" The application reads a PORT environment variable whose value "
                                           "is not set in the archive." if any(v.kind == "port" for v in env_vars)
                                           else "")))
    if "entrypoint" in plan.missing:
        findings.append(Finding(code="entrypoint_unknown", severity=Severity.WARNING, path=comp.display_path,
                                message="No entry point detected; the start command must be provided."))
    if stack is None and dockerfile_info is None:
        findings.append(Finding(code="stack_unrecognised", severity=Severity.ERROR, path=comp.display_path,
                                message="No supported language or Dockerfile found in this component."))
    elif stack is not None and dockerfile_info is None:
        findings.append(Finding(code="dockerfile_missing", severity=Severity.ERROR, path=comp.display_path,
                                message=f"{stack.language} application detected but no Dockerfile found. The "
                                        "platform does not generate Dockerfiles: provide one (upload it, send a "
                                        "new archive or give a GitHub link containing it)."))

    verdict = containerization.decide(stack, dockerfile_info, plan, findings)
    return ComponentAnalysis(
        name=comp.name, path=comp.display_path, verdict=verdict,
        primary_language=stack.language if stack else None,
        runtime=stack.runtime if stack else None,
        runtime_version=stack.version if stack else None,
        package_manager=stack.package_manager if stack else None,
        frameworks=stack.frameworks if stack else [], languages=shares,
        manifests=stack.manifests if stack else [], lockfiles=stack.lockfiles if stack else [],
        dependency_count=len(dependencies), dependencies=dependencies[:_MAX_DEPENDENCIES],
        entrypoint=entrypoint, ports=all_ports[:10], primary_port=primary,
        environment_variables=env_vars, external_services=external, dockerfile=dockerfile_info,
        observability=obs, containerization=plan, findings=findings, file_count=len(comp.files),
    )


def _structure(tree: SourceTree, compose_paths: list[str], k8s: list[str]) -> StructureInfo:
    top: dict[str, str] = {}
    for f in tree.files:
        head = f.path.split("/")[0]
        top[head] = "directory" if "/" in f.path else "file"
    for d in tree.ignored_dirs:
        if "/" not in d:
            top.setdefault(d, "directory")
    extensions = Counter(f.suffix or "(none)" for f in tree.files)
    names = {f.name.lower() for f in tree.files}
    return StructureInfo(
        file_count=len(tree.files), total_bytes=sum(f.size for f in tree.files),
        top_level=[TopLevelEntry(name=n, type=t) for n, t in sorted(top.items())[:60]],
        extensions=dict(extensions.most_common(15)), ignored_directories=tree.ignored_dirs[:30],
        has_readme=any(n.startswith("readme") for n in names),
        has_tests=any(is_test_path(f.path) for f in tree.files),
        ci_files=[c for c in _CI_PATHS if tree.exists(c) or any(f.path.startswith(c + "/") for f in tree.files)],
        compose_files=compose_paths, kubernetes_manifests=k8s[:20], truncated=tree.truncated,
    )


def _summary(verdict: Verdict, counts: AnalysisCounts, comps: list[ComponentAnalysis]) -> tuple[str, str]:
    if verdict is Verdict.UNSUPPORTED:
        return "not_supported", "Nothing recognisable: no Dockerfile and no supported language found."
    parts = [f"{n} {label}" for n, label in (
        (counts.ready, "ready (Dockerfile provided)"), (counts.dockerfile_required, "without Dockerfile"),
        (counts.needs_review, "need review"), (counts.unsupported, "unsupported")) if n]
    text = f"{counts.components} component(s): " + ", ".join(parts) + "."
    if verdict is Verdict.READY:
        return "use_existing_dockerfiles", text
    if verdict is Verdict.DOCKERFILE_REQUIRED:
        return "provide_dockerfile", text
    return "provide_missing_information", text


def analyze_source(
    root: Path, *, operation_id: str, app_name: str, limits: ScanLimits = ScanLimits()
) -> AnalysisReport:
    tree = SourceTree(root, limits)
    components, comps_truncated = discover_components(tree, app_name)

    compose_paths = [f.path for f in tree.files if f.name.lower() in compose.COMPOSE_NAMES]
    compose_files = {p: compose.parse_compose(tree, p) for p in compose_paths}
    k8s = compose.find_kubernetes_manifests(tree)

    analyses = [_analyze_component(tree, c, compose_files) for c in components]

    findings: list[Finding] = []
    unwanted = [d for d in tree.ignored_dirs if d.split("/")[-1].lower() in UNWANTED_IN_ARCHIVE]
    if unwanted:
        findings.append(Finding(
            code="bundled_dependencies", severity=Severity.WARNING, path=unwanted[0],
            message=f"The archive contains dependency/VCS directories ({', '.join(unwanted[:5])}); "
                    "they were not analysed and should be excluded from the archive."))
    if comps_truncated:
        findings.append(Finding(code="components_truncated", severity=Severity.WARNING,
                                message="More components than the analysis limit; the rest were ignored."))
    if tree.truncated:
        findings.append(Finding(code="scan_truncated", severity=Severity.WARNING,
                                message="Scan limits were reached; the report may be incomplete."))
    if tree.symlinks:
        findings.append(Finding(code="symlinks_ignored", severity=Severity.INFO, path=tree.symlinks[0],
                                message=f"{len(tree.symlinks)} symbolic link(s) were ignored."))
    if k8s:
        findings.append(Finding(code="kubernetes_manifests_present", severity=Severity.INFO, path=k8s[0],
                                message="The archive already contains Kubernetes manifests; they are reported "
                                        "but not applied."))
    findings += secrets.scan(tree)
    if not tree.files:
        findings.append(Finding(code="empty_source", severity=Severity.ERROR, message="No files to analyse."))
    elif not analyses:
        findings.append(Finding(code="no_component", severity=Severity.ERROR,
                                message="No Dockerfile, manifest or recognised source file found."))

    counts = AnalysisCounts(components=len(analyses))
    for a in analyses:
        setattr(counts, a.verdict.value, getattr(counts, a.verdict.value) + 1)
    verdict = min((a.verdict for a in analyses), key=VERDICT_RANK.get, default=Verdict.UNSUPPORTED)
    action, summary = _summary(verdict, counts, analyses)

    return AnalysisReport(
        analyzer_version=ANALYZER_VERSION, operation_id=operation_id, application_name=app_name,
        analyzed_at=datetime.now(timezone.utc), verdict=verdict, recommended_action=action,
        summary=summary, counts=counts, structure=_structure(tree, compose_paths, k8s),
        components=analyses,
        external_services=services.merge_services(a.external_services for a in analyses),
        findings=findings,
    )
