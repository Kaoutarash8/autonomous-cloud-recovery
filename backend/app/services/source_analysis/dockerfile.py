"""Analyse statique d'un Dockerfile (jamais exécuté, jamais construit)."""
import re
from dataclasses import dataclass, field
from typing import Optional

from app.models.analysis import DockerfileInfo, Finding, Severity
from app.services.source_analysis.scanner import SourceTree
from app.services.technology_detector import analyze_image

_RUNTIME_BY_TECHNOLOGY = {
    "Python": "python", "Node.js": "node", "Java": "java", "Go": "go",
    ".NET": "dotnet", "Ruby": "ruby", "PHP": "php", "Nginx": "static",
}
_VAR = re.compile(r"\$\{?\w+")


@dataclass
class Instruction:
    command: str
    args: str
    line: int


@dataclass
class Stage:
    base: str
    alias: Optional[str]
    instructions: list[Instruction] = field(default_factory=list)


def parse_instructions(text: str) -> list[Instruction]:
    """Instructions du Dockerfile : continuations ``\\`` jointes, commentaires retirés."""
    lines = text.lstrip("﻿").splitlines()
    escape = "\\"
    for line in lines:
        match = re.match(r"\s*#\s*escape\s*=\s*(\S)\s*$", line, re.IGNORECASE)
        if match:
            escape = match.group(1)
        if not line.strip().startswith("#"):
            break

    result: list[Instruction] = []
    buffer, start = "", 0
    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("#") or (not stripped and not buffer):
            continue
        if not buffer:
            start = number
        if stripped.endswith(escape):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        parts = buffer.split(None, 1)
        if parts:
            result.append(Instruction(parts[0].upper(), parts[1] if len(parts) > 1 else "", start))
        buffer = ""
    if buffer.strip():
        parts = buffer.split(None, 1)
        result.append(Instruction(parts[0].upper(), parts[1] if len(parts) > 1 else "", start))
    return result


def split_stages(instructions: list[Instruction]) -> list[Stage]:
    stages: list[Stage] = []
    for ins in instructions:
        if ins.command == "FROM":
            tokens = [t for t in ins.args.split() if not t.startswith("--")]
            alias = tokens[2] if len(tokens) >= 3 and tokens[1].lower() == "as" else None
            stages.append(Stage(base=tokens[0] if tokens else "", alias=alias))
        elif stages:
            stages[-1].instructions.append(ins)
    return stages


def _final(stage: Stage, command: str) -> list[Instruction]:
    return [i for i in stage.instructions if i.command == command]


def _is_pinned(image: str, aliases: set[str]) -> bool:
    if not image or image.lower() == "scratch" or image in aliases or _VAR.search(image):
        return True
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    return ":" in last and last.split(":", 1)[1].lower() != "latest"


def _exposed(stage: Stage) -> list[int]:
    ports: list[int] = []
    for ins in _final(stage, "EXPOSE"):
        for token in ins.args.split():
            match = re.fullmatch(r"(\d{1,5})(?:/(?:tcp|udp))?", token, re.IGNORECASE)
            if match and 1 <= int(match.group(1)) <= 65535 and int(match.group(1)) not in ports:
                ports.append(int(match.group(1)))
    return ports


def find_dockerfiles(tree: SourceTree, comp_path: str, rel_files: list[str]) -> tuple[Optional[str], list[str]]:
    """(Dockerfile principal, autres Dockerfile) à la racine du composant."""
    top = [p for p in rel_files if "/" not in p and (p == "Dockerfile" or p.lower().startswith("dockerfile.")
                                                    or p.lower().endswith(".dockerfile"))]
    main = "Dockerfile" if "Dockerfile" in top else (sorted(top)[0] if top else None)
    return main, sorted(p for p in top if p != main)


def analyze(
    tree: SourceTree, comp_path: str, name: str, others: list[str], detected_runtime: Optional[str]
) -> tuple[DockerfileInfo, list[Finding]]:
    full = f"{comp_path}/{name}" if comp_path else name
    findings: list[Finding] = []
    text = tree.read_text(full)
    dockerignore = tree.exists(f"{comp_path}/.dockerignore" if comp_path else ".dockerignore")
    empty = DockerfileInfo(path=full, stages=0, base_images=[], exposed_ports=[], runs_as_root=True,
                           healthcheck=False, dockerignore_present=dockerignore, other_dockerfiles=others)
    if text is None:
        findings.append(Finding(code="dockerfile_unreadable", severity=Severity.ERROR, path=full,
                                message="Dockerfile is too large or not readable text."))
        return empty, findings

    stages = split_stages(parse_instructions(text))
    if not stages:
        findings.append(Finding(code="dockerfile_no_from", severity=Severity.ERROR, path=full,
                                message="No valid FROM instruction found in the Dockerfile."))
        return empty, findings

    aliases = {s.alias.lower() for s in stages if s.alias}
    aliases |= {str(i) for i in range(len(stages))}
    final = stages[-1]
    bases = [s.base for s in stages if s.base and s.base.lower() not in aliases]

    for image in bases:
        if not _is_pinned(image, aliases):
            findings.append(Finding(
                code="dockerfile_unpinned_base_image", severity=Severity.WARNING, path=full,
                message=f"Base image '{image}' has no version tag or uses 'latest'; builds are not reproducible."))

    users = _final(final, "USER")
    user = users[-1].args.split()[0] if users else None
    runs_as_root = user is None or user.split(":")[0].lower() in ("root", "0")
    if runs_as_root:
        findings.append(Finding(
            code="dockerfile_runs_as_root", severity=Severity.WARNING, path=full,
            message="No non-root USER in the final stage; the container runs as root unless the base image sets one."))

    cmds, entries = _final(final, "CMD"), _final(final, "ENTRYPOINT")
    if not cmds and not entries:
        findings.append(Finding(
            code="dockerfile_no_start_command", severity=Severity.WARNING, path=full,
            message="No CMD or ENTRYPOINT in the final stage; the base image's default command will be used."))

    health = [h for h in _final(final, "HEALTHCHECK") if h.args.strip().upper() != "NONE"]

    # Les fichiers copiés doivent exister dans le contexte de build (dossier du Dockerfile).
    for stage in stages:
        for ins in stage.instructions:
            if ins.command not in ("COPY", "ADD") or "--from=" in ins.args:
                continue
            tokens = [t for t in ins.args.split() if not t.startswith("--")]
            if tokens and tokens[0].startswith("["):
                tokens = re.findall(r'"([^"]+)"', ins.args)
            for source in tokens[:-1]:
                if any(c in source for c in "*?[$") or source.startswith(("http://", "https://", "<<")):
                    continue
                relative = source
                while relative.startswith("./"):
                    relative = relative[2:]
                relative = relative.lstrip("/") or "."
                candidate = f"{comp_path}/{relative}" if comp_path else relative
                candidate = candidate.rstrip("/")
                if relative == "." or tree.exists(candidate) or tree.dir_exists(candidate):
                    continue
                if tree.exists(relative) or tree.dir_exists(relative):
                    findings.append(Finding(
                        code="dockerfile_context_is_repository_root", severity=Severity.INFO, path=full,
                        message=f"'{source}' exists only from the repository root: the Dockerfile must be "
                                "built with the repository root as context."))
                else:
                    findings.append(Finding(
                        code="dockerfile_missing_source", severity=Severity.ERROR, path=full,
                        message=f"Line {ins.line}: {ins.command} source '{source}' is not in the archive; "
                                "the build would fail."))

    if detected_runtime:
        runtimes = {
            _RUNTIME_BY_TECHNOLOGY.get(analyze_image(image, "x")["technology"])
            for image in bases
        } - {None}
        if runtimes and detected_runtime not in runtimes and detected_runtime != "static":
            findings.append(Finding(
                code="dockerfile_runtime_mismatch", severity=Severity.WARNING, path=full,
                message=f"Base images suggest {sorted(runtimes)} but the source code looks like "
                        f"'{detected_runtime}'."))

    def raw(items: list[Instruction]) -> Optional[str]:
        return items[-1].args[:200] if items else None

    info = DockerfileInfo(
        path=full, stages=len(stages), base_images=bases, exposed_ports=_exposed(final),
        user=user, runs_as_root=runs_as_root, entrypoint=raw(entries), cmd=raw(cmds),
        healthcheck=bool(health), dockerignore_present=dockerignore, other_dockerfiles=others,
    )
    return info, findings


def runtime_from_bases(bases: list[str]) -> Optional[str]:
    """Runtime déduit des images de base (secours si le code n'est pas reconnu)."""
    for image in bases:
        runtime = _RUNTIME_BY_TECHNOLOGY.get(analyze_image(image, "x")["technology"])
        if runtime:
            return runtime
    return None
