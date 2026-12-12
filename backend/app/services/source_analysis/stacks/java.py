"""Détection d'une application Java / Kotlin (Maven ou Gradle)."""
import re
from typing import Optional

from app.models.analysis import Entrypoint
from app.services.source_analysis.stacks.base import (
    Ctx, StackInfo, default_port_for, first_version, match_frameworks,
)

FRAMEWORKS = {
    "spring-boot-starter-web": "Spring Boot", "spring-boot-starter-webflux": "Spring Boot",
    "spring-boot-starter": "Spring Boot", "spring-boot": "Spring Boot",
    "spring-boot-starter-parent": "Spring Boot",
    "quarkus-resteasy": "Quarkus", "quarkus-rest": "Quarkus", "micronaut-http-server-netty": "Micronaut",
    "grpc-netty": "gRPC", "grpc-netty-shaded": "gRPC", "grpc-stub": "gRPC",
    "javalin": "Javalin", "vertx-core": "Vert.x", "ktor-server-core": "Ktor",
}
_MAIN_RE = re.compile(r"(?:public\s+)?static\s+void\s+main\s*\(|fun\s+main\s*\(")


def detect(ctx: Ctx) -> StackInfo:
    kotlin = any(p.endswith(".kt") for p in ctx.rel_files(source_only=True))
    info = StackInfo(runtime="java", language="Kotlin" if kotlin else "Java")
    deps: list[str] = []
    pom = ctx.read("pom.xml") if ctx.exists("pom.xml") else None
    gradle_name = next((g for g in ("build.gradle.kts", "build.gradle") if ctx.exists(g)), None)
    gradle = ctx.read(gradle_name) if gradle_name else None

    if pom is not None:
        info.manifests.append("pom.xml")
        info.package_manager = "maven"
        deps += re.findall(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", pom)
        parent = re.search(r"<parent>.*?<artifactId>\s*([^<\s]+)\s*</artifactId>", pom, re.DOTALL)
        if parent:
            deps.append(parent.group(1))
        version = re.search(r"<(?:java\.version|maven\.compiler\.(?:source|release)|release)>\s*([\d.]+)", pom)
        info.version = first_version(version.group(1)) if version else None
        info.build_commands = ["mvn -B -DskipTests package"]
    if gradle is not None:
        info.manifests.append(gradle_name)
        info.package_manager = info.package_manager or "gradle"
        deps += [m.group(1).split(":")[1] for m in re.finditer(
            r"""(?:implementation|api|compile|runtimeOnly)\s*\(?\s*['"]([\w.\-]+:[\w.\-]+)[:'"]""", gradle)]
        deps += [m.group(1) for m in re.finditer(r"""id\s*\(?\s*['"](org\.springframework\.boot)['"]""", gradle)]
        version = re.search(r"(?:sourceCompatibility|JavaVersion\.VERSION_|jvmTarget|languageVersion[^\n]*?of\()\D*(\d+(?:\.\d+)?)", gradle)
        info.version = info.version or (first_version(version.group(1)) if version else None)
        wrapper = "./gradlew" if ctx.exists("gradlew") else "gradle"
        info.build_commands = [f"{wrapper} --no-daemon installDist"]
    if ctx.exists("gradle.lockfile"):
        info.lockfiles.append("gradle.lockfile")

    info.dependencies = sorted({d.lower() for d in deps})
    info.frameworks = match_frameworks(info.dependencies, FRAMEWORKS)
    if "org.springframework.boot" in info.dependencies and "Spring Boot" not in info.frameworks:
        info.frameworks.append("Spring Boot")
    info.default_port = default_port_for(info.frameworks)

    main_class = None
    gradle_main = re.search(r"""mainClass(?:Name)?(?:\.set\()?\s*[=(]?\s*['"]([\w.]+)['"]""", gradle or "")
    if gradle_main:
        main_class = (gradle_main.group(1), "build.gradle mainClass")
    if main_class is None:
        for rel in ctx.rel_files(source_only=True):
            if rel.endswith((".java", ".kt")) and _MAIN_RE.search(ctx.read(rel) or ""):
                main_class = (rel, f"main() in {rel}")
                break
    if main_class:
        value, evidence = main_class
        info.entrypoint = Entrypoint(
            kind="main_class",
            file=value if value.endswith((".java", ".kt")) else None,
            command=None if value.endswith((".java", ".kt")) else value,
            evidence=evidence,
        )
        if "Spring Boot" in info.frameworks:
            info.start_command = "java -jar app.jar"
        elif gradle is not None:
            info.start_command = "build/install/*/bin/* (installDist)"
        else:
            info.start_command = "java -jar app.jar"
    return info
