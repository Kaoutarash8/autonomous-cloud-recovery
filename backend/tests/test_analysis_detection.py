"""Tests du moteur d'analyse sur de petites applications synthétiques."""
from pathlib import Path

import pytest

from app.models.analysis import Severity, Verdict
from app.services.source_analysis import analyze_source
from app.services.source_analysis.scanner import ScanLimits, SourceTree


def make_tree(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return root


def analyze(tmp_path, files, **kwargs):
    return analyze_source(make_tree(tmp_path / "src", files), operation_id="a" * 32, app_name="shop", **kwargs)


def codes(findings):
    return {f.code for f in findings}


FASTAPI_APP = {
    "requirements.txt": "fastapi==0.110\nuvicorn\nredis>=5\npsycopg2-binary\nprometheus-client\n",
    "main.py": 'import os\nfrom fastapi import FastAPI\napp = FastAPI()\nDB = os.environ["DATABASE_URL"]\n'
               'TOKEN = os.getenv("API_TOKEN")\n@app.get("/health")\ndef h(): ...\n',
    ".python-version": "3.11\n",
}


def test_python_fastapi_without_dockerfile_requires_one(tmp_path):
    report = analyze(tmp_path, FASTAPI_APP)
    comp = report.components[0]
    assert comp.primary_language == "Python" and comp.runtime_version == "3.11"
    assert comp.frameworks == ["FastAPI"]
    assert comp.entrypoint.command == "uvicorn main:app --host 0.0.0.0 --port $PORT"
    assert comp.primary_port == 8000 and comp.ports[0].source == "framework"
    # La plateforme ne génère pas de Dockerfile : elle l'exige.
    assert comp.containerization.strategy == "dockerfile_required"
    assert comp.containerization.missing == ["dockerfile"]
    assert "dockerfile_missing" in codes(comp.findings)
    assert comp.verdict is Verdict.DOCKERFILE_REQUIRED and report.recommended_action == "provide_dockerfile"


def test_python_services_env_and_observability(tmp_path):
    comp = analyze(tmp_path, FASTAPI_APP).components[0]
    assert {s.name for s in comp.external_services} == {"Redis", "PostgreSQL"}
    env = {v.name: v for v in comp.environment_variables}
    assert env["API_TOKEN"].sensitive and env["API_TOKEN"].kind == "secret"
    assert env["DATABASE_URL"].kind == "endpoint"
    assert comp.containerization.secrets_to_provide == ["API_TOKEN"]
    assert comp.containerization.services_to_provision == ["PostgreSQL", "Redis"]
    assert comp.observability.metrics == ["prometheus-client"]
    assert "/health" in comp.observability.health_endpoints


def test_existing_dockerfile_makes_component_ready(tmp_path):
    files = {**FASTAPI_APP, "Dockerfile": (
        "FROM python:3.11-slim AS base\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install -r requirements.txt\n"
        "COPY . .\nEXPOSE 8080\nUSER 1000\nCMD [\"uvicorn\", \"main:app\"]\n"), ".dockerignore": ".git\n"}
    report = analyze(tmp_path, files)
    comp = report.components[0]
    assert report.verdict is Verdict.READY and report.recommended_action == "use_existing_dockerfiles"
    assert comp.dockerfile.exposed_ports == [8080] and comp.primary_port == 8080
    assert comp.dockerfile.dockerignore_present and not comp.dockerfile.runs_as_root
    assert comp.containerization.strategy == "use_existing_dockerfile"
    assert not codes(comp.findings) & {"dockerfile_runs_as_root", "dockerfile_missing_source"}


def test_dockerfile_problems_are_reported(tmp_path):
    files = {
        "app.py": "print('x')\n",
        "Dockerfile": "FROM node:latest\nCOPY package.json ./\nCOPY missing_dir/ /x\nEXPOSE 3000\n",
    }
    comp = analyze(tmp_path, files).components[0]
    assert {"dockerfile_unpinned_base_image", "dockerfile_runs_as_root", "dockerfile_missing_source",
            "dockerfile_no_start_command", "dockerfile_runtime_mismatch"} <= codes(comp.findings)
    assert comp.verdict is Verdict.NEEDS_REVIEW  # la source manquante fait échouer le build


def test_dockerfile_context_can_be_repository_root(tmp_path):
    files = {
        "shared/lib.py": "x = 1\n",
        "svc/Dockerfile": "FROM python:3.12-slim\nCOPY shared/ /shared\nEXPOSE 80\nCMD [\"python\"]\nUSER app\n",
        "svc/main.py": "print(1)\n",
    }
    comp = next(c for c in analyze(tmp_path, files).components if c.path == "svc")
    assert "dockerfile_context_is_repository_root" in codes(comp.findings)
    assert "dockerfile_missing_source" not in codes(comp.findings)


def test_dockerfile_continuations_and_multistage(tmp_path):
    files = {
        "main.go": "package main\nfunc main() {}\n", "go.mod": "module x\n\ngo 1.22\n",
        "Dockerfile": "FROM golang:1.22 AS build\nRUN go build \\\n  -o /out .\n"
                      "FROM gcr.io/distroless/static:nonroot\nCOPY --from=build /out /out\nUSER nonroot\n"
                      "EXPOSE 9000/tcp\nENTRYPOINT [\"/out\"]\n",
    }
    info = analyze(tmp_path, files).components[0].dockerfile
    assert info.stages == 2 and info.exposed_ports == [9000] and info.user == "nonroot"
    assert info.base_images == ["golang:1.22", "gcr.io/distroless/static:nonroot"]


def test_node_project(tmp_path):
    files = {
        "package.json": '{"name":"a","engines":{"node":">=20"},"scripts":{"start":"node server.js","build":"tsc"},'
                        '"dependencies":{"express":"4","ioredis":"5","prom-client":"15"}}',
        "package-lock.json": "{}",
        "server.js": "const port = process.env.PORT || 3000;\napp.listen(port);\nconst k = process.env.SESSION_SECRET;\n",
    }
    comp = analyze(tmp_path, files).components[0]
    assert comp.verdict is Verdict.DOCKERFILE_REQUIRED
    assert (comp.runtime, comp.runtime_version, comp.package_manager) == ("node", "20", "npm")
    assert comp.frameworks == ["Express"] and comp.primary_port == 3000
    assert comp.entrypoint.command == "npm start"
    assert [s.name for s in comp.external_services] == ["Redis"]
    env = {v.name: v.kind for v in comp.environment_variables}
    assert env["SESSION_SECRET"] == "secret" and env["PORT"] == "port"


def test_java_spring_boot_maven(tmp_path):
    files = {
        "pom.xml": "<project><parent><artifactId>spring-boot-starter-parent</artifactId></parent>"
                   "<properties><java.version>17</java.version></properties><dependencies><dependency>"
                   "<artifactId>spring-boot-starter-web</artifactId></dependency><dependency>"
                   "<artifactId>postgresql</artifactId></dependency></dependencies></project>",
        "src/main/java/com/x/App.java": "@SpringBootApplication\npublic class App { public static void main(String[] a){} }\n",
        "src/main/resources/application.properties": "server.port=9090\nspring.datasource.password=${DB_PASSWORD}\n",
    }
    comp = analyze(tmp_path, files).components[0]
    assert comp.frameworks == ["Spring Boot"] and comp.runtime_version == "17"
    assert comp.primary_port == 9090 and comp.ports[0].confidence == "high"
    assert comp.entrypoint.kind == "main_class" and comp.verdict is Verdict.DOCKERFILE_REQUIRED
    assert "PostgreSQL" in {s.name for s in comp.external_services}
    assert "DB_PASSWORD" in {v.name for v in comp.environment_variables}


def test_go_and_dotnet_and_static(tmp_path):
    go = analyze(tmp_path / "go", {"go.mod": "module x\ngo 1.23\nrequire github.com/gin-gonic/gin v1.9.1\n",
                                   "main.go": 'package main\nfunc main(){ http.ListenAndServe(":8081", nil) }\n'})
    assert go.components[0].frameworks == ["Gin"] and go.components[0].primary_port == 8081
    assert go.components[0].verdict is Verdict.DOCKERFILE_REQUIRED

    net = analyze(tmp_path / "net", {"app.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>'
                                     '<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
                                     "Program.cs": "var b = WebApplication.CreateBuilder(args);"})
    assert net.components[0].runtime_version == "8.0" and net.components[0].primary_port == 8080

    static = analyze(tmp_path / "static", {"index.html": "<html></html>", "style.css": "a{}"})
    assert static.components[0].runtime == "static" and static.verdict is Verdict.DOCKERFILE_REQUIRED


def test_any_language_without_dockerfile_requires_one(tmp_path):
    report = analyze(tmp_path, {"Gemfile": "gem 'rails'\n", "config.ru": "run App\n", "app.rb": "puts 1\n"})
    assert report.verdict is Verdict.DOCKERFILE_REQUIRED and report.recommended_action == "provide_dockerfile"
    assert "dockerfile_missing" in codes(report.components[0].findings)
    assert report.components[0].frameworks == ["Rails"]


def test_ruby_with_dockerfile_is_accepted(tmp_path):
    report = analyze(tmp_path, {"Gemfile": "gem 'rails'\n", "Dockerfile": "FROM ruby:3.3\nEXPOSE 3000\nUSER app\nCMD [\"rails\"]\n"})
    assert report.verdict is Verdict.READY


def test_not_an_application(tmp_path):
    report = analyze(tmp_path, {"README.md": "# hello\n", "notes.txt": "x"})
    assert report.verdict is Verdict.UNSUPPORTED and report.components == []
    assert "no_component" in codes(report.findings)


def test_python_script_importing_third_party_without_manifest(tmp_path):
    report = analyze(tmp_path, {"app.py": "import requests\nprint(1)\n"})
    comp = report.components[0]
    assert comp.verdict is Verdict.DOCKERFILE_REQUIRED and "no_dependency_manifest" in codes(comp.findings)
    ok = analyze(tmp_path / "ok", {"app.py": "import os, json\nprint(1)\n"}).components[0]
    assert "no_dependency_manifest" not in codes(ok.findings)


def test_monorepo_gives_one_component_per_service(tmp_path):
    files = {
        "docker-compose.yml": "services:\n  api:\n    build: ./api\n    ports: ['8000:8000']\n"
                              "  cache:\n    image: redis:7\n",
        "api/requirements.txt": "flask\n", "api/app.py": "from flask import Flask\napp = Flask(__name__)\n",
        "web/package.json": '{"scripts":{"start":"node i.js"},"dependencies":{"express":"4"}}', "web/i.js": "x",
        "api/tests/requirements.txt": "pytest\n", "docs/package.json": "{}",
    }
    report = analyze(tmp_path, files)
    assert [c.path for c in report.components] == ["api", "web"]  # tests/ et docs/ ne sont pas des composants
    api = report.components[0]
    assert api.primary_port == 8000 and api.ports[0].source == "docker-compose.yml"
    assert "Redis" in {s.name for s in report.external_services}
    assert report.counts.components == 2 and report.structure.compose_files == ["docker-compose.yml"]


def test_ports_ignore_database_client_ports(tmp_path):
    files = {"package.json": '{"scripts":{"start":"node a.js"}}',
             "a.js": "const redisPort = 6379;\nconst port = 4000;\n"}
    comp = analyze(tmp_path, files).components[0]
    assert [p.port for p in comp.ports] == [4000]


def test_secrets_are_flagged_but_never_exposed(tmp_path):
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    files = {"app.py": f'KEY = "{secret}"\n', ".env": "API_TOKEN=supersecretvalue\nPORT=8080\n",
             "certs/server.key": "-----BEGIN RSA PRIVATE KEY-----\nabc\n", ".env.example": "API_TOKEN=\n"}
    report = analyze(tmp_path, files)
    kinds = {(f.code, f.path) for f in report.findings}
    assert ("possible_secret", "app.py") in kinds and ("possible_secret", "certs/server.key") in kinds
    assert ("secret_in_env_file", ".env") in kinds and ("secret_in_env_file", ".env.example") not in kinds
    dumped = report.model_dump_json()
    assert secret not in dumped and "supersecretvalue" not in dumped


def test_bundled_dependency_directories_are_not_analysed(tmp_path):
    files = {"package.json": '{"scripts":{"start":"node a.js"}}', "a.js": "x",
             "node_modules/evil/index.js": "process.env.SHOULD_NOT_APPEAR", ".git/config": "x"}
    report = analyze(tmp_path, files)
    assert "bundled_dependencies" in codes(report.findings)
    assert "SHOULD_NOT_APPEAR" not in report.model_dump_json()
    assert report.structure.file_count == 2


# --- sécurité du scanner ---------------------------------------------------

def test_symlinks_are_never_followed(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP SECRET")
    root = tmp_path / "src"
    root.mkdir()
    (root / "a.py").write_text("print(1)\n")
    try:
        (root / "link.txt").symlink_to(outside)
        (root / "linkdir").symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this platform")
    tree = SourceTree(root)
    assert [f.path for f in tree.files] == ["a.py"] and sorted(tree.symlinks) == ["link.txt", "linkdir"]
    assert tree.read_text("link.txt") is None


def test_reads_are_bounded(tmp_path):
    root = make_tree(tmp_path / "src", {"big.py": "a" * 5000, "small.py": "b" * 10, "bin.dat": b"\x00\x01" * 10})
    tree = SourceTree(root, ScanLimits(max_file_bytes=1000, max_read_bytes=15))
    assert tree.read_text("big.py") is None          # trop gros
    assert tree.read_text("bin.dat") is None         # binaire
    assert tree.read_text("small.py") == "b" * 10


def test_total_read_budget_and_file_cap(tmp_path):
    root = make_tree(tmp_path / "src", {f"f{i}.py": "x" * 10 for i in range(10)})
    tree = SourceTree(root, ScanLimits(max_files=4, max_read_bytes=20))
    assert len(tree.files) == 4 and tree.truncated
    assert tree.read_text("f0.py") and tree.read_text("f1.py") and tree.read_text("f2.py") is None


def test_depth_limit(tmp_path):
    root = make_tree(tmp_path / "src", {"a/b/c/d/e.py": "x", "top.py": "y"})
    tree = SourceTree(root, ScanLimits(max_depth=2))
    assert [f.path for f in tree.files] == ["top.py"] and tree.truncated


def test_hostile_yaml_is_not_expanded(tmp_path):
    bomb = "a: &a [x,x,x,x,x]\n" + "".join(f"b{i}: &b{i} [*a,*a,*a]\n" for i in range(30)) + \
           "services:\n  s: {image: redis}\n"
    report = analyze(tmp_path, {"docker-compose.yml": bomb, "app.py": "print(1)\n"})
    assert report.structure.compose_files == ["docker-compose.yml"]  # signalé mais non évalué


def test_malformed_files_do_not_crash_the_analysis(tmp_path):
    files = {"package.json": "{not json", "requirements.txt": "\x00\x00", "pyproject.toml": "[[[",
             "pom.xml": "<<<", "go.mod": "", "Dockerfile": "", "docker-compose.yml": ": : :"}
    report = analyze(tmp_path, files)
    assert report.components and all(c.verdict in set(Verdict) for c in report.components)


def test_report_is_deterministic_json_roundtrip(tmp_path):
    from app.models.analysis import AnalysisReport
    report = analyze(tmp_path, FASTAPI_APP)
    assert AnalysisReport.model_validate_json(report.model_dump_json()) == report


def test_windows_line_endings_and_bom(tmp_path):
    """Les archives créées sous Windows (CRLF, BOM UTF-8) sont analysées comme les autres."""
    crlf = lambda text: text.replace("\n", "\r\n")  # noqa: E731
    files = {
        "Dockerfile": "﻿" + crlf("FROM python:3.12-slim\nENV PORT=7000\nRUN pip install \\\n  flask\nEXPOSE 7000\nUSER app\nCMD [\"python\", \"app.py\"]\n"),
        "requirements.txt": crlf("flask==3.0\nredis\n"),
        "app.py": crlf("import os\nPORT = 7000\nos.getenv('API_KEY')\n"),
        ".env": crlf("PORT=7000\nDB_URL=x\n"),
    }
    comp = analyze(tmp_path, files).components[0]
    assert comp.dockerfile.exposed_ports == [7000] and comp.dockerfile.user == "app"
    assert comp.primary_port == 7000 and comp.verdict is Verdict.READY
    assert {"redis", "flask"} <= set(comp.dependencies)
    assert {"API_KEY", "DB_URL", "PORT"} <= {v.name for v in comp.environment_variables}
