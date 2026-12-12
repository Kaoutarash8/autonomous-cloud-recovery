"""Réception d'une application : validation, extraction et enregistrement."""
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.models.operations import Operation
from app.services.intake.archive import Limits, extract_zip, remove_tree
from app.store.operations import OperationStore
from app.validation import validate_namespace

OPERATION_ID_PATTERN = r"^[0-9a-f]{32}$"
_OPERATION_ID_RE = re.compile(OPERATION_ID_PATTERN)


@dataclass(frozen=True)
class Workspace:
    """Emplacements et limites de la plateforme (un seul endroit à configurer)."""
    data_dir: Path
    max_upload_bytes: int
    limits: Limits
    store: OperationStore

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def operations_dir(self) -> Path:
        return self.data_dir / "operations"

    def source_dir(self, op_id: str) -> Path:
        if not _OPERATION_ID_RE.fullmatch(op_id):
            raise ValueError(f"Invalid operation id: {op_id!r}")
        return self.operations_dir / op_id / "source"


def build_workspace(settings) -> Workspace:
    data_dir = Path(settings.data_dir).resolve()
    return Workspace(
        data_dir=data_dir,
        max_upload_bytes=settings.max_upload_bytes,
        limits=Limits(
            max_files=settings.max_archive_files,
            max_total_bytes=settings.max_extracted_bytes,
        ),
        store=OperationStore(data_dir / "platform.db"),
    )


def derive_app_name(filename: str | None) -> str:
    """Nom d'application (label DNS-1123) déduit du nom du fichier."""
    stem = Path((filename or "").replace("\\", "/")).stem.lower()
    name = re.sub(r"[^a-z0-9]+", "-", stem).strip("-")[:63].strip("-")
    return name or "app"


def resolve_app_name(provided: str | None, filename: str | None) -> str:
    """Nom explicite validé, sinon nom déduit. Lève ``ValueError`` si invalide."""
    if provided is not None and provided.strip():
        return validate_namespace(provided.strip())
    return derive_app_name(filename)


def new_upload_path(workspace: Workspace) -> Path:
    workspace.tmp_dir.mkdir(parents=True, exist_ok=True)
    return workspace.tmp_dir / f"{uuid.uuid4().hex}.zip"


def register_archive(
    workspace: Workspace,
    archive_path: Path,
    *,
    name: str,
    original_filename: str | None,
    size_bytes: int,
    sha256: str,
    source_type: str = "zip",
    extra_source: dict | None = None,
) -> Operation:
    """Extrait l'archive puis crée l'opération. Rien n'est conservé si refusée."""
    op_id = uuid.uuid4().hex
    dest = workspace.source_dir(op_id)

    try:
        result = extract_zip(archive_path, dest, workspace.limits)
    except Exception:
        remove_tree(dest.parent)
        raise

    try:
        return workspace.store.create(
            op_id=op_id,
            name=name,
            source_type=source_type,
            source={
                **(extra_source or {}),
                "original_filename": original_filename,
                "archive_bytes": size_bytes,
                "sha256": sha256,
                "file_count": result.file_count,
                "extracted_bytes": result.total_bytes,
                "stripped_prefix": result.stripped_prefix,
            },
            message=f"Archive received and extracted ({result.file_count} files).",
        )
    except Exception:
        remove_tree(dest.parent)
        raise


def provide_dockerfile(workspace: Workspace, op_id: str, content: str, directory: str = ".") -> Path:
    """Écrit un Dockerfile fourni par l'utilisateur dans les sources (``directory`` relatif).

    Lève ``ValueError`` si le dossier sort des sources ou n'existe pas.
    """
    root = workspace.source_dir(op_id).resolve()
    rel = directory.replace("\\", "/").strip().strip("/")
    target_dir = (root / rel).resolve() if rel not in ("", ".") else root
    if not target_dir.is_relative_to(root) or not target_dir.is_dir():
        raise ValueError("directory must be an existing folder inside the application")
    target = target_dir / "Dockerfile"
    if target.is_symlink():
        raise ValueError("Dockerfile target is a symbolic link")
    target.write_text(content, encoding="utf-8")
    return target


def list_source_files(workspace: Workspace, op_id: str, limit: int = 1000) -> dict:
    root = workspace.source_dir(op_id)
    if not root.is_dir():
        return {"files": [], "truncated": False}
    files = []
    truncated = False
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if len(files) >= limit:
            truncated = True
            break
        files.append({
            "path": path.relative_to(root).as_posix(),
            "size_bytes": path.stat().st_size,
        })
    return {"files": files, "truncated": truncated}


def delete_operation(workspace: Workspace, op_id: str) -> bool:
    workspace.source_dir(op_id)  # valide l'identifiant
    existed = workspace.store.delete(op_id)
    remove_tree(workspace.operations_dir / op_id)
    return existed
