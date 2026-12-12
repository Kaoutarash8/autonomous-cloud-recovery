"""Réception et suivi des applications non déployées (scénario B, étape 2)."""
import hashlib
from typing import Annotated, Optional

from pydantic import BaseModel, Field, SecretStr
from fastapi import APIRouter, Depends, File, Form, HTTPException, Path, Query, UploadFile
from starlette.concurrency import run_in_threadpool

from app.config import settings
from app.models.operations import Operation, OperationDetail
from app.models.operations import Stage
from app.services.intake import github, service
from app.services.intake.archive import ArchiveError
from app.services.intake.service import OPERATION_ID_PATTERN, Workspace
from app.services.intake import pipeline

router = APIRouter(prefix="/api/apps", tags=["applications"])

_CHUNK = 1024 * 1024
_STATUS_BY_CODE = {"too_large": 413, "too_many_files": 413}

OperationId = Annotated[
    str,
    Path(pattern=OPERATION_ID_PATTERN, description="Operation identifier (32 hex characters)"),
]

_workspace: Optional[Workspace] = None


def get_workspace() -> Workspace:
    """Espace de travail créé à la première utilisation (surchargeable en test)."""
    global _workspace
    if _workspace is None:
        _workspace = service.build_workspace(settings)
    return _workspace


async def _save_upload(upload: UploadFile, workspace: Workspace):
    """Copie l'upload sur disque en bloquant au-delà de la taille maximale."""
    path = service.new_upload_path(workspace)
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "wb") as out:
            while chunk := await upload.read(_CHUNK):
                size += len(chunk)
                if size > workspace.max_upload_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail={
                            "code": "upload_too_large",
                            "message": "Upload exceeds the limit of "
                                       f"{workspace.max_upload_bytes // (1024 * 1024)} MiB.",
                        },
                    )
                digest.update(chunk)
                out.write(chunk)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path, size, digest.hexdigest()


@router.post("/upload", response_model=Operation, status_code=201)
async def upload_application(
    file: Annotated[UploadFile, File(description="Application archive (.zip)")],
    name: Annotated[Optional[str], Form(description="Application name (DNS-1123)")] = None,
    workspace: Workspace = Depends(get_workspace),
):
    try:
        app_name = service.resolve_app_name(name, file.filename)
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_name",
                "message": "Application name must use lowercase letters, digits and "
                           "hyphens (max 63 characters).",
            },
        ) from None

    path, size, sha256 = await _save_upload(file, workspace)
    try:
        return await run_in_threadpool(
            service.register_archive,
            workspace, path,
            name=app_name,
            original_filename=file.filename,
            size_bytes=size,
            sha256=sha256,
        )
    except ArchiveError as error:
        raise HTTPException(
            status_code=_STATUS_BY_CODE.get(error.code, 422),
            detail={"code": error.code, "message": error.message},
        ) from error
    finally:
        path.unlink(missing_ok=True)


class GithubImport(BaseModel):
    url: str = Field(description="https://github.com/<owner>/<repository>")
    ref: Optional[str] = Field(None, description="Branch, tag or commit (default branch if omitted)")
    name: Optional[str] = Field(None, description="Application name (DNS-1123)")
    token: Optional[SecretStr] = Field(
        None, description="GitHub access token (read access), only for a private repository. "
                          "Used for this download only, never stored.")


def _github_transport():
    """Surchargeable en test pour ne pas appeler GitHub."""
    return None


@router.post("/github", response_model=Operation, status_code=201)
async def import_from_github(
    body: GithubImport,
    workspace: Workspace = Depends(get_workspace),
):
    """Importe un dépôt GitHub public, ou privé avec un jeton : même pipeline qu'un zip."""
    try:
        repo = github.parse_repo_url(body.url, body.ref)
        app_name = service.resolve_app_name(body.name, repo.repo)
    except github.GithubError as error:
        raise HTTPException(status_code=error.status,
                            detail={"code": error.code, "message": error.message}) from error
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_name",
                    "message": "Application name must use lowercase letters, digits and "
                               "hyphens (max 63 characters)."},
        ) from None

    path = service.new_upload_path(workspace)
    try:
        size, sha256 = await run_in_threadpool(
            lambda: github.download_archive(
                repo, path, max_bytes=workspace.max_upload_bytes, transport=_github_transport(),
                token=body.token.get_secret_value() if body.token else None))
        return await run_in_threadpool(
            service.register_archive, workspace, path,
            name=app_name, original_filename=f"{repo.owner}-{repo.repo}.zip",
            size_bytes=size, sha256=sha256, source_type="github",
            extra_source={"repository": repo.url, "ref": repo.ref},
        )
    except github.GithubError as error:
        raise HTTPException(status_code=error.status,
                            detail={"code": error.code, "message": error.message}) from error
    except ArchiveError as error:
        raise HTTPException(status_code=_STATUS_BY_CODE.get(error.code, 422),
                            detail={"code": error.code, "message": error.message}) from error
    finally:
        path.unlink(missing_ok=True)


class DockerfileUpload(BaseModel):
    content: str = Field(min_length=1, max_length=100_000, description="Dockerfile content")
    directory: str = Field(".", description="Folder of the component, relative to the application root")


@router.post("/{operation_id}/dockerfile", response_model=OperationDetail)
async def provide_dockerfile(
    operation_id: OperationId,
    body: DockerfileUpload,
    workspace: Workspace = Depends(get_workspace),
):
    """Ajoute le Dockerfile demandé à l'utilisateur ; l'application repasse à « received »."""
    if await run_in_threadpool(workspace.store.get, operation_id) is None:
        raise HTTPException(status_code=404, detail="Operation not found")
    allowed = (Stage.RECEIVED, Stage.ANALYZED, Stage.AWAITING_INPUT, Stage.FAILED)
    if not await run_in_threadpool(
        workspace.store.claim, operation_id, allowed, Stage.RECEIVED,
        "Dockerfile provided by the user; analysis must be run again.",
    ):
        raise HTTPException(status_code=409, detail={
            "code": "invalid_state", "message": "The application is being processed; try again later."})
    try:
        await run_in_threadpool(service.provide_dockerfile, workspace, operation_id,
                                body.content, body.directory)
    except ValueError as error:
        raise HTTPException(status_code=422, detail={"code": "invalid_directory", "message": str(error)}) from error
    return await run_in_threadpool(workspace.store.get, operation_id)


@router.get("", response_model=list[Operation])
async def list_applications(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    workspace: Workspace = Depends(get_workspace),
):
    return await run_in_threadpool(workspace.store.list, limit)


@router.get("/{operation_id}", response_model=OperationDetail)
async def get_application(
    operation_id: OperationId,
    workspace: Workspace = Depends(get_workspace),
):
    operation = await run_in_threadpool(workspace.store.get, operation_id)
    if operation is None:
        raise HTTPException(status_code=404, detail="Operation not found")
    return operation


@router.get("/{operation_id}/files")
async def list_application_files(
    operation_id: OperationId,
    workspace: Workspace = Depends(get_workspace),
):
    if await run_in_threadpool(workspace.store.get, operation_id) is None:
        raise HTTPException(status_code=404, detail="Operation not found")
    return await run_in_threadpool(service.list_source_files, workspace, operation_id)


@router.delete("/{operation_id}", status_code=204)
async def delete_application(
    operation_id: OperationId,
    workspace: Workspace = Depends(get_workspace),
):
    if not await run_in_threadpool(service.delete_operation, workspace, operation_id):
        raise HTTPException(status_code=404, detail="Operation not found")


class BuildRequest(BaseModel):
    directory: str = Field(".", description="Docker build context relative to application source")


class DeployRequest(BaseModel):
    namespace: str = Field("default", description="Existing Kubernetes namespace")
    port: int = Field(8080, ge=1, le=65535)
    replicas: int = Field(1, ge=1, le=10)


def _pipeline_http(error: pipeline.PipelineError):
    raise HTTPException(status_code=error.status, detail={"code": error.code, "message": error.message})


@router.post("/{operation_id}/build")
async def build_application_image(operation_id: OperationId, body: BuildRequest,
                                  workspace: Workspace = Depends(get_workspace)):
    """Construit l'image via Docker CLI; image tag et logs sont persistés."""
    try:
        return await run_in_threadpool(pipeline.build_image, workspace, operation_id, body.directory)
    except pipeline.PipelineError as error:
        _pipeline_http(error)


@router.post("/{operation_id}/deploy")
async def deploy_application(operation_id: OperationId, body: DeployRequest,
                             workspace: Workspace = Depends(get_workspace)):
    """Crée/actualise Deployment et Service dans un namespace existant."""
    try:
        return await run_in_threadpool(pipeline.deploy_image, workspace, operation_id,
                                       body.namespace, body.port, body.replicas)
    except pipeline.PipelineError as error:
        _pipeline_http(error)


@router.post("/{operation_id}/build-deploy")
async def build_and_deploy_application(operation_id: OperationId, body: DeployRequest,
                                       workspace: Workspace = Depends(get_workspace)):
    """Pipeline combiné: build Docker puis ressources Kubernetes."""
    try:
        built = await run_in_threadpool(pipeline.build_image, workspace, operation_id, ".")
        deployed = await run_in_threadpool(pipeline.deploy_image, workspace, operation_id,
                                           body.namespace, body.port, body.replicas)
        return {"build": built, "deployment": deployed}
    except pipeline.PipelineError as error:
        _pipeline_http(error)
