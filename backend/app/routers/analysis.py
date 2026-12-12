"""Analyse automatique d'une application reçue (étape 3)."""
from fastapi import APIRouter, Depends, HTTPException
from starlette.concurrency import run_in_threadpool

from app.models.analysis import AnalysisReport
from app.routers.apps import OperationId, get_workspace
from app.services.intake.service import Workspace
from app.services.source_analysis import runner
from app.services.source_analysis.runner import AnalysisError

router = APIRouter(prefix="/api/apps", tags=["analysis"])


@router.post(
    "/{operation_id}/analyze",
    response_model=AnalysisReport,
    summary="Analyze a received application (no build, no deployment)",
)
async def analyze_application(operation_id: OperationId, workspace: Workspace = Depends(get_workspace)):
    try:
        return await run_in_threadpool(runner.run_analysis, workspace, operation_id)
    except AnalysisError as error:
        if error.status == 404:
            raise HTTPException(status_code=404, detail="Operation not found") from error
        raise HTTPException(
            status_code=error.status, detail={"code": error.code, "message": error.message}
        ) from error


@router.get("/{operation_id}/analysis", response_model=AnalysisReport)
async def get_analysis(operation_id: OperationId, workspace: Workspace = Depends(get_workspace)):
    if await run_in_threadpool(workspace.store.get, operation_id) is None:
        raise HTTPException(status_code=404, detail="Operation not found")
    report = await run_in_threadpool(runner.load_report, workspace, operation_id)
    if report is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "analysis_not_found", "message": "This application has not been analysed yet."},
        )
    return report
