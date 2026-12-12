"""Exécution d'une analyse pour une opération : statut, rapport, persistance."""
import logging
from datetime import timedelta
from typing import Optional

from app.models.analysis import AnalysisReport, Verdict
from app.models.operations import Stage
from app.services.intake.service import Workspace
from app.services.source_analysis.analyzer import ANALYZER_VERSION, analyze_source

logger = logging.getLogger("uvicorn.error")

# États depuis lesquels une (nouvelle) analyse peut démarrer.
_STARTABLE = (Stage.RECEIVED, Stage.ANALYZED, Stage.AWAITING_INPUT, Stage.FAILED)
# Une analyse « en cours » depuis plus longtemps est considérée comme interrompue.
STALE_AFTER = timedelta(minutes=10)


class AnalysisError(Exception):
    """Erreur exploitable par l'API : ``code`` stable, ``status`` HTTP suggéré."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def run_analysis(workspace: Workspace, op_id: str) -> AnalysisReport:
    """Analyse les sources de l'opération et enregistre le rapport.

    Bloquant (à appeler dans un thread). Le statut passe RECEIVED/ANALYZED/AWAITING_INPUT/FAILED ->
    ANALYZING -> ANALYZED (ou AWAITING_INPUT si un Dockerfile manque ou doit être corrigé), ou FAILED si l'analyse elle-même plante. Un verdict
    ``unsupported`` n'est pas un échec : l'analyse a réussi et conclut que l'application
    ne peut pas être traitée automatiquement.
    """
    store = workspace.store
    operation = store.get(op_id)
    if operation is None:
        raise AnalysisError(404, "not_found", "Operation not found")

    source = workspace.source_dir(op_id)
    if not source.is_dir():
        raise AnalysisError(409, "source_missing", "The extracted sources are no longer available.")

    if not store.claim(op_id, _STARTABLE, Stage.ANALYZING, "Analysis started.",
                       reclaim_stale=(Stage.ANALYZING, STALE_AFTER)):
        current = store.get(op_id)
        if current is None:
            raise AnalysisError(404, "not_found", "Operation not found")
        if current.status is Stage.ANALYZING:
            raise AnalysisError(409, "analysis_in_progress", "An analysis is already running.")
        raise AnalysisError(409, "invalid_state",
                            f"Operation is '{current.status.value}'; it can no longer be re-analysed.")

    try:
        report = analyze_source(source, operation_id=op_id, app_name=operation.name)
        store.save_report(op_id, report.verdict.value, ANALYZER_VERSION, report.model_dump_json())
    except Exception as error:
        logger.exception("Analysis of %s failed", op_id)
        store.transition(op_id, Stage.FAILED, "Analysis failed.", error=f"analysis_failed: {type(error).__name__}")
        raise AnalysisError(500, "analysis_failed", "The analysis failed unexpectedly.") from error

    message = f"Analysis complete: {report.verdict.value}. {report.summary}"
    if report.verdict is Verdict.DOCKERFILE_REQUIRED:
        store.transition(
            op_id, Stage.AWAITING_INPUT,
            message + " A Dockerfile is required: the platform does not generate one. "
                      "Provide it, or send a new archive / GitHub link containing it.",
        )
    elif report.verdict is Verdict.NEEDS_REVIEW:
        store.transition(op_id, Stage.AWAITING_INPUT, message + " Fix the reported errors and re-analyse.")
    else:
        store.transition(op_id, Stage.ANALYZED, message)
    return report


def load_report(workspace: Workspace, op_id: str) -> Optional[AnalysisReport]:
    raw = workspace.store.get_report(op_id)
    return AnalysisReport.model_validate_json(raw) if raw else None
