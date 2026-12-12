"""Modèles d'une opération : le suivi d'une application reçue par la plateforme."""
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Stage(str, Enum):
    """Étapes du pipeline."""
    RECEIVED = "received"
    ANALYZING = "analyzing"
    ANALYZED = "analyzed"
    AWAITING_INPUT = "awaiting_input"  # l'utilisateur doit fournir un Dockerfile ou corriger
    GENERATING = "generating"
    BUILDING = "building"
    BUILT = "built"
    DEPLOYING = "deploying"
    VERIFYING = "verifying"
    DEPLOYED = "deployed"
    OBSERVED = "observed"
    FAILED = "failed"


class OperationEvent(BaseModel):
    stage: Stage
    message: str
    timestamp: datetime


class Operation(BaseModel):
    id: str
    name: str
    source_type: str = "zip"
    status: Stage
    created_at: datetime
    updated_at: datetime
    error: Optional[str] = None
    source: dict[str, Any] = Field(default_factory=dict)


class OperationDetail(Operation):
    events: list[OperationEvent] = Field(default_factory=list)
