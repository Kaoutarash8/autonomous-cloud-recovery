"""Détecteurs de pile technique, un module par écosystème."""
from typing import Callable, Optional

from app.services.source_analysis.stacks import dotnet, golang, java, node, others, python
from app.services.source_analysis.stacks.base import Ctx, StackInfo

DETECTORS: dict[str, Callable[[Ctx], StackInfo]] = {
    "python": python.detect,
    "node": node.detect,
    "java": java.detect,
    "go": golang.detect,
    "dotnet": dotnet.detect,
    "ruby": others.detect_ruby,
    "php": others.detect_php,
    "rust": others.detect_rust,
    "static": others.detect_static,
}

def detect_stack(runtime: str, ctx: Ctx) -> Optional[StackInfo]:
    detector = DETECTORS.get(runtime)
    return detector(ctx) if detector else None
