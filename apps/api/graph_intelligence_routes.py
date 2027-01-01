"""Read-only Graph Intelligence rule catalog and evaluation API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from apps.api.auth import LocalAuth, Principal
from noxalyt.graph_intelligence import (
    GraphIntelligenceNotFoundError,
    GraphIntelligenceService,
    GraphIntelligenceUnavailableError,
    GraphIntelligenceValidationError,
)


def _translate(exc: Exception) -> HTTPException:
    if isinstance(exc, GraphIntelligenceNotFoundError):
        return HTTPException(404, str(exc))
    if isinstance(exc, GraphIntelligenceValidationError):
        return HTTPException(422, str(exc))
    if isinstance(exc, GraphIntelligenceUnavailableError):
        return HTTPException(503, str(exc))
    return HTTPException(500, "Graph Intelligence request failed.")


def create_graph_intelligence_router(
    service: GraphIntelligenceService,
    *,
    auth: LocalAuth | None = None,
) -> APIRouter:
    auth = auth or LocalAuth.disabled()
    viewer = auth.dependency("viewer")
    router = APIRouter(prefix="/api/graph-intelligence", tags=["graph-intelligence"])

    @router.get("/rules")
    def graph_intelligence_rules(_principal: Principal = Depends(viewer)):
        return service.rule_catalog()

    @router.get("/findings")
    def graph_intelligence_findings(
        scope: str = Query("observed"),
        date_from: str | None = Query(None, alias="from"),
        date_to: str | None = Query(None, alias="to"),
        rule_id: str | None = Query(None, max_length=128),
        category: str | None = Query(None, max_length=32),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return service.evaluate(
                scope=scope,
                time_from=date_from,
                time_to=date_to,
                rule_id=rule_id,
                category=category,
                limit=limit,
                offset=offset,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/findings/{finding_id}")
    def graph_intelligence_finding(
        finding_id: str,
        scope: str = Query("observed"),
        date_from: str | None = Query(None, alias="from"),
        date_to: str | None = Query(None, alias="to"),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return service.get_finding(
                finding_id,
                scope=scope,
                time_from=date_from,
                time_to=date_to,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    return router


__all__ = ["create_graph_intelligence_router"]
