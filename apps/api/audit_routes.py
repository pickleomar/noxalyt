"""Read-only LLMOps registry and global audit endpoints."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from apps.api.auth import LocalAuth, Principal
from noxalyt.llmops.registry import build_run_detail
from noxalyt.state.store import SqliteStateStore

SOURCE_TYPES = ("benchmark", "workflow", "slm_investigation")


def _filter(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def create_audit_router(
    database,
    *,
    state_store: SqliteStateStore | None = None,
    auth: LocalAuth | None = None,
) -> APIRouter:
    """Wire viewer-protected LLMOps run/config reads and global audit reads."""
    store = state_store or SqliteStateStore(database)
    auth = auth or LocalAuth.disabled()
    viewer = auth.dependency("viewer")
    router = APIRouter(prefix="/api", tags=["llmops"])

    @router.get("/llmops/runs")
    def list_llmops_runs(
        source_type: Literal["benchmark", "workflow", "slm_investigation"] | None = Query(None),
        dataset: str | None = Query(None, max_length=200),
        model: str | None = Query(None, max_length=128),
        config_version: str | None = Query(None, max_length=128),
        status: str | None = Query(None, max_length=64),
        limit: int = Query(25, ge=1, le=100),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        items, total = store.list_llmops_runs(
            source_type=source_type,
            dataset=_filter(dataset),
            model=_filter(model),
            config_version=_filter(config_version),
            status=_filter(status),
            limit=limit,
            offset=offset,
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @router.get("/llmops/runs/{run_id}")
    def get_llmops_run(run_id: str, _principal: Principal = Depends(viewer)):
        run = store.get_llmops_run(run_id)
        if run is None:
            raise HTTPException(404, "LLMOps run not found.")
        config = store.get_config_version(run["config_version"])
        return {
            "run": {key: value for key, value in run.items() if key != "detail"},
            "config": config,
            "details": build_run_detail(store, run),
            "audit_events": store.list_audit_events(run_id=run_id),
        }

    @router.get("/llmops/config-versions")
    def list_config_versions(
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        items, total = store.list_config_versions(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @router.get("/llmops/config-versions/{config_version}")
    def get_config_version(config_version: str, _principal: Principal = Depends(viewer)):
        config = store.get_config_version(config_version)
        if config is None:
            raise HTTPException(404, "LLMOps configuration version not found.")
        return config

    @router.get("/audit-events")
    def list_audit_events(
        case_id: str | None = Query(None, max_length=128),
        run_id: str | None = Query(None, max_length=128),
        event_type: str | None = Query(None, max_length=128),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        filters = {
            "case_id": _filter(case_id),
            "run_id": _filter(run_id),
            "event_type": _filter(event_type),
        }
        items = store.list_audit_events(
            **filters, limit=limit, offset=offset
        )
        total = store.count_audit_events(**filters)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    return router
