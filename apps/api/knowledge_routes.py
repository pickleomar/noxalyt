"""Read-only Knowledge Graph Explorer API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from apps.api.auth import LocalAuth, Principal
from noxalyt.knowledge.explorer import (
    GraphNotFoundError,
    GraphUnavailableError,
    GraphValidationError,
    KnowledgeGraphExplorer,
)


def _property_filters(values: list[str] | None) -> dict[str, str]:
    filters: dict[str, str] = {}
    for raw in values or []:
        if not isinstance(raw, str) or ":" not in raw:
            raise HTTPException(422, "property filters must use key:value format.")
        key, value = raw.split(":", 1)
        key = key.strip()
        if not key or not value:
            raise HTTPException(422, "property filters must use non-empty key:value pairs.")
        filters[key] = value
    return filters


def _translate(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, GraphNotFoundError):
        return HTTPException(404, str(exc))
    if isinstance(exc, GraphValidationError):
        return HTTPException(422, str(exc))
    if isinstance(exc, GraphUnavailableError):
        return HTTPException(503, str(exc))
    return HTTPException(500, "Knowledge graph request failed.")


def create_knowledge_router(
    explorer: KnowledgeGraphExplorer,
    *,
    auth: LocalAuth | None = None,
) -> APIRouter:
    auth = auth or LocalAuth.disabled()
    viewer = auth.dependency("viewer")
    router = APIRouter(prefix="/api/knowledge", tags=["knowledge"])

    @router.get("/types")
    def knowledge_types(
        scope: str | None = Query(None),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.catalog(scope=scope)
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/entities")
    def knowledge_entities(
        q: str = Query("", max_length=200),
        entity_type: list[str] | None = Query(None),
        scope: str | None = Query(None),
        case_id: str | None = Query(None, max_length=128),
        property: list[str] | None = Query(None),
        date_from: str | None = Query(None, alias="from"),
        date_to: str | None = Query(None, alias="to"),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.search_entities(
                q,
                types=entity_type,
                scope=scope,
                case_id=case_id,
                properties=_property_filters(property),
                time_from=date_from,
                time_to=date_to,
                limit=limit,
                offset=offset,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/entities/{entity_id}")
    def knowledge_entity(
        entity_id: str,
        scope: str | None = Query(None),
        relationship_limit: int = Query(200, ge=1, le=500),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.get_entity(
                entity_id,
                scope=scope,
                relationship_limit=relationship_limit,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/entities/{entity_id}/relationships")
    def knowledge_entity_relationships(
        entity_id: str,
        direction: str = Query("both"),
        relationship_type: list[str] | None = Query(None),
        scope: str | None = Query(None),
        property: list[str] | None = Query(None),
        date_from: str | None = Query(None, alias="from"),
        date_to: str | None = Query(None, alias="to"),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.list_relationships(
                entity_id,
                direction=direction,
                types=relationship_type,
                scope=scope,
                properties=_property_filters(property),
                time_from=date_from,
                time_to=date_to,
                limit=limit,
                offset=offset,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/relationships/{relationship_id}")
    def knowledge_relationship(
        relationship_id: str,
        scope: str | None = Query(None),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.get_relationship(relationship_id, scope=scope)
        except Exception as exc:
            raise _translate(exc) from exc

    @router.post("/expand")
    def knowledge_expand(
        payload: dict[str, Any] = Body(...),
        _principal: Principal = Depends(viewer),
    ):
        if not isinstance(payload, dict):
            raise HTTPException(422, "Expand payload must be a JSON object.")
        allowed = {
            "entity_ids", "depth", "direction", "scope", "relationship_types",
            "entity_types", "properties", "entity_properties", "from", "to",
            "max_nodes", "max_edges",
        }
        unknown = set(payload) - allowed
        if unknown:
            raise HTTPException(422, f"Unknown expand fields: {', '.join(sorted(unknown))}.")
        entity_ids = payload.get("entity_ids")
        if not isinstance(entity_ids, list) or not entity_ids:
            raise HTTPException(422, "entity_ids must be a non-empty list of stable entity IDs.")
        for field_name, expected in (
            ("depth", int), ("direction", str), ("scope", str), ("max_nodes", int), ("max_edges", int),
        ):
            if field_name in payload and payload[field_name] is not None:
                value = payload[field_name]
                if expected is int and type(value) is not int:
                    raise HTTPException(422, f"{field_name} must be an integer.")
                if expected is str and not isinstance(value, str):
                    raise HTTPException(422, f"{field_name} must be a string.")
        for field_name in ("relationship_types", "entity_types"):
            if field_name in payload and payload[field_name] is not None:
                if not isinstance(payload[field_name], list):
                    raise HTTPException(422, f"{field_name} must be a list of strings.")
        for field_name in ("properties", "entity_properties"):
            if field_name in payload and payload[field_name] is not None:
                if not isinstance(payload[field_name], dict):
                    raise HTTPException(422, f"{field_name} must be an object of scalar filters.")
        try:
            return explorer.expand(
                entity_ids,
                depth=payload.get("depth", 1),
                direction=payload.get("direction", "both"),
                scope=payload.get("scope"),
                relationship_types=payload.get("relationship_types"),
                entity_types=payload.get("entity_types"),
                properties=payload.get("properties"),
                entity_properties=payload.get("entity_properties"),
                time_from=payload.get("from"),
                time_to=payload.get("to"),
                max_nodes=payload.get("max_nodes", 100),
                max_edges=payload.get("max_edges", 200),
            )
        except Exception as exc:
            raise _translate(exc) from exc

    @router.get("/connected")
    def knowledge_connected(
        entity_type: list[str] | None = Query(None),
        relationship_type: list[str] | None = Query(None),
        scope: str | None = Query(None),
        case_id: str | None = Query(None, max_length=128),
        date_from: str | None = Query(None, alias="from"),
        date_to: str | None = Query(None, alias="to"),
        min_degree: int = Query(1, ge=0, le=10000),
        limit: int = Query(25, ge=1, le=100),
        _principal: Principal = Depends(viewer),
    ):
        try:
            return explorer.connected_entities(
                types=entity_type,
                relationship_types=relationship_type,
                scope=scope,
                case_id=case_id,
                time_from=date_from,
                time_to=date_to,
                min_degree=min_degree,
                limit=limit,
            )
        except Exception as exc:
            raise _translate(exc) from exc

    return router


__all__ = ["create_knowledge_router"]
