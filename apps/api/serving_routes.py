"""Read and admin routes for runtime-selectable local serving profiles."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException

from apps.api.auth import LocalAuth, Principal
from apps.api.serving_manager import ServingManager, ServingProfileError
from noxalyt.contracts import AuditEvent
from noxalyt.state.store import SqliteStateStore


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_serving_router(
    manager: ServingManager | None,
    *,
    state_store: SqliteStateStore,
    auth: LocalAuth | None = None,
) -> APIRouter:
    auth = auth or LocalAuth.disabled()
    router = APIRouter(prefix="/api", tags=["serving"])
    viewer = auth.dependency("viewer")
    admin = auth.dependency("admin")

    def active_response(snapshot) -> dict[str, Any]:
        return {
            "configured": True,
            **manager.describe(snapshot),
            "health": manager.probe(snapshot),
        }

    def record_switch(event_type: str, *, actor: str, old, new, profile_id: str) -> None:
        state_store.append_audit(
            AuditEvent(
                run_id="serving-profile",
                case_id=None,
                event_type=event_type,
                payload_ref=f"profile:{profile_id}",
                timestamp=_now(),
            ),
            payload={
                "actor": actor,
                "previous": manager.describe(old),
                "selected": manager.describe(new),
            },
        )

    def require_manager() -> ServingManager:
        if manager is None:
            raise HTTPException(
                409,
                "Dynamic serving profiles are not configured. Set NOXALYT_SERVING_PROFILE in .env.",
            )
        return manager

    @router.get("/serving/profiles")
    def list_serving_profiles(_principal: Principal = Depends(viewer)):
        if manager is None:
            return {"configured": False, "items": []}
        return {"configured": True, "items": manager.profiles_listing()}

    @router.get("/serving/active")
    def get_active_profile(_principal: Principal = Depends(viewer)):
        if manager is None:
            return {
                "configured": False,
                "health": {
                    "reachable": False,
                    "model_available": False,
                    "ready": False,
                    "detail": "No serving profile is configured. Set NOXALYT_SERVING_PROFILE in .env.",
                },
            }
        return active_response(manager.current())

    @router.post("/serving/profile")
    def switch_serving_profile(payload: dict[str, Any] = Body(...),
                               principal: Principal = Depends(admin)):
        active_manager = require_manager()
        if not isinstance(payload, dict):
            raise HTTPException(422, "Profile selection must be a JSON object.")
        if set(payload) != {"profile_id"}:
            raise HTTPException(422, "Profile selection accepts only profile_id.")
        profile_id = payload.get("profile_id")
        if not isinstance(profile_id, str) or not profile_id.strip():
            raise HTTPException(422, "profile_id must be a non-empty string.")
        old = active_manager.current()
        try:
            selected = active_manager.switch(profile_id.strip())
        except ServingProfileError as exc:
            raise HTTPException(422, str(exc)) from exc
        record_switch("serving.profile_changed", actor=principal.actor,
                      old=old, new=selected, profile_id=selected.profile_id)
        return active_response(selected)

    @router.post("/serving/reset")
    def reset_serving_profile(principal: Principal = Depends(admin)):
        active_manager = require_manager()
        old = active_manager.current()
        selected = active_manager.reset()
        record_switch("serving.profile_reset", actor=principal.actor,
                      old=old, new=selected, profile_id="env-default")
        return active_response(selected)

    return router
