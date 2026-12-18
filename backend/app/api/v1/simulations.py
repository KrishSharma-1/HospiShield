"""Module 8: Controlled Security Testing & Threat Simulation Lab APIs."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.models import User, UserSession
from app.schemas.security import SecurityEventOut, SimulationRunResponse, SimulationScenarioOut
from app.services.simulation_service import list_scenarios, run_simulation

router = APIRouter(prefix="/simulations", tags=["Security Simulation Lab"])


@router.get("/scenarios", response_model=List[SimulationScenarioOut])
def get_scenarios(
    _user: User = Depends(require_roles("admin", "security_officer")),
):
    return [SimulationScenarioOut(**s) for s in list_scenarios()]


@router.post("/run/{scenario_id}", response_model=SimulationRunResponse)
def execute_simulation(
    scenario_id: str,
    request: Request,
    user: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    try:
        outcome = run_simulation(
            db,
            scenario_id=scenario_id,
            actor_user_id=user.id,
            request_id=get_request_id(request),
            session_id=session.token_jti,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    uname_map = {u.id: u.username for u in db.scalars(select(User)).all()}
    events_out = [
        SecurityEventOut(
            id=ev.id,
            event_uid=ev.event_uid,
            category=ev.category,
            risk_level=ev.risk_level,
            risk_score=ev.risk_score,
            detection_reason=ev.detection_reason,
            recommended_response=ev.recommended_response,
            user_id=ev.user_id,
            username=uname_map.get(ev.user_id) if ev.user_id else None,
            source_ip=ev.source_ip,
            status=ev.status,
            is_simulated=ev.is_simulated,
            metadata_json=ev.metadata_json,
            detected_at=ev.detected_at,
        )
        for ev in outcome["events"]
    ]
    return SimulationRunResponse(
        scenario_id=outcome["scenario_id"],
        title=outcome["title"],
        detected=outcome["detected"],
        latency_ms=outcome["latency_ms"],
        events_generated=events_out,
        details=outcome["details"],
    )
