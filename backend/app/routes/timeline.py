from fastapi import APIRouter, Depends
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.services import risk, timeline
from app.services.access import get_investigation_for

router = APIRouter(prefix="/investigations", tags=["timeline"])


@router.get("/{inv_id}/timeline")
def get_timeline(inv_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    inv = get_investigation_for(db, inv_id, user)
    events = timeline.build(db, inv)
    return {"investigation_id": inv["_id"], "count": len(events), "events": events, "timezone": "UTC"}


@router.get("/{inv_id}/risk")
def get_risk(inv_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    return risk.assess(db, get_investigation_for(db, inv_id, user))
