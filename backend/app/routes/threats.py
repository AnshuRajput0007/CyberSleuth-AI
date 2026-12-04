from fastapi import APIRouter, Depends, HTTPException, Query
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.services.access import accessible_investigation_ids, get_investigation_for
from app.services.threats import clean

router = APIRouter(prefix="/threats", tags=["threats"])


@router.get("")
def list_threats(investigation_id: str | None = None, severity: str | None = None, type: str | None = None,
                 limit: int = Query(200, ge=1, le=500), user=Depends(get_current_user), db=Depends(get_db)):
    q: dict = {}
    if investigation_id:
        get_investigation_for(db, investigation_id, user)
        q["investigation_id"] = investigation_id
    else:
        ids = accessible_investigation_ids(db, user)
        if ids is not None:
            q["investigation_id"] = {"$in": ids}
    if severity: q["severity"] = severity.upper()
    if type: q["type"] = type.upper()
    return [clean(t) for t in db.threats.find(q).sort("created_at", -1).limit(limit)]


@router.get("/{threat_id}")
def get_threat(threat_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    t = db.threats.find_one({"_id": threat_id})
    if not t:
        raise HTTPException(404, "Threat not found")
    get_investigation_for(db, t["investigation_id"], user)
    return clean(t)
