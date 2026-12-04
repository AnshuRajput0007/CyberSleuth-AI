from fastapi import APIRouter, Depends, HTTPException, Query
from app.database import get_db
from app.dependencies.auth import get_current_user

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _clean(a: dict) -> dict:
    a = dict(a); a["id"] = a.pop("_id"); return a


@router.get("")
def list_alerts(acknowledged: bool | None = None, limit: int = Query(100, ge=1, le=500),
                user=Depends(get_current_user), db=Depends(get_db)):
    q: dict = {} if user["role"] == "admin" else {"owner_id": user["_id"]}
    if acknowledged is not None:
        q["acknowledged"] = acknowledged
    return [_clean(a) for a in db.alerts.find(q).sort("created_at", -1).limit(limit)]


@router.post("/{alert_id}/acknowledge")
def acknowledge(alert_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    a = db.alerts.find_one({"_id": alert_id})
    if not a or (user["role"] != "admin" and a["owner_id"] != user["_id"]):
        raise HTTPException(404, "Alert not found")
    db.alerts.update_one({"_id": alert_id}, {"$set": {"acknowledged": True}})
    return _clean(db.alerts.find_one({"_id": alert_id}))
