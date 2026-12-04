from uuid import uuid4
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.schemas.investigation import (InvestigationCreate, InvestigationOut,
                                       InvestigationUpdate, Status, inv_out)
from app.utils.time import utcnow_iso

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _event(user_id: str, action: str, details: dict | None = None) -> dict:
    return {"timestamp": utcnow_iso(), "user_id": user_id, "action": action,
            "details": details or {}}


def _get_accessible(db, inv_id: str, user: dict) -> dict:
    doc = db.investigations.find_one({"_id": inv_id})
    # 404 (not 403) so the existence of other users' cases is not revealed.
    if not doc or (user["role"] != "admin" and doc["owner_id"] != user["_id"]):
        raise HTTPException(status_code=404, detail="Investigation not found")
    return doc


@router.post("", response_model=InvestigationOut, status_code=201)
def create(body: InvestigationCreate, user=Depends(get_current_user), db=Depends(get_db)):
    now = utcnow_iso()
    doc = {"_id": uuid4().hex,
           "investigation_id": f"INV-{datetime.now(timezone.utc).year}-{uuid4().hex[:8].upper()}",
           "title": body.title, "description": body.description,
           "status": Status.OPEN.value, "owner_id": user["_id"], "archived": False,
           "created_at": now, "updated_at": now,
           "evidence_ids": [], "threat_ids": [],
           "history": [_event(user["_id"], "CREATED", {"title": body.title})]}
    db.investigations.insert_one(doc)
    return inv_out(doc)


@router.get("", response_model=list[InvestigationOut])
def list_(status: Status | None = None, include_archived: bool = False,
          limit: int = Query(50, ge=1, le=200), skip: int = Query(0, ge=0),
          user=Depends(get_current_user), db=Depends(get_db)):
    q: dict = {}
    if user["role"] != "admin":
        q["owner_id"] = user["_id"]
    if status:
        q["status"] = status.value
    if not include_archived:
        q["archived"] = False
    cur = db.investigations.find(q).sort("created_at", -1).skip(skip).limit(limit)
    return [inv_out(d) for d in cur]


@router.get("/{inv_id}", response_model=InvestigationOut)
def get_one(inv_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    return inv_out(_get_accessible(db, inv_id, user))


@router.patch("/{inv_id}", response_model=InvestigationOut)
def update(inv_id: str, body: InvestigationUpdate,
           user=Depends(get_current_user), db=Depends(get_db)):
    doc = _get_accessible(db, inv_id, user)
    changes = body.model_dump(exclude_none=True)
    if "status" in changes:
        changes["status"] = changes["status"].value
    changes = {k: v for k, v in changes.items() if doc.get(k) != v}
    if not changes:
        return inv_out(doc)
    diff = {k: {"from": doc.get(k), "to": v} for k, v in changes.items()}
    now = utcnow_iso()
    db.investigations.update_one(
        {"_id": inv_id},
        {"$set": {**changes, "updated_at": now},
         "$push": {"history": _event(user["_id"], "UPDATED", diff)}})
    return inv_out(db.investigations.find_one({"_id": inv_id}))


@router.delete("/{inv_id}", response_model=InvestigationOut)
def archive(inv_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    """Soft delete: cases are archived, never destroyed, to preserve the audit trail."""
    doc = _get_accessible(db, inv_id, user)
    if doc["archived"]:
        return inv_out(doc)
    db.investigations.update_one(
        {"_id": inv_id},
        {"$set": {"archived": True, "updated_at": utcnow_iso()},
         "$push": {"history": _event(user["_id"], "ARCHIVED")}})
    return inv_out(db.investigations.find_one({"_id": inv_id}))
