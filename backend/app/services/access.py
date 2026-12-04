from fastapi import HTTPException


def get_investigation_for(db, inv_id: str, user: dict) -> dict:
    doc = db.investigations.find_one({"_id": inv_id})
    if not doc or (user["role"] != "admin" and doc["owner_id"] != user["_id"]):
        raise HTTPException(status_code=404, detail="Investigation not found")
    return doc


def get_evidence_for(db, evidence_id: str, user: dict) -> tuple[dict, dict]:
    ev = db.evidence.find_one({"_id": evidence_id})
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")
    inv = get_investigation_for(db, ev["investigation_id"], user) if True else None
    return ev, inv


def accessible_investigation_ids(db, user: dict) -> list[str] | None:
    """None means 'all' (admin)."""
    if user["role"] == "admin":
        return None
    return [d["_id"] for d in db.investigations.find({"owner_id": user["_id"]}, {"_id": 1})]
