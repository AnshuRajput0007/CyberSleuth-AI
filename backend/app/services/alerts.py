from uuid import uuid4
from app.utils.time import utcnow_iso


def create_alert(db, *, type: str, severity: str, title: str, message: str,
                 investigation: dict, evidence_id: str | None = None,
                 threat_id: str | None = None, dedupe: bool = True) -> dict:
    """Create an alert; repeat triggers for the same open condition bump a counter instead."""
    if dedupe:
        q = {"type": type, "investigation_id": investigation["_id"], "acknowledged": False,
             "evidence_id": evidence_id}
        existing = db.alerts.find_one(q)
        if existing:
            db.alerts.update_one({"_id": existing["_id"]},
                                 {"$inc": {"occurrences": 1}, "$set": {"updated_at": utcnow_iso()}})
            return db.alerts.find_one({"_id": existing["_id"]})
    now = utcnow_iso()
    a = {"_id": uuid4().hex, "type": type, "severity": severity, "title": title,
         "message": message, "investigation_id": investigation["_id"],
         "owner_id": investigation["owner_id"], "evidence_id": evidence_id,
         "threat_id": threat_id, "acknowledged": False, "occurrences": 1,
         "created_at": now, "updated_at": now}
    db.alerts.insert_one(a)
    return a
