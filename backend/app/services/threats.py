from uuid import uuid4
from app.services.alerts import create_alert
from app.utils.time import utcnow_iso

SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def create_threat(db, investigation, user, finding, evidence_id=None, extra=None):
    """Store a finding as a threat. Duplicate (evidence, rule, subject) findings are not re-created."""
    key = {"investigation_id": investigation["_id"], "evidence_id": evidence_id,
           "rule_id": finding["rule_id"], "subject": finding.get("subject")}
    existing = db.threats.find_one(key)
    if existing:
        return existing, False
    now = utcnow_iso()
    t = {"_id": uuid4().hex, "threat_id": f"THR-{uuid4().hex[:8].upper()}", **key,
         "type": finding["type"], "severity": finding["severity"],
         "confidence": None,  # only set when a trained model genuinely supplies one
         "created_at": now, "title": finding["title"], "indicators": finding["indicators"],
         "explanation": finding["explanation"], "analysis_source": finding["analysis_source"],
         "details": finding.get("details", {}), "created_by": user["_id"], **(extra or {})}
    db.threats.insert_one(t)
    db.investigations.update_one(
        {"_id": investigation["_id"]},
        {"$push": {"threat_ids": t["_id"], "history": {
            "timestamp": now, "user_id": user["_id"], "action": "THREAT_DETECTED",
            "details": {"threat_id": t["threat_id"], "type": t["type"], "severity": t["severity"]}}},
         "$set": {"updated_at": now}})
    if SEV_ORDER[t["severity"]] >= 3:
        create_alert(db, type="THREAT_DETECTED", severity=t["severity"], title=t["title"],
                     message=t["explanation"], investigation=investigation, evidence_id=evidence_id,
                     threat_id=t["_id"], dedupe=False)
    return t, True


def clean(t: dict) -> dict:
    t = dict(t)
    t["id"] = t.pop("_id")
    return t
