from datetime import datetime, timezone
from app.services.logs import parse_ts


def _key(s):
    d = parse_ts(s)
    return d or datetime.min.replace(tzinfo=timezone.utc)


def build(db, inv: dict) -> list[dict]:
    """Chronological reconstruction from stored records only. All timestamps UTC ISO-8601."""
    users = {u["_id"]: u["full_name"] for u in db.users.find({}, {"full_name": 1})}
    who = lambda uid: users.get(uid, uid)
    out = []
    for h in inv.get("history", []):
        if h["action"] in ("EVIDENCE_UPLOADED", "THREAT_DETECTED"):
            continue  # represented by custody UPLOAD and threat entries
        out.append({"timestamp": h["timestamp"], "category": "INVESTIGATION", "action": h["action"],
                    "description": f"Investigation {h['action'].lower()}", "user": who(h["user_id"]),
                    "details": h.get("details", {})})
    for ev in db.evidence.find({"investigation_id": inv["_id"]}):
        for c in db.custody_events.find({"evidence_id": ev["_id"]}).sort("sequence", 1):
            cat = "INTEGRITY" if c["action"].startswith("VERIFICATION") else "EVIDENCE"
            out.append({"timestamp": c["timestamp"], "category": cat, "action": c["action"],
                        "description": f"{c['action']} - {ev['filename']}: {c['remarks']}",
                        "user": who(c["user_id"]), "details": {"evidence_id": ev["_id"], "sequence": c["sequence"]}})
    for t in db.threats.find({"investigation_id": inv["_id"]}):
        out.append({"timestamp": t["created_at"], "category": "THREAT", "action": "THREAT_DETECTED",
                    "description": f"{t['severity']} {t['type']}: {t['title']}", "user": who(t.get("created_by")),
                    "details": {"threat_id": t["threat_id"], "analysis_source": t["analysis_source"]}})
        fs = t.get("details", {}).get("first_seen")
        if fs and parse_ts(fs):
            out.append({"timestamp": parse_ts(fs).isoformat(), "category": "LOG_ACTIVITY", "action": "ACTIVITY_OBSERVED",
                        "description": f"Activity in evidence data: {t['title']}", "user": None,
                        "details": {"threat_id": t["threat_id"], "last_seen": t.get("details", {}).get("last_seen"),
                                    "source": "timestamps from evidence content, not system events"}})
    for a in db.alerts.find({"investigation_id": inv["_id"]}):
        out.append({"timestamp": a["created_at"], "category": "ALERT", "action": a["type"],
                    "description": f"{a['severity']} alert: {a['title']}", "user": None, "details": {"alert_id": a["_id"]}})
    return sorted(out, key=lambda e: _key(e["timestamp"]))
