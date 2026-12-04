from collections import Counter
from fastapi import APIRouter, Depends
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.services.access import accessible_investigation_ids
from app.services.logs import parse_ts

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/stats")
def stats(user=Depends(get_current_user), db=Depends(get_db)):
    ids = accessible_investigation_ids(db, user)
    scope = {} if ids is None else {"investigation_id": {"$in": ids}}
    invs = list(db.investigations.find({} if ids is None else {"_id": {"$in": ids}}))
    live = [i for i in invs if not i["archived"]]
    ev = list(db.evidence.find(scope))
    thr = list(db.threats.find(scope))
    alerts = list(db.alerts.find({} if ids is None else {"owner_id": user["_id"]}))
    sev = Counter(t["severity"] for t in thr)
    activity = []
    for i in invs:
        for h in i["history"]:
            activity.append({"timestamp": h["timestamp"], "investigation_id": i["investigation_id"],
                             "title": i["title"], "action": h["action"]})
    activity.sort(key=lambda a: a["timestamp"], reverse=True)
    events = [{"timestamp": a["created_at"], "kind": "ALERT", "severity": a["severity"], "title": a["title"]}
              for a in alerts] + [{"timestamp": t["created_at"], "kind": "THREAT", "severity": t["severity"],
                                    "title": t["title"]} for t in thr]
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    per_day = Counter()
    for a in activity:
        d = parse_ts(a["timestamp"])
        if d:
            per_day[d.date().isoformat()] += 1
    return {
        "investigations": {"total": len(live), "open": sum(i["status"] == "OPEN" for i in live),
                           "under_investigation": sum(i["status"] == "UNDER INVESTIGATION" for i in live),
                           "resolved": sum(i["status"] == "RESOLVED" for i in live),
                           "closed": sum(i["status"] == "CLOSED" for i in live)},
        "evidence": {"total": len(ev), "verified": sum(e["status"] == "VERIFIED" for e in ev),
                     "tampered": sum(e["status"] == "TAMPERED" for e in ev),
                     "missing": sum(e["status"] == "MISSING" for e in ev),
                     "pending": sum(e["status"] == "PENDING" for e in ev)},
        "threats": {"total": len(thr), "by_severity": {k: sev.get(k, 0) for k in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}},
        "alerts": {"unacknowledged": sum(not a["acknowledged"] for a in alerts),
                   "critical_unacknowledged": sum(not a["acknowledged"] and a["severity"] == "CRITICAL" for a in alerts)},
        "recent_activity": activity[:10], "recent_security_events": events[:10],
        "activity_by_day": [{"date": d, "events": n} for d, n in sorted(per_day.items())][-14:],
    }
