from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.ml.registry import model_status
from app.services import custody, log_analysis, logs, phishing
from app.services.access import get_evidence_for, get_investigation_for
from app.services.storage import resolve_path, sha256_file
from app.services.threats import clean, create_threat

router = APIRouter(prefix="/analysis", tags=["analysis"])
MAX_ANALYSIS_BYTES = 25 * 1024 * 1024


class LogIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: str


class PhishIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    investigation_id: str
    url: str | None = Field(default=None, max_length=2048)
    sender: str | None = Field(default=None, max_length=320)
    subject: str | None = Field(default=None, max_length=500)
    body: str | None = Field(default=None, max_length=50000)


@router.get("/models")
def models(user=Depends(get_current_user)):
    """Honest status of ML models: which are installed, which are rule-based only."""
    return model_status()


@router.post("/logs")
def analyze_logs(body: LogIn, user=Depends(get_current_user), db=Depends(get_db)):
    ev, inv = get_evidence_for(db, body.evidence_id, user)
    if not ev["filename"].lower().endswith((".csv", ".json", ".log", ".txt")):
        raise HTTPException(400, "Log analysis supports CSV, JSON, LOG and TXT evidence")
    path = resolve_path(ev["storage_key"])
    if not path.exists():
        raise HTTPException(409, "Evidence file is missing; run integrity verification")
    if path.stat().st_size > MAX_ANALYSIS_BYTES:
        raise HTTPException(413, "File too large for analysis")
    integrity_ok = sha256_file(path) == ev["sha256_original"]
    text = path.read_text(encoding="utf-8", errors="replace")
    parsed = logs.parse_log(text, ev["filename"])
    feats = log_analysis.extract_ip_features(parsed["events"])
    findings = log_analysis.analyze_events(parsed["events"], text.splitlines())
    created, existing = [], []
    for f in findings:
        t, new = create_threat(db, inv, user, f, evidence_id=ev["_id"])
        (created if new else existing).append(clean(t))
    ts = [e["ts"] for e in parsed["events"] if e["ts"]]
    return {"evidence_id": ev["_id"], "analysis_source": "rule_based_heuristic",
            "evidence_integrity": "MATCHES_ORIGINAL_HASH" if integrity_ok else "HASH_MISMATCH_RESULTS_UNRELIABLE",
            "summary": {"format": parsed["format"], "lines_total": parsed["lines_total"],
                        "events_parsed": len(parsed["events"]), "lines_skipped": parsed["lines_skipped"],
                        "unique_ips": len(feats), "first_event": min(ts).isoformat() if ts else None,
                        "last_event": max(ts).isoformat() if ts else None},
            "ml_anomaly": log_analysis.ml_anomaly(feats),
            "new_threats": created, "already_recorded_threats": existing,
            "top_ips": sorted(({"ip": k, **v} for k, v in feats.items()), key=lambda x: -x["failures"] - x["events"] / 1000)[:10]}


@router.post("/phishing")
def analyze_phishing(body: PhishIn, user=Depends(get_current_user), db=Depends(get_db)):
    inv = get_investigation_for(db, body.investigation_id, user)
    if not (body.url or body.body):
        raise HTTPException(422, "Provide a URL and/or email content")
    res = phishing.analyze(body.url, body.sender, body.subject, body.body)
    threat = None
    if res["score"] >= 40:
        subject = (body.url or body.subject or "email")[:200]
        finding = {"rule_id": "PHISHING_HEURISTIC", "type": "PHISHING", "severity": res["severity"],
                   "title": f"Phishing indicators detected ({res['verdict'].replace('_', ' ').lower()})",
                   "indicators": [i["description"] for i in res["indicators"]],
                   "explanation": res["explanation"], "subject": subject, "analysis_source": res["analysis_source"],
                   "details": {"score": res["score"], "url": body.url, "sender": body.sender,
                               "subject_line": body.subject, "links": res["links_analyzed"]}}
        ml = res["ml_prediction"]
        extra = {"ml_prediction": ml} if ml.get("available") else {}
        t, _ = create_threat(db, inv, user, finding, extra=extra)
        if ml.get("available"):
            db.threats.update_one({"_id": t["_id"]}, {"$set": {"confidence": ml["probability_phishing"]}})
            t = db.threats.find_one({"_id": t["_id"]})
        threat = clean(t)
    return {**res, "threat": threat}
