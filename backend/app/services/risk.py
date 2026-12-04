from app.services.threats import SEV_ORDER

WEIGHTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 2}


def assess(db, inv: dict) -> dict:
    threats = list(db.threats.find({"investigation_id": inv["_id"]}))
    ev = list(db.evidence.find({"investigation_id": inv["_id"]}))
    counts = {k: 0 for k in WEIGHTS}
    for t in threats:
        counts[t["severity"]] += 1
    tampered = sum(1 for e in ev if e["status"] in ("TAMPERED", "MISSING"))
    score = min(100, sum(WEIGHTS[k] * v for k, v in counts.items()) + 25 * min(tampered, 2))
    level = "CRITICAL" if score >= 80 else "HIGH" if score >= 50 else "MEDIUM" if score >= 20 else "LOW"
    if not threats and not tampered:
        level = "LOW"
    return {"investigation_id": inv["_id"], "risk_score": score, "risk_level": level,
            "threat_counts": counts, "evidence_total": len(ev), "evidence_compromised": tampered,
            "method": "Heuristic weighted score (CRITICAL 40, HIGH 20, MEDIUM 8, LOW 2 per threat, +25 per "
                      "tampered/missing evidence, capped at 100). Not a trained model."}


RECS = {
    "BRUTE_FORCE": "Block or rate-limit the offending IP(s), force password resets for targeted accounts, enable MFA and review successful logins from those sources.",
    "SUSPICIOUS_LOGIN": "Contact the account owner to confirm the activity, revoke active sessions, rotate credentials and review actions taken after the login.",
    "PHISHING": "Do not interact with the link or sender. Report and block the domain/sender, check whether any recipient entered credentials, and reset affected passwords.",
    "DDOS": "Engage upstream/CDN mitigation, apply rate limiting, and preserve traffic logs for attribution.",
    "MALWARE": "Isolate the affected host, capture volatile data if possible, and inspect the referenced lines/commands with endpoint security tooling.",
}


def recommendations(db, inv: dict) -> list[str]:
    types = {t["type"] for t in db.threats.find({"investigation_id": inv["_id"]})}
    out = [RECS[t] for t in RECS if t in types]
    if any(e["status"] in ("TAMPERED", "MISSING") for e in db.evidence.find({"investigation_id": inv["_id"]})):
        out.insert(0, "Treat compromised evidence as unreliable: identify how the file changed, restore from a trusted copy if available, and document the incident in the custody record.")
    if any(e["status"] == "PENDING" for e in db.evidence.find({"investigation_id": inv["_id"]})):
        out.append("Run integrity verification on evidence that is still PENDING.")
    return out or ["No specific actions generated. Continue collecting and analysing evidence."]
