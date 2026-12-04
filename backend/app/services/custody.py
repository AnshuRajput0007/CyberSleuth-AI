"""Append-only, tamper-evident chain of custody.

Each event stores previous_hash and current_hash = SHA-256 over its canonical fields.
Concurrency: (evidence_id, sequence) has a UNIQUE index; appenders read the tail, try to insert
sequence+1 and retry on DuplicateKeyError, so two writers can never both extend the same tail.

LIMITATIONS: this is application-level. Someone with direct database write access could
rewrite the whole chain consistently or truncate its tail; the chain detects partial edits,
reordering and deletion in the middle, not a fully recomputed chain. Real immutability needs
external anchoring (e.g. WORM storage or periodically publishing the head hash).
"""
import hashlib
import json
from uuid import uuid4
from pymongo.errors import DuplicateKeyError
from app.utils.time import utcnow_iso

GENESIS = "0" * 64
FIELDS = ["event_id", "evidence_id", "investigation_id", "user_id", "action",
          "timestamp", "remarks", "sequence", "previous_hash"]
ACTIONS = {"UPLOAD", "VIEW", "DOWNLOAD", "TRANSFER", "VERIFICATION",
           "VERIFICATION_FAILURE", "ARCHIVAL"}


def compute_hash(ev: dict) -> str:
    canon = json.dumps({k: ev[k] for k in FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def append_event(db, evidence: dict, user_id: str, action: str, remarks: str = "") -> dict:
    assert action in ACTIONS
    for _ in range(25):
        last = db.custody_events.find_one({"evidence_id": evidence["_id"]}, sort=[("sequence", -1)])
        ev = {"event_id": uuid4().hex, "evidence_id": evidence["_id"],
              "investigation_id": evidence["investigation_id"], "user_id": user_id,
              "action": action, "timestamp": utcnow_iso(), "remarks": remarks,
              "sequence": (last["sequence"] + 1) if last else 1,
              "previous_hash": last["current_hash"] if last else GENESIS}
        ev["current_hash"] = compute_hash(ev)
        ev["_id"] = ev["event_id"]
        try:
            db.custody_events.insert_one(ev)
            return ev
        except DuplicateKeyError:
            continue
    raise RuntimeError("Could not append custody event (contention)")


def verify_chain(db, evidence_id: str) -> dict:
    events = list(db.custody_events.find({"evidence_id": evidence_id}).sort("sequence", 1))
    prev = GENESIS
    for i, ev in enumerate(events, start=1):
        if ev["sequence"] != i:
            return {"valid": False, "events": len(events), "broken_at_sequence": i,
                    "reason": "Missing or reordered event"}
        if ev["previous_hash"] != prev:
            return {"valid": False, "events": len(events), "broken_at_sequence": i,
                    "reason": "previous_hash does not match the preceding event"}
        if compute_hash(ev) != ev["current_hash"]:
            return {"valid": False, "events": len(events), "broken_at_sequence": i,
                    "reason": "Event contents do not match their recorded hash"}
        prev = ev["current_hash"]
    return {"valid": True, "events": len(events), "broken_at_sequence": None, "reason": None}
