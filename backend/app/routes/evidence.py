from uuid import uuid4
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.schemas.evidence import (CustodyEventOut, EvidenceOut, TransferIn, VerifyOut, ev_out)
from app.services import custody
from app.services.access import (accessible_investigation_ids, get_evidence_for,
                                 get_investigation_for)
from app.services.alerts import create_alert
from app.services.storage import (ALLOWED, UploadError, resolve_path, safe_display_name,
                                  save_upload, sha256_file)
from app.utils.time import utcnow_iso

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.post("", response_model=EvidenceOut, status_code=201)
def upload(investigation_id: str = Form(...), file: UploadFile = File(...),
           user=Depends(get_current_user), db=Depends(get_db)):
    inv = get_investigation_for(db, investigation_id, user)
    if inv["archived"]:
        raise HTTPException(409, "Cannot add evidence to an archived investigation")
    try:
        key, size, digest, ext = save_upload(file.file, file.filename or "")
    except UploadError as e:
        raise HTTPException(e.status, e.detail)
    now = utcnow_iso()
    ev = {"_id": uuid4().hex, "investigation_id": inv["_id"],
          "filename": safe_display_name(file.filename or ""), "storage_key": key,
          "content_type": ALLOWED[ext], "size_bytes": size,
          "sha256_original": digest,  # immutable: never overwritten by verification
          "status": "PENDING", "uploader_id": user["_id"], "custodian_id": user["_id"],
          "uploaded_at": now, "last_verified_at": None, "last_computed_hash": None,
          "archived": False}
    db.evidence.insert_one(ev)
    custody.append_event(db, ev, user["_id"], "UPLOAD",
                         f"Uploaded {ev['filename']} ({size} bytes); original SHA-256 {digest}")
    db.investigations.update_one(
        {"_id": inv["_id"]},
        {"$push": {"evidence_ids": ev["_id"],
                   "history": {"timestamp": now, "user_id": user["_id"], "action": "EVIDENCE_UPLOADED",
                               "details": {"evidence_id": ev["_id"], "filename": ev["filename"]}}},
         "$set": {"updated_at": now}})
    return ev_out(ev)


@router.get("", response_model=list[EvidenceOut])
def list_(investigation_id: str | None = None, user=Depends(get_current_user), db=Depends(get_db)):
    q: dict = {}
    if investigation_id:
        get_investigation_for(db, investigation_id, user)
        q["investigation_id"] = investigation_id
    else:
        ids = accessible_investigation_ids(db, user)
        if ids is not None:
            q["investigation_id"] = {"$in": ids}
    return [ev_out(d) for d in db.evidence.find(q).sort("uploaded_at", -1).limit(500)]


@router.get("/{evidence_id}", response_model=EvidenceOut)
def detail(evidence_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    ev, _ = get_evidence_for(db, evidence_id, user)
    custody.append_event(db, ev, user["_id"], "VIEW", "Evidence record viewed")
    return ev_out(ev)


@router.get("/{evidence_id}/download")
def download(evidence_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    ev, _ = get_evidence_for(db, evidence_id, user)
    path = resolve_path(ev["storage_key"])
    if not path.exists():
        raise HTTPException(404, "Evidence file is missing from storage; run verification")
    custody.append_event(db, ev, user["_id"], "DOWNLOAD", "Evidence file downloaded")
    return FileResponse(path, media_type=ev["content_type"], filename=ev["filename"],
                        headers={"X-Content-Type-Options": "nosniff"})


@router.post("/{evidence_id}/verify", response_model=VerifyOut)
def verify(evidence_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    ev, inv = get_evidence_for(db, evidence_id, user)
    original = ev["sha256_original"]
    path = resolve_path(ev["storage_key"])
    now = utcnow_iso()
    if not path.exists():
        result, current = "MISSING", None
        msg = "Evidence file is missing from storage."
    else:
        current = sha256_file(path)
        if current == original:
            result, msg = "VERIFIED", "Evidence integrity verified. The current hash matches the original."
        else:
            result = "TAMPERED"
            msg = ("Evidence modification detected. The current file hash does not match "
                   "the original recorded hash.")
    # Update status/diagnostics only. sha256_original is deliberately not touched.
    db.evidence.update_one({"_id": ev["_id"]},
                           {"$set": {"status": result, "last_verified_at": now,
                                     "last_computed_hash": current}})
    if result == "VERIFIED":
        custody.append_event(db, ev, user["_id"], "VERIFICATION", "Integrity verified: hashes match")
    else:
        custody.append_event(db, ev, user["_id"], "VERIFICATION_FAILURE",
                             f"{result}: original={original} current={current}")
        create_alert(db, type=f"EVIDENCE_{result}",
                     severity="CRITICAL" if result == "TAMPERED" else "HIGH",
                     title=f"Evidence {result.lower()}: {ev['filename']}", message=msg,
                     investigation=inv, evidence_id=ev["_id"])
    return VerifyOut(evidence_id=ev["_id"], result=result, original_hash=original,
                     current_hash=current, verified_at=now, message=msg)


@router.get("/{evidence_id}/custody")
def custody_history(evidence_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    ev, _ = get_evidence_for(db, evidence_id, user)
    events = [CustodyEventOut(**{k: e[k] for k in CustodyEventOut.model_fields})
              for e in db.custody_events.find({"evidence_id": ev["_id"]}).sort("sequence", 1)]
    return {"evidence_id": ev["_id"], "chain": custody.verify_chain(db, ev["_id"]), "events": events,
            "note": "Application-level tamper-evident chain; see documentation for limitations."}


@router.post("/{evidence_id}/transfer", response_model=EvidenceOut)
def transfer(evidence_id: str, body: TransferIn, user=Depends(get_current_user), db=Depends(get_db)):
    ev, _ = get_evidence_for(db, evidence_id, user)
    target = db.users.find_one({"email": body.to_user_email.strip().lower()})
    if not target:
        raise HTTPException(404, "Target user not found")
    db.evidence.update_one({"_id": ev["_id"]}, {"$set": {"custodian_id": target["_id"]}})
    custody.append_event(db, ev, user["_id"], "TRANSFER",
                         f"Custody transferred from {ev['custodian_id']} to {target['_id']}. {body.remarks}".strip())
    return ev_out(db.evidence.find_one({"_id": ev["_id"]}))


@router.post("/{evidence_id}/archive", response_model=EvidenceOut)
def archive(evidence_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    ev, _ = get_evidence_for(db, evidence_id, user)
    if not ev.get("archived"):
        db.evidence.update_one({"_id": ev["_id"]}, {"$set": {"archived": True}})
        custody.append_event(db, ev, user["_id"], "ARCHIVAL", "Evidence archived")
    return ev_out(db.evidence.find_one({"_id": ev["_id"]}))
