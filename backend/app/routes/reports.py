import re
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from app.config import get_settings
from app.database import get_db
from app.dependencies.auth import get_current_user
from app.services import report as report_service
from app.services.access import accessible_investigation_ids, get_investigation_for

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    investigation_id: str


def _out(r):
    return {"id": r["_id"], "investigation_id": r["investigation_id"], "investigation_ref": r["investigation_ref"],
            "filename": r["filename"], "sha256": r["sha256"], "created_at": r["created_at"], "created_by": r["created_by"]}


@router.post("", status_code=201)
def create(body: ReportIn, user=Depends(get_current_user), db=Depends(get_db)):
    inv = get_investigation_for(db, body.investigation_id, user)
    return _out(report_service.generate(db, inv, user))


@router.get("")
def list_(investigation_id: str | None = None, user=Depends(get_current_user), db=Depends(get_db)):
    q: dict = {}
    if investigation_id:
        get_investigation_for(db, investigation_id, user)
        q["investigation_id"] = investigation_id
    else:
        ids = accessible_investigation_ids(db, user)
        if ids is not None:
            q["investigation_id"] = {"$in": ids}
    return [_out(r) for r in db.reports.find(q).sort("created_at", -1).limit(200)]


@router.get("/{report_id}/download")
def download(report_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    r = db.reports.find_one({"_id": report_id})
    if not r:
        raise HTTPException(404, "Report not found")
    get_investigation_for(db, r["investigation_id"], user)
    if not re.fullmatch(r"[0-9a-f]{32}\.pdf", r["storage_key"]):
        raise HTTPException(404, "Report not found")
    p = get_settings().reports_path / r["storage_key"]
    if not p.exists():
        raise HTTPException(404, "Report file missing")
    return FileResponse(p, media_type="application/pdf", filename=r["filename"],
                        headers={"X-Content-Type-Options": "nosniff"})
