from pydantic import BaseModel, ConfigDict, Field


class EvidenceOut(BaseModel):
    id: str
    investigation_id: str
    filename: str
    content_type: str
    size_bytes: int
    sha256_original: str
    status: str
    uploader_id: str
    custodian_id: str
    uploaded_at: str
    last_verified_at: str | None = None
    last_computed_hash: str | None = None
    archived: bool


class VerifyOut(BaseModel):
    evidence_id: str
    result: str
    original_hash: str
    current_hash: str | None
    verified_at: str
    message: str


class TransferIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to_user_email: str
    remarks: str = Field(default="", max_length=500)


class CustodyEventOut(BaseModel):
    event_id: str
    evidence_id: str
    investigation_id: str
    user_id: str
    action: str
    timestamp: str
    remarks: str
    sequence: int
    previous_hash: str
    current_hash: str


def ev_out(d: dict) -> EvidenceOut:
    return EvidenceOut(
        id=d["_id"], investigation_id=d["investigation_id"], filename=d["filename"],
        content_type=d["content_type"], size_bytes=d["size_bytes"],
        sha256_original=d["sha256_original"], status=d["status"],
        uploader_id=d["uploader_id"], custodian_id=d["custodian_id"],
        uploaded_at=d["uploaded_at"], last_verified_at=d.get("last_verified_at"),
        last_computed_hash=d.get("last_computed_hash"), archived=d.get("archived", False))
