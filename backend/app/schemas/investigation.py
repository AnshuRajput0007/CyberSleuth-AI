from enum import Enum
from pydantic import BaseModel, ConfigDict, Field


class Status(str, Enum):
    OPEN = "OPEN"
    UNDER_INVESTIGATION = "UNDER INVESTIGATION"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class InvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)


class InvestigationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: Status | None = None


class HistoryEntry(BaseModel):
    timestamp: str
    user_id: str
    action: str
    details: dict = {}


class InvestigationOut(BaseModel):
    id: str
    investigation_id: str
    title: str
    description: str
    status: str
    owner_id: str
    archived: bool
    created_at: str
    updated_at: str
    history: list[HistoryEntry]
    evidence_ids: list[str] = []
    threat_ids: list[str] = []


def inv_out(d: dict) -> InvestigationOut:
    return InvestigationOut(
        id=d["_id"], investigation_id=d["investigation_id"], title=d["title"],
        description=d["description"], status=d["status"], owner_id=d["owner_id"],
        archived=d["archived"], created_at=d["created_at"], updated_at=d["updated_at"],
        history=d["history"], evidence_ids=d.get("evidence_ids", []),
        threat_ids=d.get("threat_ids", []))
