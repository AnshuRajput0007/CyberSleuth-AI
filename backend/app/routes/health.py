from datetime import datetime, timezone
from fastapi import APIRouter
from app.database import ping

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    return {
        "status": "ok",
        "database": "connected" if ping() else "unavailable",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
