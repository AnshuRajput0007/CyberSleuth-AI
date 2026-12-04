from pymongo.database import Database


def ensure_indexes(db: Database) -> None:
    db.users.create_index("email", unique=True)
    db.investigations.create_index("investigation_id", unique=True)
    db.investigations.create_index([("owner_id", 1), ("created_at", -1)])
    db.investigations.create_index("status")
    db.evidence.create_index([("investigation_id", 1), ("uploaded_at", -1)])
    db.evidence.create_index("sha256_original")
    # Concurrency control for the custody hash chain
    db.custody_events.create_index([("evidence_id", 1), ("sequence", 1)], unique=True)
    db.threats.create_index([("investigation_id", 1), ("created_at", -1)])
    db.alerts.create_index([("owner_id", 1), ("acknowledged", 1), ("created_at", -1)])
    db.reports.create_index([("investigation_id", 1), ("created_at", -1)])
