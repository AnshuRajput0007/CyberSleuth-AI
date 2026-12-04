from pymongo.database import Database


def ensure_indexes(db: Database) -> None:
    db.users.create_index("email", unique=True)
    db.investigations.create_index("investigation_id", unique=True)
    db.investigations.create_index([("owner_id", 1), ("created_at", -1)])
    db.investigations.create_index("status")
