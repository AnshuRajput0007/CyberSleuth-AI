from pymongo import MongoClient
from pymongo.database import Database
from app.config import get_settings

_client: MongoClient | None = None


def get_client() -> MongoClient:
    global _client
    if _client is None:
        s = get_settings()
        _client = MongoClient(s.mongodb_uri, serverSelectionTimeoutMS=2000)
    return _client


def get_db() -> Database:
    return get_client()[get_settings().mongodb_db]


def ping() -> bool:
    try:
        get_client().admin.command("ping")
        return True
    except Exception:
        return False
