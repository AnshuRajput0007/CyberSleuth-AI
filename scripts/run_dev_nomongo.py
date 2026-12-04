"""Run the API against an IN-MEMORY fake MongoDB (mongomock) - for trying the UI without installing MongoDB.
Data is lost when you stop it. Not for real investigations.
From backend/ with venv active:  python ..\\scripts\\run_dev_nomongo.py
"""
import os, secrets, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
import mongomock, uvicorn
from app.database import get_db
from app.database.indexes import ensure_indexes
from app.main import app

db = mongomock.MongoClient().cybersleuth
ensure_indexes(db)
app.dependency_overrides[get_db] = lambda: db
print("IN-MEMORY MODE: data will not persist.")
uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8000")))
