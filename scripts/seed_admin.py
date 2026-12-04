"""Create an admin account directly in MongoDB (no API path can create admins).
Run from backend/ with the venv active:  python ..\\scripts\\seed_admin.py --email you@example.com
"""
import argparse, getpass, sys
from pathlib import Path
from uuid import uuid4
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.database import get_db
from app.database.indexes import ensure_indexes
from app.utils.security import hash_password
from app.utils.time import utcnow_iso

ap = argparse.ArgumentParser(); ap.add_argument("--email", required=True); ap.add_argument("--name", default="Administrator")
a = ap.parse_args()
pw = getpass.getpass("Admin password (min 10 chars): ")
if len(pw) < 10:
    sys.exit("Password too short")
db = get_db(); ensure_indexes(db)
email = a.email.strip().lower()
if db.users.find_one({"email": email}):
    db.users.update_one({"email": email}, {"$set": {"role": "admin"}}); print("Existing user promoted to admin")
else:
    db.users.insert_one({"_id": uuid4().hex, "email": email, "full_name": a.name, "password_hash": hash_password(pw),
                         "role": "admin", "is_active": True, "created_at": utcnow_iso()}); print("Admin created")
