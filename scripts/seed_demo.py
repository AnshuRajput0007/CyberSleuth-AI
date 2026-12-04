"""Seed demonstration data THROUGH THE REAL API (backend must be running on API_URL).
python ..\\scripts\\seed_demo.py --email demo@example.com   (prompts for password)
Data is synthetic and for demonstration only.
"""
import argparse, getpass, os, sys
from pathlib import Path
import httpx

API = os.environ.get("API_URL", "http://localhost:8000")
ap = argparse.ArgumentParser(); ap.add_argument("--email", required=True); a = ap.parse_args()
pw = getpass.getpass("Password for demo user (min 10 chars; registers if new): ")
c = httpx.Client(base_url=API, timeout=30)
r = c.post("/auth/register", json={"email": a.email, "full_name": "Demo Investigator", "password": pw})
if r.status_code not in (201, 409):
    sys.exit(f"Register failed: {r.text}")
r = c.post("/auth/login", json={"email": a.email, "password": pw}); r.raise_for_status()
c.headers["Authorization"] = "Bearer " + r.json()["access_token"]
inv = c.post("/investigations", json={"title": "Demo: SSH intrusion on srv01",
             "description": "Synthetic demonstration case."}).json()
log = Path(__file__).resolve().parents[1] / "sample-data" / "sample_auth.log"
ev = c.post("/evidence", data={"investigation_id": inv["id"]}, files={"file": ("sample_auth.log", log.read_bytes())}).json()
print("Evidence SHA-256:", ev["sha256_original"])
print("Verify:", c.post(f"/evidence/{ev['id']}/verify").json()["result"])
res = c.post("/analysis/logs", json={"evidence_id": ev["id"]}).json()
print("Threats found:", [t["title"] for t in res["new_threats"]])
c.post("/analysis/phishing", json={"investigation_id": inv["id"], "url": "http://paypal-login.verify-account.top/@x",
       "sender": "support@bank-alerts.com", "subject": "Urgent: verify your account"})
c.patch(f"/investigations/{inv['id']}", json={"status": "UNDER INVESTIGATION"})
print("Report:", c.post("/reports", json={"investigation_id": inv["id"]}).json()["filename"])
print("Done. Log in to the frontend with", a.email)
