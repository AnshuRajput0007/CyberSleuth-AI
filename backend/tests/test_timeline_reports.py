from tests.conftest import register_and_login
from tests.test_analysis import inv_of, ssh_lines, up
from app.services.storage import resolve_path


def build_case(client, auth, db):
    inv = inv_of(client, auth)
    ev = up(client, auth, inv["id"], "auth.log", "\n".join(ssh_lines("10.0.0.9", "admin", 12, ok_last=True)).encode())
    client.post("/analysis/logs", json={"evidence_id": ev["id"]}, headers=auth)
    client.post(f"/evidence/{ev['id']}/verify", headers=auth)
    resolve_path(db.evidence.find_one({"_id": ev["id"]})["storage_key"]).write_bytes(b"tampered")
    client.post(f"/evidence/{ev['id']}/verify", headers=auth)
    return inv, ev


def test_timeline_is_chronological_utc_and_complete(client, auth, db):
    inv, _ = build_case(client, auth, db)
    t = client.get(f"/investigations/{inv['id']}/timeline", headers=auth).json()
    cats = {e["category"] for e in t["events"]}
    assert {"INVESTIGATION", "EVIDENCE", "INTEGRITY", "THREAT", "ALERT", "LOG_ACTIVITY"} <= cats
    from app.services.logs import parse_ts
    stamps = [parse_ts(e["timestamp"]) for e in t["events"]]
    assert stamps == sorted(stamps) and all(s is not None for s in stamps)
    assert all(e["timestamp"].endswith("+00:00") for e in t["events"])
    other = register_and_login(client, "n@example.com")
    assert client.get(f"/investigations/{inv['id']}/timeline", headers=other).status_code == 404


def test_risk_reflects_threats_and_tampering(client, auth, db):
    inv, _ = build_case(client, auth, db)
    r = client.get(f"/investigations/{inv['id']}/risk", headers=auth).json()
    assert r["risk_level"] in ("HIGH", "CRITICAL") and r["evidence_compromised"] == 1
    empty = inv_of(client, auth)
    assert client.get(f"/investigations/{empty['id']}/risk", headers=auth).json()["risk_level"] == "LOW"


def test_pdf_report_generation_download_and_authz(client, auth, db):
    inv, ev = build_case(client, auth, db)
    r = client.post("/reports", json={"investigation_id": inv["id"]}, headers=auth)
    assert r.status_code == 201, r.text
    rep = r.json()
    d = client.get(f"/reports/{rep['id']}/download", headers=auth)
    assert d.status_code == 200 and d.content.startswith(b"%PDF") and d.headers["content-type"] == "application/pdf"
    import hashlib
    assert hashlib.sha256(d.content).hexdigest() == rep["sha256"]
    assert len(client.get("/reports", headers=auth).json()) == 1
    other = register_and_login(client, "r@example.com")
    assert client.get(f"/reports/{rep['id']}/download", headers=other).status_code == 404
    assert client.post("/reports", json={"investigation_id": inv["id"]}, headers=other).status_code == 404
    # report contains real DB content
    from pypdf import PdfReader
    import io
    text = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(d.content)).pages)
    assert inv["investigation_id"] in text and ev["sha256_original"][:16] in text and "TAMPERED" in text
    assert "Recommendations" in text and "BRUTE_FORCE" in text


def test_dashboard_stats_real_and_empty(client, auth, db):
    s = client.get("/dashboard/stats", headers=auth).json()
    assert s["investigations"]["total"] == 0 and s["evidence"]["total"] == 0 and s["recent_activity"] == []
    build_case(client, auth, db)
    s = client.get("/dashboard/stats", headers=auth).json()
    assert s["investigations"] == {**s["investigations"], "total": 1, "open": 1}
    assert s["evidence"]["tampered"] == 1 and s["threats"]["total"] >= 2
    assert s["alerts"]["critical_unacknowledged"] >= 1 and s["recent_security_events"]
    assert client.get("/dashboard/stats").status_code == 401
    other = register_and_login(client, "d@example.com")
    assert client.get("/dashboard/stats", headers=other).json()["investigations"]["total"] == 0
