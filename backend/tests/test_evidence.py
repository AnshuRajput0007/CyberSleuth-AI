import hashlib
import threading
from app.services import custody
from app.services.storage import resolve_path
from tests.conftest import register_and_login

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def make_inv(client, auth):
    return client.post("/investigations", json={"title": "Case one"}, headers=auth).json()


def upload(client, auth, inv_id, name="auth.log", data=b"line1\nline2\n"):
    return client.post("/evidence", data={"investigation_id": inv_id},
                       files={"file": (name, data)}, headers=auth)


def test_upload_hash_metadata_and_first_custody_event(client, auth, db):
    inv = make_inv(client, auth)
    data = b"Failed password for root from 1.2.3.4\n"
    r = upload(client, auth, inv["id"], data=data)
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["sha256_original"] == hashlib.sha256(data).hexdigest()
    assert ev["status"] == "PENDING" and "storage_key" not in ev
    events = db.custody_events.find({"evidence_id": ev["id"]}).sort("sequence", 1)
    first = events[0]
    assert first["action"] == "UPLOAD" and first["sequence"] == 1 and first["previous_hash"] == custody.GENESIS
    assert db.investigations.find_one({"_id": inv["id"]})["evidence_ids"] == [ev["id"]]


def test_invalid_uploads(client, auth):
    inv = make_inv(client, auth)
    assert upload(client, auth, inv["id"], name="run.exe", data=b"MZ").status_code == 415
    assert upload(client, auth, inv["id"], name="fake.png", data=b"not a png").status_code == 400
    assert upload(client, auth, inv["id"], name="bad.json", data=b"{oops").status_code == 400
    assert upload(client, auth, inv["id"], name="empty.txt", data=b"").status_code == 400
    assert upload(client, auth, inv["id"], name="big.txt", data=b"a" * (1024 * 1024 + 1)).status_code == 413
    assert upload(client, auth, inv["id"], name="x.csv", data=b"a\x00b").status_code == 400
    assert upload(client, auth, inv["id"], name="ok.png", data=PNG).status_code == 201


def test_filename_sanitised_and_no_path_traversal(client, auth):
    inv = make_inv(client, auth)
    r = upload(client, auth, inv["id"], name="../../etc/pass wd<>.txt")
    assert r.status_code == 201 and "/" not in r.json()["filename"] and ".." not in r.json()["filename"][:2]
    for bad in ["../x.bin", "abc.bin", "/etc/passwd"]:
        try:
            resolve_path(bad); assert False
        except ValueError:
            pass


def test_download_and_authorization(client, auth):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"], data=b"hello evidence").json()
    r = client.get(f"/evidence/{ev['id']}/download", headers=auth)
    assert r.status_code == 200 and r.content == b"hello evidence"
    assert "attachment" in r.headers["content-disposition"]
    other = register_and_login(client, "o@example.com")
    assert client.get(f"/evidence/{ev['id']}/download", headers=other).status_code == 404
    assert client.get(f"/evidence/{ev['id']}", headers=other).status_code == 404
    assert client.post(f"/evidence/{ev['id']}/verify", headers=other).status_code == 404
    assert client.get("/evidence", headers=other).json() == []
    assert upload(client, other, inv["id"]).status_code == 404
    assert client.get(f"/evidence/{ev['id']}/download").status_code == 401


def test_verify_ok_then_tamper_detected(client, auth, db):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"], data=b"original content").json()
    r = client.post(f"/evidence/{ev['id']}/verify", headers=auth).json()
    assert r["result"] == "VERIFIED" and r["original_hash"] == ev["sha256_original"]
    # tamper with the stored file
    key = db.evidence.find_one({"_id": ev["id"]})["storage_key"]
    resolve_path(key).write_bytes(b"modified content")
    r = client.post(f"/evidence/{ev['id']}/verify", headers=auth).json()
    assert r["result"] == "TAMPERED"
    assert r["message"] == ("Evidence modification detected. The current file hash does not "
                            "match the original recorded hash.")
    doc = db.evidence.find_one({"_id": ev["id"]})
    assert doc["status"] == "TAMPERED" and doc["sha256_original"] == ev["sha256_original"]
    alerts = client.get("/alerts", headers=auth).json()
    assert len(alerts) == 1 and alerts[0]["severity"] == "CRITICAL" and alerts[0]["type"] == "EVIDENCE_TAMPERED"
    # repeat verification dedupes the alert
    client.post(f"/evidence/{ev['id']}/verify", headers=auth)
    alerts = client.get("/alerts", headers=auth).json()
    assert len(alerts) == 1 and alerts[0]["occurrences"] == 2
    actions = [e["action"] for e in db.custody_events.find({"evidence_id": ev["id"]}).sort("sequence", 1)]
    assert actions == ["UPLOAD", "VERIFICATION", "VERIFICATION_FAILURE", "VERIFICATION_FAILURE"]
    # acknowledge
    assert client.post(f"/alerts/{alerts[0]['id']}/acknowledge", headers=auth).json()["acknowledged"] is True


def test_missing_file_detected(client, auth, db):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"]).json()
    resolve_path(db.evidence.find_one({"_id": ev["id"]})["storage_key"]).unlink()
    assert client.post(f"/evidence/{ev['id']}/verify", headers=auth).json()["result"] == "MISSING"
    assert client.get(f"/evidence/{ev['id']}/download", headers=auth).status_code == 404


def test_custody_chain_valid_then_detects_tampering(client, auth, db):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"]).json()
    client.get(f"/evidence/{ev['id']}", headers=auth)
    client.get(f"/evidence/{ev['id']}/download", headers=auth)
    client.post(f"/evidence/{ev['id']}/verify", headers=auth)
    client.post(f"/evidence/{ev['id']}/archive", headers=auth)
    h = client.get(f"/evidence/{ev['id']}/custody", headers=auth).json()
    assert h["chain"]["valid"] is True and [e["action"] for e in h["events"]] == [
        "UPLOAD", "VIEW", "DOWNLOAD", "VERIFICATION", "ARCHIVAL"]
    # edit an event's remarks directly in the DB -> chain breaks
    db.custody_events.update_one({"evidence_id": ev["id"], "sequence": 2}, {"$set": {"remarks": "forged"}})
    c = client.get(f"/evidence/{ev['id']}/custody", headers=auth).json()["chain"]
    assert c["valid"] is False and c["broken_at_sequence"] == 2
    # delete an event from the middle -> chain breaks
    db.custody_events.update_one({"evidence_id": ev["id"], "sequence": 2}, {"$set": {"remarks": "Evidence record viewed"}})
    db.custody_events.delete_one({"evidence_id": ev["id"], "sequence": 3})
    assert custody.verify_chain(db, ev["id"])["valid"] is False


def test_concurrent_custody_appends_keep_chain_valid(client, auth, db):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"]).json()
    evidence = db.evidence.find_one({"_id": ev["id"]})
    errs = []

    def work():
        try:
            for _ in range(5):
                custody.append_event(db, evidence, "u", "VIEW", "concurrent")
        except Exception as e:
            errs.append(e)

    ts = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errs
    res = custody.verify_chain(db, ev["id"])
    assert res["valid"] and res["events"] == 31


def test_transfer(client, auth, db):
    inv = make_inv(client, auth)
    ev = upload(client, auth, inv["id"]).json()
    register_and_login(client, "second@example.com")
    r = client.post(f"/evidence/{ev['id']}/transfer", json={"to_user_email": "second@example.com"}, headers=auth)
    assert r.status_code == 200 and r.json()["custodian_id"] != ev["uploader_id"]
    assert client.post(f"/evidence/{ev['id']}/transfer", json={"to_user_email": "none@example.com"}, headers=auth).status_code == 404
