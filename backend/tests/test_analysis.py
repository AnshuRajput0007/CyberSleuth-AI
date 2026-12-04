import importlib.util
from pathlib import Path
import pytest
from app.ml import registry
from app.ml.features import url_features
from app.services import log_analysis, logs, phishing


def inv_of(client, auth):
    return client.post("/investigations", json={"title": "Analysis case"}, headers=auth).json()


def up(client, auth, inv_id, name, data):
    r = client.post("/evidence", data={"investigation_id": inv_id}, files={"file": (name, data)}, headers=auth)
    assert r.status_code == 201, r.text
    return r.json()


def ssh_lines(ip, user, n, start_sec=0, ok_last=False):
    out = []
    for i in range(n):
        s = start_sec + i * 5
        out.append(f"Mar 10 10:{s // 60:02d}:{s % 60:02d} srv sshd[1]: Failed password for {user} from {ip} port 22 ssh2")
    if ok_last:
        s = start_sec + n * 5
        out.append(f"Mar 10 10:{s // 60:02d}:{s % 60:02d} srv sshd[1]: Accepted password for {user} from {ip} port 22 ssh2")
    return out


# ---------- phishing ----------
def test_url_features_basic():
    f = url_features("http://192.168.1.5/login@x")
    assert f["has_ip_host"] == 1 and f["has_at"] == 1 and f["is_https"] == 0


def test_phishing_rules_flag_and_explain():
    r = phishing.analyze(url="http://paypal-secure-login.example.xyz/verify?id=1")
    assert r["analysis_source"] == "rule_based_heuristic" and r["score"] >= 40
    assert any(i["id"] == "brand_impersonation" for i in r["indicators"])
    assert "not a trained ML model" in r["explanation"]
    assert r["ml_prediction"]["available"] is False


def test_phishing_benign_url_low_score():
    assert phishing.analyze(url="https://www.python.org/downloads/")["score"] < 25


def test_phishing_email_signals():
    r = phishing.analyze(sender="support@bank-alerts.com", subject="Urgent: verify your account",
                         body='Dear customer, verify your password within 24 hours: <a href="http://evil.test/x">https://mybank.com</a>')
    ids = {i["id"] for i in r["indicators"]}
    assert {"credential_request", "urgency", "generic_greeting", "display_href_mismatch", "sender_link_mismatch"} <= ids
    assert r["verdict"] in ("SUSPICIOUS", "LIKELY_PHISHING")


def test_phishing_endpoint_creates_threat_and_alert(client, auth):
    inv = inv_of(client, auth)
    r = client.post("/analysis/phishing", json={"investigation_id": inv["id"],
                    "url": "http://paypal-login.verify-account.top/@x"}, headers=auth)
    assert r.status_code == 200 and r.json()["threat"]["type"] == "PHISHING"
    assert r.json()["threat"]["confidence"] is None
    assert len(client.get("/threats", headers=auth).json()) == 1
    assert client.post("/analysis/phishing", json={"investigation_id": inv["id"]}, headers=auth).status_code == 422
    benign = client.post("/analysis/phishing", json={"investigation_id": inv["id"], "url": "https://www.python.org"}, headers=auth)
    assert benign.json()["threat"] is None


# ---------- logs ----------
def test_parse_formats():
    p = logs.parse_log("\n".join(ssh_lines("1.2.3.4", "root", 2)), "a.log")
    assert len(p["events"]) == 2 and p["events"][0]["success"] is False and p["events"][0]["ts"].tzinfo
    c = logs.parse_log("timestamp,src_ip,username,result\n2024-01-01T10:00:00Z,5.5.5.5,bob,failed\n", "a.csv")
    assert c["events"][0]["ip"] == "5.5.5.5" and c["events"][0]["success"] is False
    j = logs.parse_log('[{"time":"2024-01-01T10:00:00+05:30","ip":"6.6.6.6","user":"al","status":"success"}]', "a.json")
    assert j["events"][0]["success"] is True and j["events"][0]["ts"].hour == 4  # converted to UTC
    a = logs.parse_log('9.9.9.9 - - [10/Mar/2024:13:55:36 +0000] "POST /wp-login.php HTTP/1.1" 401 12', "access.log")
    assert a["events"][0]["success"] is False and a["events"][0]["status_code"] == 401


def test_bruteforce_and_success_after_failures():
    lines = ssh_lines("10.0.0.9", "admin", 12, ok_last=True) + ssh_lines("10.0.0.7", "bob", 2)
    f = log_analysis.analyze_events(logs.parse_log("\n".join(lines), "x.log")["events"], lines)
    rules = {x["rule_id"] for x in f}
    assert "BRUTE_FORCE_IP" in rules and "SUCCESS_AFTER_FAILURES" in rules
    assert not any(x["details"].get("ip") == "10.0.0.7" for x in f)  # only 2 failures: not flagged


def test_spraying_multi_ip_malware_ddos():
    lines = [f"Mar 10 10:00:{i:02d} s sshd[1]: Failed password for user{i} from 8.8.8.8 port 1 ssh2" for i in range(6)]
    lines += [f"Mar 10 11:0{i}:00 s sshd[1]: Accepted password for carol from 7.7.7.{i} port 1 ssh2" for i in range(3)]
    lines += ["powershell.exe -nop -enc SQBFAFgA", "something with mimikatz sekurlsa"]
    f = log_analysis.analyze_events(logs.parse_log("\n".join(lines), "x.log")["events"], lines)
    rules = {x["rule_id"] for x in f}
    assert {"PASSWORD_SPRAYING", "USER_MULTI_IP", "MALWARE_INDICATOR"} <= rules
    web = [f'1.1.1.1 - - [10/Mar/2024:13:55:{i % 60:02d} +0000] "GET /index.html HTTP/1.1" 200 5' for i in range(120)]
    f2 = log_analysis.analyze_events(logs.parse_log("\n".join(web[:60] + web[:60]), "a.log")["events"])
    assert any(x["rule_id"] == "HTTP_FLOOD_IP" and x["type"] == "DDOS" for x in f2)


def test_analyze_logs_endpoint_end_to_end(client, auth, db):
    inv = inv_of(client, auth)
    data = "\n".join(ssh_lines("10.0.0.9", "admin", 12, ok_last=True)).encode()
    ev = up(client, auth, inv["id"], "auth.log", data)
    r = client.post("/analysis/logs", json={"evidence_id": ev["id"]}, headers=auth).json()
    assert r["evidence_integrity"] == "MATCHES_ORIGINAL_HASH" and r["summary"]["events_parsed"] == 13
    assert r["ml_anomaly"]["available"] is False
    types = {t["type"] for t in r["new_threats"]}
    assert {"BRUTE_FORCE", "SUSPICIOUS_LOGIN"} <= types
    again = client.post("/analysis/logs", json={"evidence_id": ev["id"]}, headers=auth).json()
    assert again["new_threats"] == [] and len(again["already_recorded_threats"]) == len(r["new_threats"])  # deduped
    assert db.investigations.find_one({"_id": inv["id"]})["threat_ids"]
    assert any(a["type"] == "THREAT_DETECTED" for a in client.get("/alerts", headers=auth).json())
    first_threat = r["new_threats"][0]
    got = client.get(f"/threats/{first_threat['id']}", headers=auth)
    assert got.status_code == 200 and got.json()["confidence"] is None
    assert client.get("/threats?severity=high", headers=auth).status_code == 200


def test_analysis_flags_tampered_evidence_and_isolation(client, auth, db):
    from app.services.storage import resolve_path
    from tests.conftest import register_and_login
    inv = inv_of(client, auth)
    ev = up(client, auth, inv["id"], "auth.log", b"\n".join(x.encode() for x in ssh_lines("1.1.1.1", "a", 6)))
    resolve_path(db.evidence.find_one({"_id": ev["id"]})["storage_key"]).write_bytes(b"changed")
    assert client.post("/analysis/logs", json={"evidence_id": ev["id"]}, headers=auth).json()["evidence_integrity"] == "HASH_MISMATCH_RESULTS_UNRELIABLE"
    other = register_and_login(client, "z@example.com")
    assert client.post("/analysis/logs", json={"evidence_id": ev["id"]}, headers=other).status_code == 404
    assert client.get("/threats", headers=other).json() == []
    pdf = up(client, auth, inv["id"], "doc.pdf", b"%PDF-1.4 x")
    assert client.post("/analysis/logs", json={"evidence_id": pdf["id"]}, headers=auth).status_code == 400


# ---------- ML interfaces ----------
def test_models_endpoint_reports_unavailable(client, auth):
    registry.clear_cache()
    m = client.get("/analysis/models", headers=auth).json()
    assert m["phishing_url"]["available"] is False and m["threat_classifier"]["available"] is False


def test_training_pipeline_mechanics_and_shap(tmp_path):
    """Verifies the pipeline runs end to end on a tiny SYNTHETIC set. The metrics here mean nothing."""
    import csv
    from app.config import get_settings
    rows = [(f"https://site{i}.com/page", 0) for i in range(30)] + \
           [(f"http://192.168.0.{i}/login@verify-account?a=1&b=2", 1) for i in range(30)]
    data = tmp_path / "toy.csv"
    with open(data, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["url", "label"]); w.writerows(rows)
    spec = importlib.util.spec_from_file_location("tp", Path(__file__).resolve().parents[2] / "ml/training/train_phishing.py")
    tp = importlib.util.module_from_spec(spec); spec.loader.exec_module(tp)
    out = get_settings().model_path
    meta = tp.train(str(data), str(out))
    try:
        assert (out / "phishing_url.joblib").exists() and meta["dataset"]["rows"] == 60 and "caveat" in meta
        registry.clear_cache()
        pred = registry.predict_phishing_url("http://10.1.1.1/login@x?a=1&b=2")
        assert pred["available"] and 0 <= pred["probability_phishing"] <= 1
        assert pred["shap"]["available"] and len(pred["shap"]["top_features"]) > 0
    finally:
        for f in out.glob("phishing_url.*"):
            f.unlink()
        registry.clear_cache()
