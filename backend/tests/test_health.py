from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_endpoint_responds():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["database"] in ("connected", "unavailable")
    assert body["timestamp_utc"].endswith("+00:00")


def test_cors_rejects_unknown_origin():
    r = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in r.headers
