import os, tempfile
_tmp = tempfile.mkdtemp(prefix="cs_test_")
os.environ["UPLOAD_DIR"] = _tmp + "/uploads"
os.environ["REPORTS_DIR"] = _tmp + "/reports"
os.environ["MAX_UPLOAD_MB"] = "1"
os.environ["MODEL_DIR"] = _tmp + "/models"
os.environ["JWT_SECRET"] = "test-secret-not-for-production-0123456789abcdef"
import mongomock
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db
from app.database.indexes import ensure_indexes


@pytest.fixture(autouse=True)
def _reset_ratelimit():
    from app.utils import ratelimit
    ratelimit.reset()
    yield


@pytest.fixture
def db():
    d = mongomock.MongoClient().db
    ensure_indexes(d)
    return d


@pytest.fixture
def client(db):
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def register_and_login(client, email="a@example.com", password="Str0ng-pass-123"):
    r = client.post("/auth/register", json={"email": email, "full_name": "Test User", "password": password})
    assert r.status_code == 201, r.text
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def auth(client):
    return register_and_login(client)
