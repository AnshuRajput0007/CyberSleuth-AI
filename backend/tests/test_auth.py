from app.utils.security import create_access_token
from tests.conftest import register_and_login


def test_register_stores_hashed_password_and_forces_role(client, db):
    r = client.post("/auth/register", json={"email": "X@Example.com", "full_name": "X", "password": "Str0ng-pass-123"})
    assert r.status_code == 201
    assert r.json()["role"] == "investigator"
    u = db.users.find_one({"email": "x@example.com"})
    assert u["password_hash"] != "Str0ng-pass-123" and u["password_hash"].startswith("$argon2")


def test_cannot_self_assign_admin(client):
    r = client.post("/auth/register", json={"email": "b@example.com", "full_name": "B",
                                            "password": "Str0ng-pass-123", "role": "admin"})
    assert r.status_code == 422


def test_duplicate_email_and_weak_password(client):
    body = {"email": "c@example.com", "full_name": "C", "password": "Str0ng-pass-123"}
    assert client.post("/auth/register", json=body).status_code == 201
    assert client.post("/auth/register", json=body).status_code == 409
    body2 = {"email": "d@example.com", "full_name": "D", "password": "short"}
    assert client.post("/auth/register", json=body2).status_code == 422


def test_login_failures_are_generic(client):
    register_and_login(client)
    r1 = client.post("/auth/login", json={"email": "a@example.com", "password": "wrong-password"})
    r2 = client.post("/auth/login", json={"email": "nobody@example.com", "password": "wrong-password"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()


def test_me_requires_valid_token(client, auth):
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.get("/auth/me", headers=auth).json()["email"] == "a@example.com"


def test_expired_token_rejected(client, auth, db):
    uid = db.users.find_one({})["_id"]
    expired = create_access_token(uid, "investigator", minutes=-1)
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_login_rate_limited(client):
    body = {"email": "nobody@example.com", "password": "wrong-password"}
    codes = [client.post("/auth/login", json=body).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
