from tests.conftest import register_and_login


def make(client, auth, title="Phishing campaign"):
    r = client.post("/investigations", json={"title": title, "description": "d"}, headers=auth)
    assert r.status_code == 201, r.text
    return r.json()


def test_requires_auth(client):
    assert client.get("/investigations").status_code == 401
    assert client.post("/investigations", json={"title": "abc"}).status_code == 401


def test_create_get_list_update(client, auth):
    inv = make(client, auth)
    assert inv["status"] == "OPEN" and inv["investigation_id"].startswith("INV-")
    assert inv["history"][0]["action"] == "CREATED"
    assert client.get(f"/investigations/{inv['id']}", headers=auth).json()["title"] == "Phishing campaign"
    assert len(client.get("/investigations", headers=auth).json()) == 1
    r = client.patch(f"/investigations/{inv['id']}", json={"status": "UNDER INVESTIGATION"}, headers=auth)
    assert r.status_code == 200 and r.json()["status"] == "UNDER INVESTIGATION"
    assert r.json()["history"][-1]["action"] == "UPDATED"


def test_unique_ids(client, auth):
    assert make(client, auth)["investigation_id"] != make(client, auth)["investigation_id"]


def test_invalid_status_rejected(client, auth):
    inv = make(client, auth)
    assert client.patch(f"/investigations/{inv['id']}", json={"status": "HACKED"}, headers=auth).status_code == 422
    assert client.patch(f"/investigations/{inv['id']}", json={"owner_id": "x"}, headers=auth).status_code == 422


def test_ownership_isolation(client, auth):
    inv = make(client, auth)
    other = register_and_login(client, "other@example.com")
    assert client.get(f"/investigations/{inv['id']}", headers=other).status_code == 404
    assert client.patch(f"/investigations/{inv['id']}", json={"title": "stolen"}, headers=other).status_code == 404
    assert client.delete(f"/investigations/{inv['id']}", headers=other).status_code == 404
    assert client.get("/investigations", headers=other).json() == []


def test_admin_can_see_all(client, auth, db):
    inv = make(client, auth)
    admin = register_and_login(client, "admin@example.com")
    db.users.update_one({"email": "admin@example.com"}, {"$set": {"role": "admin"}})
    assert client.get(f"/investigations/{inv['id']}", headers=admin).status_code == 200
    assert len(client.get("/investigations", headers=admin).json()) == 1


def test_archive_is_soft_delete(client, auth):
    inv = make(client, auth)
    r = client.delete(f"/investigations/{inv['id']}", headers=auth)
    assert r.json()["archived"] is True and r.json()["history"][-1]["action"] == "ARCHIVED"
    assert client.get("/investigations", headers=auth).json() == []
    assert len(client.get("/investigations?include_archived=true", headers=auth).json()) == 1
