"""Tests de la couche HTTP (FastAPI). Ignores automatiquement si fastapi ou httpx sont absents."""

from urllib.parse import quote

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from conftest import make_env, make_key  # noqa: E402
from vpn_manager.api import create_app  # noqa: E402
from vpn_manager.iam import Identity  # noqa: E402

KEY = {"X-API-Key": "secret"}
K = make_key


def body(n=1, iam="josue", device="PC maison", profile="user"):
    return {"iam_id": iam, "public_key": K(n), "device_name": device, "profile": profile}


@pytest.fixture
def lab(env):
    with TestClient(create_app(env.rt)) as client:
        yield client, env


@pytest.fixture
def strict(strict_env):
    e = strict_env
    e.iam.tokens.update(
        {
            "t-josue": Identity("josue"),
            "t-hussel": Identity("hussel"),
            "t-root": Identity("root", frozenset({"vpn-admin"})),
        }
    )
    with TestClient(create_app(e.rt)) as client:
        yield client, e


def bearer(token):
    return {**KEY, "Authorization": f"Bearer {token}"}


# ------------------------------------------------------------------ mode laboratoire (IAM desactive)


def test_health_needs_no_authentication(lab):
    client, _ = lab
    data = client.get("/health").json()
    assert data["status"] == "ok" and data["iam_enabled"] is False and data["active"] is True


def test_service_key_is_required(lab):
    client, _ = lab
    for headers in ({}, {"X-API-Key": "faux"}):
        r = client.get("/peers", headers=headers)
        assert r.status_code == 401 and r.json()["error"] == "invalid_api_key"
    assert client.post("/peers", json=body()).status_code == 401
    assert client.get("/metrics").status_code == 401


def test_enrol_returns_client_config_without_private_key(lab):
    client, e = lab
    r = client.post("/peers", json=body(), headers=KEY)
    assert r.status_code == 201
    data = r.json()
    assert data["peer"]["tunnel_ip"] == "10.8.0.2" and data["peer"]["status"] == "active"
    assert "PrivateKey = COLLER_VOTRE_CLE_PRIVEE_ICI" in data["config"]["text"]
    assert data["config"]["suggested_filename"] == "vpn-user-PC-maison.conf"
    assert data["config"]["endpoint"] == "56.228.102.242:51820"
    assert K(1) in e.wg.keys("wg-user")


def test_error_format_and_codes(lab):
    client, _ = lab
    assert client.post("/peers", json=body(), headers=KEY).status_code == 201
    r = client.post("/peers", json=body(device="autre"), headers=KEY)
    assert r.status_code == 409 and r.json()["error"] == "key_already_enrolled" and "message" in r.json()
    r = client.post("/peers", json={**body(2), "public_key": "x"}, headers=KEY)
    assert r.status_code == 422 and r.json()["error"] == "invalid_public_key"
    assert client.post("/peers", json={"iam_id": "a"}, headers=KEY).status_code == 422  # champs manquants
    assert client.post("/peers", json={**body(2), "extra": 1}, headers=KEY).status_code == 422


def test_list_endpoints(lab):
    client, _ = lab
    client.post("/peers", json=body(1, device="a"), headers=KEY)
    client.post("/peers", json=body(2, iam="stevinie", device="a"), headers=KEY)
    client.delete(f"/peers/{quote(K(2), safe='')}", headers=KEY)
    assert [p["iam_id"] for p in client.get("/peers", headers=KEY).json()] == ["josue"]
    assert len(client.get("/peers?status=all", headers=KEY).json()) == 2
    assert client.get("/peers/josue", headers=KEY).json()[0]["device_name"] == "a"
    assert client.get("/peers/stevinie", headers=KEY).json() == []
    assert len(client.get("/peers/stevinie?status=all", headers=KEY).json()) == 1


@pytest.mark.parametrize("n", [255, 251])  # cles contenant '/' (255) et '+' (251) en base64
def test_keys_with_slash_or_plus_work_in_the_path(lab, n):
    client, e = lab
    assert ("/" in K(n)) or ("+" in K(n))
    for path in (K(n), quote(K(n), safe="")):  # brute, puis encodee en pourcentage
        assert client.post("/peers", json=body(n), headers=KEY).status_code == 201
        r = client.delete(f"/peers/{path}", headers=KEY)
        assert r.status_code == 200, path
        assert r.json() == {"status": "revoked", "public_key": K(n), "iam_id": "josue", "enforced": True}
    assert e.wg.keys("wg-user") == set()


def test_renew_and_revoke(lab):
    client, e = lab
    client.post("/peers", json=body(), headers=KEY)
    r = client.put(f"/peers/{K(1)}", json={"new_public_key": K(2)}, headers=KEY)
    assert r.status_code == 200 and r.json()["peer"]["tunnel_ip"] == "10.8.0.2"
    assert e.wg.keys("wg-user") == {K(2)}
    assert client.put(f"/peers/{K(1)}", json={"new_public_key": K(3)}, headers=KEY).status_code == 404
    r = client.delete(f"/peers/{K(2)}", headers=KEY)
    assert r.json()["enforced"] is True and e.wg.keys("wg-user") == set()
    assert client.delete(f"/peers/{K(2)}", headers=KEY).json()["error"] == "peer_not_found"


def test_iam_events_revoke_every_device(lab):
    client, e = lab
    client.post("/peers", json=body(1, device="a"), headers=KEY)
    client.post("/peers", json=body(2, device="b"), headers=KEY)
    r = client.post("/events", json={"type": "account.suspended", "iam_id": "josue"}, headers=KEY)
    assert r.json() == {"iam_id": "josue", "revoked": 2, "not_enforced": 0}
    assert e.wg.keys("wg-user") == set()
    assert client.post("/events", json={"type": "nope", "iam_id": "josue"}, headers=KEY).status_code == 422


def test_metrics_endpoint(lab):
    client, _ = lab
    client.post("/peers", json=body(), headers=KEY)
    r = client.get("/metrics", headers=KEY)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert 'vpn_peers_active{profile="user"} 1' in r.text


def test_replica_and_fingerprint_endpoints(tmp_path):
    active = make_env(tmp_path, name="a.db", ha={"enabled": True, "role": "active", "peer_url": "http://p:1"})
    passive = make_env(tmp_path, name="p.db", ha={"enabled": True, "role": "passive", "peer_url": "http://a:1"})
    active.svc.enrol("josue", K(1), "pc", "user")
    snapshot = active.db.snapshot_bytes()
    with TestClient(create_app(passive.rt)) as p, TestClient(create_app(active.rt)) as a:
        assert p.put("/internal/replica", content=snapshot).status_code == 401
        assert p.put("/internal/replica", content=snapshot, headers=KEY).status_code == 204
        assert passive.wg.keys("wg-user") == {K(1)}
        assert p.put("/internal/replica", content=b"junk", headers=KEY).json()["error"] == "invalid_snapshot"
        assert a.put("/internal/replica", content=snapshot, headers=KEY).status_code == 409
        assert (
            a.get("/internal/fingerprint", headers=KEY).json()["fingerprint"]
            == p.get("/internal/fingerprint", headers=KEY).json()["fingerprint"]
        )
        assert p.post("/peers", json=body(2, device="b"), headers=KEY).status_code == 503


# ------------------------------------------------------------------ mode strict (IAM actif)


def test_strict_mode_requires_login(strict):
    client, _ = strict
    assert client.get("/health").json()["iam_enabled"] is True
    r = client.post("/peers", json=body(), headers=KEY)
    assert r.status_code == 401 and r.json()["error"] == "login_required"
    r = client.post("/peers", json=body(), headers=bearer("inconnu"))
    assert r.status_code == 401 and r.json()["error"] == "invalid_token"
    assert client.post("/peers", json=body(), headers=bearer("t-josue")).status_code == 201


def test_strict_mode_users_only_act_on_their_own_account(strict):
    client, e = strict
    r = client.post("/peers", json=body(1, iam="hussel"), headers=bearer("t-josue"))
    assert r.status_code == 403 and r.json()["error"] == "not_account_owner"
    client.post("/peers", json=body(1), headers=bearer("t-josue"))
    assert client.get("/peers/josue", headers=bearer("t-hussel")).status_code == 403
    assert client.get("/peers/josue", headers=bearer("t-josue")).status_code == 200
    assert client.delete(f"/peers/{K(1)}", headers=bearer("t-hussel")).status_code == 403
    assert client.put(f"/peers/{K(1)}", json={"new_public_key": K(2)}, headers=bearer("t-hussel")).status_code == 403
    assert e.wg.keys("wg-user") == {K(1)}
    assert client.delete(f"/peers/{K(1)}", headers=bearer("t-root")).status_code == 200  # administrateur


def test_strict_mode_checks_rights_with_the_iam(strict):
    client, _ = strict
    r = client.post("/peers", json=body(1, profile="admin"), headers=bearer("t-josue"))
    assert r.status_code == 403 and r.json()["error"] == "profile_not_allowed"


def test_strict_mode_service_only_endpoints_need_only_the_service_key(strict):
    client, _ = strict
    assert client.get("/peers", headers=KEY).status_code == 200
    assert client.post("/events", json={"type": "account.deleted", "iam_id": "josue"}, headers=KEY).status_code == 200


def test_strict_mode_reports_iam_outage_as_503(strict):
    client, e = strict
    e.iam.down = True
    r = client.post("/peers", json=body(), headers=bearer("t-josue"))
    assert r.status_code == 503 and r.json()["error"] == "iam_unavailable"
