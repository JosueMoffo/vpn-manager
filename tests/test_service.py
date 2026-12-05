import logging

import pytest

from conftest import events, make_env, make_key
from vpn_manager.errors import (
    AccessDenied,
    Conflict,
    IamUnavailable,
    NotActiveNode,
    NotFound,
    ValidationFailed,
    WireGuardError,
)
from vpn_manager.service import PLACEHOLDER_KEY

K = make_key


def enrol(e, n=1, iam="josue", device="PC maison", profile="user"):
    return e.svc.enrol(iam, K(n), device, profile)


# ------------------------------------------------------------------ enrolement


def test_enrol_happy_path(env, caplog):
    caplog.set_level(logging.INFO)
    peer, cfg = enrol(env)
    assert peer.address == "10.8.0.2"  # .1 est reserve (serveur)
    assert peer.interface == "wg-user" and peer.status == "active"
    assert peer.expires_at == env.clock() + 90 * 86400
    live = env.wg.dump("wg-user")
    assert [(p.public_key, p.allowed_ips) for p in live] == [(K(1), ("10.8.0.2/32",))]
    assert env.db.get_active_by_key(K(1)) == peer
    ev = events(caplog, event="peer.enrolled")[0]
    assert ev["iam_id"] == "josue" and ev["tunnel_ip"] == "10.8.0.2" and ev["key"] == K(1)[:8]
    assert K(1) not in str(ev)  # cle jamais journalisee en entier
    assert ev["expires_at"].endswith("Z")


def test_client_config_content(env):
    _, cfg = enrol(env)
    assert cfg.text == (
        "[Interface]\n"
        f"PrivateKey = {PLACEHOLDER_KEY}\n"
        "Address = 10.8.0.2/32\n"
        "DNS = 10.30.4.12\n"
        "MTU = 1380\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {env.wg.server_public_key('wg-user')}\n"
        "Endpoint = 56.228.102.242:51820\n"
        "AllowedIPs = 10.0.0.0/8\n"
        "PersistentKeepalive = 25\n"
    )
    assert cfg.endpoint == "56.228.102.242:51820"


def test_client_config_optional_lines_omitted(tmp_path):
    e = make_env(tmp_path, client={"endpoint_host": "vpn.example.org", "dns": [], "keepalive": 0})
    _, cfg = e.svc.enrol("josue", K(1), "pc", "user")
    assert "DNS" not in cfg.text and "PersistentKeepalive" not in cfg.text
    assert "Endpoint = vpn.example.org:51820" in cfg.text


def test_addresses_are_sequential_and_reused_after_revocation(env):
    p1, _ = enrol(env, 1, device="a")
    p2, _ = enrol(env, 2, device="b")
    assert (p1.address, p2.address) == ("10.8.0.2", "10.8.0.3")
    env.svc.revoke(K(1), "test")
    p3, _ = enrol(env, 3, device="c")
    assert p3.address == "10.8.0.2"


def test_allocation_skips_addresses_used_by_unmanaged_live_peers(env):
    env.wg.put_raw("wg-user", K(99), ["10.8.0.2/32"])  # pair de test cree a la main (guide phase 2)
    peer, _ = enrol(env)
    assert peer.address == "10.8.0.3"


def test_invalid_inputs(env):
    with pytest.raises(ValidationFailed) as exc:
        env.svc.enrol("josue", "pas-une-cle", "pc", "user")
    assert exc.value.code == "invalid_public_key"
    with pytest.raises(ValidationFailed) as exc:
        env.svc.enrol("josue", K(1), "pc", "inconnu")
    assert exc.value.code == "unknown_profile"
    for bad_name in ["", "  ", "x" * 65, "a;rm -rf", "nom\x00nul", "$(reboot)"]:
        with pytest.raises(ValidationFailed) as exc:
            env.svc.enrol("josue", K(1), bad_name, "user")
        assert exc.value.code == "invalid_device_name"
    with pytest.raises(ValidationFailed) as exc:
        env.svc.enrol("  ", K(1), "pc", "user")
    assert exc.value.code == "invalid_iam_id"
    assert env.wg.keys("wg-user") == set() and env.db.list_peers() == []


def test_device_name_whitespace_is_normalized(env):
    peer, _ = env.svc.enrol("josue", K(1), "  PC   maison ", "user")
    assert peer.device_name == "PC maison"


def test_duplicate_key_and_device_name(env):
    enrol(env, 1)
    with pytest.raises(Conflict) as exc:
        enrol(env, 1, device="autre")
    assert exc.value.code == "key_already_enrolled"
    with pytest.raises(Conflict) as exc:
        enrol(env, 2)  # meme nom d'appareil pour le meme compte et profil
    assert exc.value.code == "device_name_taken"


def test_key_already_live_elsewhere_is_refused(env):
    env.wg.put_raw("wg-admin", K(1), ["10.9.0.5/32"])
    with pytest.raises(Conflict) as exc:
        enrol(env, 1)
    assert exc.value.code == "key_in_use"


def test_device_limit_is_per_account_and_profile(env):
    enrol(env, 1, device="a")
    enrol(env, 2, device="b")
    with pytest.raises(Conflict) as exc:
        enrol(env, 3, device="c")
    assert exc.value.code == "device_limit"
    enrol(env, 4, iam="stevinie", device="a")  # autre compte : libre
    env.svc.enrol("josue", K(5), "console", "admin")  # autre profil : libre


def test_pool_exhaustion(env):
    # pool admin /28 : 14 hotes dont .1 reserve = 13 adresses, 1 appareil par compte
    for n in range(13):
        env.svc.enrol(f"u{n}", K(n), "pc", "admin")
    with pytest.raises(Conflict) as exc:
        env.svc.enrol("u99", K(99), "pc", "admin")
    assert exc.value.code == "pool_exhausted"


def test_wireguard_failure_rolls_back_everything(env):
    env.wg.inject_failure("add")
    with pytest.raises(WireGuardError):
        enrol(env)
    assert env.db.list_peers() == [] and env.wg.keys("wg-user") == set()
    peer, _ = enrol(env)  # l'adresse n'a pas ete consommee
    assert peer.address == "10.8.0.2"


def test_wireguard_down_refuses_enrolment(env):
    env.wg.set_down("wg-user")
    with pytest.raises(WireGuardError):
        enrol(env)
    assert env.db.list_peers() == []


def test_other_interface_down_does_not_block_enrolment(env):
    env.wg.set_down("wg-admin")
    peer, _ = enrol(env)
    assert peer.interface == "wg-user"


def test_enrolment_refusal_is_audited_and_counted(env, caplog):
    caplog.set_level(logging.INFO)
    with pytest.raises(ValidationFailed):
        env.svc.enrol("josue", "x", "pc", "user")
    assert events(caplog, event="peer.enrol_refused")[0]["reason"] == "invalid_public_key"
    assert env.rt.metrics.counter_value("vpn_refusals_total", operation="enrol", reason="invalid_public_key") == 1


# ------------------------------------------------------------------ IAM (mode strict)


def test_iam_checks_in_strict_mode(strict_env):
    e = strict_env
    with pytest.raises(AccessDenied) as exc:
        e.svc.enrol("inconnu", K(1), "pc", "user")
    assert exc.value.code == "account_unknown"
    e.iam.add("suspendu", active=False)
    with pytest.raises(AccessDenied) as exc:
        e.svc.enrol("suspendu", K(1), "pc", "user")
    assert exc.value.code == "account_inactive"
    with pytest.raises(AccessDenied) as exc:
        e.svc.enrol("josue", K(1), "pc", "admin")  # josue n'a que le profil user
    assert exc.value.code == "profile_not_allowed"
    e.svc.enrol("stevinie", K(2), "pc", "admin")  # droit accorde
    assert e.wg.keys("wg-user") == set()


def test_iam_down_refuses_enrolment_without_creating_a_peer(strict_env):
    strict_env.iam.down = True
    with pytest.raises(IamUnavailable):
        strict_env.svc.enrol("josue", K(1), "pc", "user")
    assert strict_env.db.list_peers() == [] and strict_env.wg.keys("wg-user") == set()


def test_iam_disabled_accepts_any_account_and_profile(env):
    env.svc.enrol("n-importe-qui", K(1), "pc", "admin")


# ------------------------------------------------------------------ revocation


def test_revoke(env, caplog):
    caplog.set_level(logging.INFO)
    enrol(env)
    peer, enforced = env.svc.revoke(K(1), "device_deleted")
    assert enforced is True
    assert env.wg.keys("wg-user") == set()
    row = env.db.get_by_id(peer.id)
    assert row.status == "revoked" and row.revoke_reason == "device_deleted" and row.revoked_at == env.clock()
    assert events(caplog, event="peer.revoked")[0]["enforced"] is True
    with pytest.raises(NotFound):
        env.svc.revoke(K(1), "again")


def test_revoke_is_recorded_even_if_wireguard_fails_then_enforced_by_watcher(env):
    enrol(env)
    env.wg.inject_failure("remove")
    peer, enforced = env.svc.revoke(K(1), "account_suspended")
    assert enforced is False
    assert env.db.get_by_id(peer.id).status == "revoked"
    assert K(1) in env.wg.keys("wg-user")  # encore vivant dans le noyau
    env.jobs.wg_watch()  # la surveillance termine le travail
    assert env.wg.keys("wg-user") == set()


def test_revoke_account_removes_every_device(env):
    enrol(env, 1, device="a")
    enrol(env, 2, device="b")
    enrol(env, 3, iam="stevinie", device="a")
    assert env.svc.revoke_account("josue", "account_suspended") == (2, 0)
    assert env.wg.keys("wg-user") == {K(3)}
    assert env.svc.revoke_account("josue", "account_suspended") == (0, 0)


def test_events_map_to_reasons(env):
    enrol(env)
    result = env.svc.handle_event("subscription.expired", "josue")
    assert result == {"iam_id": "josue", "revoked": 1, "not_enforced": 0}
    assert env.db.list_peers(status="revoked")[0].revoke_reason == "subscription_expired"
    with pytest.raises(ValidationFailed):
        env.svc.handle_event("account.exploded", "josue")


# ------------------------------------------------------------------ renouvellement


def test_renew_keeps_address_and_replaces_key(env):
    old, _ = enrol(env)
    env.clock.advance(10 * 86400)
    new, cfg = env.svc.renew(K(1), K(2))
    assert new.address == old.address and new.device_name == old.device_name
    assert new.renewed_from == K(1)
    assert new.expires_at == env.clock() + 90 * 86400  # echeance repartie de zero
    assert env.wg.keys("wg-user") == {K(2)}
    assert env.db.get_by_id(old.id).status == "replaced"
    assert f"Address = {old.address}/32" in cfg.text and PLACEHOLDER_KEY in cfg.text


def test_renew_refusals(env):
    enrol(env, 1, device="a")
    enrol(env, 2, device="b")
    with pytest.raises(ValidationFailed) as exc:
        env.svc.renew(K(1), "mauvaise")
    assert exc.value.code == "invalid_public_key"
    with pytest.raises(ValidationFailed) as exc:
        env.svc.renew(K(1), K(1))
    assert exc.value.code == "same_key"
    with pytest.raises(Conflict) as exc:
        env.svc.renew(K(1), K(2))
    assert exc.value.code == "key_already_enrolled"
    with pytest.raises(NotFound):
        env.svc.renew(K(77), K(78))
    assert env.wg.keys("wg-user") == {K(1), K(2)}


def test_renew_requires_valid_account_in_strict_mode(strict_env):
    e = strict_env
    e.svc.enrol("josue", K(1), "pc", "user")
    e.iam.accounts["josue"] = type(e.iam.accounts["josue"])("josue", False, frozenset({"user"}))
    with pytest.raises(AccessDenied):
        e.svc.renew(K(1), K(2))
    assert e.wg.keys("wg-user") == {K(1)}


def test_renew_add_failure_changes_nothing(env):
    enrol(env)
    env.wg.inject_failure("add")
    with pytest.raises(WireGuardError):
        env.svc.renew(K(1), K(2))
    assert env.db.get_active_by_key(K(1)) is not None and env.db.get_active_by_key(K(2)) is None
    assert env.wg.keys("wg-user") == {K(1)}


def test_renew_old_key_removal_failure_is_cleaned_by_watcher(env):
    enrol(env)
    env.wg.inject_failure("remove")
    new, _ = env.svc.renew(K(1), K(2))
    assert new.public_key == K(2)
    assert env.wg.keys("wg-user") == {K(1), K(2)}  # l'ancien est un pair sans adresse
    env.jobs.wg_watch()
    assert env.wg.keys("wg-user") == {K(2)}


# ------------------------------------------------------------------ haute disponibilite


def test_passive_node_refuses_writes(tmp_path):
    e = make_env(tmp_path, ha={"enabled": True, "role": "passive", "peer_url": "http://x:8080"})
    for call in (
        lambda: e.svc.enrol("josue", K(1), "pc", "user"),
        lambda: e.svc.revoke(K(1), "x"),
        lambda: e.svc.renew(K(1), K(2)),
        lambda: e.svc.handle_event("account.deleted", "josue"),
    ):
        with pytest.raises(NotActiveNode):
            call()


def test_replica_is_refused_by_active_node(env):
    with pytest.raises(Conflict) as exc:
        env.svc.apply_replica(b"x")
    assert exc.value.code == "node_is_active"
