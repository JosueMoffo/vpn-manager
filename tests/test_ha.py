import logging
from types import SimpleNamespace

import pytest

from conftest import events, make_env, make_key
from vpn_manager.config import HaCfg
from vpn_manager.errors import Conflict, ValidationFailed
from vpn_manager.ha import ActiveChecker, live_fingerprint
from vpn_manager.http import HttpError, HttpResponse
from vpn_manager.wireguard import MemoryWg

K = make_key
IP_OUT = (
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
    "2: eth0    inet 192.168.123.172/24 brd 192.168.123.255 scope global eth0\\ valid_lft forever\n"
    "2: eth0    inet 192.168.123.200/32 scope global secondary eth0\\ valid_lft forever\n"
)


def runner(stdout=IP_OUT, returncode=0, exc=None):
    def run(argv, **kwargs):
        if exc:
            raise exc
        assert argv == ["ip", "-o", "addr", "show"]
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    return run


def checker(**cfg):
    return ActiveChecker(HaCfg(enabled=True, peer_url="http://x", **cfg), runner=cfg.pop("run", None) or runner())


def test_active_when_vip_is_present():
    assert ActiveChecker(HaCfg(enabled=True, peer_url="x", vip="192.168.123.200"), runner()).is_active()


def test_passive_when_vip_is_absent_or_only_a_prefix_match():
    assert not ActiveChecker(HaCfg(enabled=True, peer_url="x", vip="192.168.123.20"), runner()).is_active()
    assert not ActiveChecker(HaCfg(enabled=True, peer_url="x", vip="192.168.123.201"), runner()).is_active()


def test_unknown_state_is_passive():
    cfg = HaCfg(enabled=True, peer_url="x", vip="192.168.123.200")
    assert not ActiveChecker(cfg, runner(returncode=1)).is_active()
    assert not ActiveChecker(cfg, runner(exc=FileNotFoundError())).is_active()


def test_forced_roles_and_disabled_ha():
    assert ActiveChecker(HaCfg(enabled=True, role="active", peer_url="x")).is_active()
    assert not ActiveChecker(HaCfg(enabled=True, role="passive", peer_url="x")).is_active()
    assert ActiveChecker(HaCfg()).is_active()


def test_live_fingerprint_depends_only_on_live_state():
    a, b = MemoryWg(["wg-user"]), MemoryWg(["wg-user"])
    for wg in (a, b):
        wg.add_peer("wg-user", K(1), ["10.8.0.2/32"])
        wg.add_peer("wg-user", K(2), ["10.8.0.3/32"])
    assert live_fingerprint(a, ["wg-user"]) == live_fingerprint(b, ["wg-user"])
    b.add_peer("wg-user", K(3), ["10.8.0.4/32"])
    assert live_fingerprint(a, ["wg-user"]) != live_fingerprint(b, ["wg-user"])


def active_env(tmp_path, name="a.db", **ha):
    cfg = {"enabled": True, "role": "active", "peer_url": "http://passif:8080", **ha}
    return make_env(tmp_path, name=name, ha=cfg)


def test_push_once_outcomes(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    e = active_env(tmp_path)
    e.svc.enrol("josue", K(1), "pc", "user")
    url = "http://passif:8080/internal/replica"
    assert e.rt.replicator.push_once() is True
    call = [c for c in e.http.calls if c["url"] == url][-1]
    assert call["method"] == "PUT" and call["headers"]["X-API-Key"] == "secret"
    assert call["data"][:16] == b"SQLite format 3\x00"
    e.http.by_url[url] = HttpResponse(409, b"{}")
    assert e.rt.replicator.push_once() is False
    assert events(caplog, event="ha.split_brain_suspected")
    e.http.by_url[url] = HttpResponse(500, b"")
    assert e.rt.replicator.push_once() is False
    e.http.by_url.clear()
    e.http.error = HttpError("coupe")
    assert e.rt.replicator.push_once() is False
    m = e.rt.metrics
    assert [m.counter_value("vpn_ha_push_total", result=r) for r in ("ok", "split_brain", "refused", "unreachable")] == [1, 1, 1, 1]


def test_passive_node_never_pushes(tmp_path):
    e = make_env(tmp_path, ha={"enabled": True, "role": "passive", "peer_url": "http://actif:8080"})
    assert e.rt.replicator.push_once() is False
    assert e.http.calls == []


def test_replicated_state_makes_the_passive_node_identical(tmp_path):
    """Scenario de bascule : le noeud actif enrole, replique ; le passif applique et devient equivalent."""
    active = active_env(tmp_path, "actif.db")
    passive = make_env(tmp_path, name="passif.db", ha={"enabled": True, "role": "passive", "peer_url": "http://actif:8080"})
    active.svc.enrol("josue", K(1), "pc", "user")
    active.svc.enrol("stevinie", K(2), "pc", "admin")
    removed, _ = active.svc.enrol("hussel", K(3), "pc", "user")
    active.svc.revoke(K(3), "device_deleted")

    passive.svc.apply_replica(active.db.snapshot_bytes())

    assert passive.wg.keys("wg-user") == {K(1)} and passive.wg.keys("wg-admin") == {K(2)}
    assert live_fingerprint(passive.wg, passive.settings.interfaces) == live_fingerprint(active.wg, active.settings.interfaces)
    assert [(p.public_key, p.address, p.status) for p in passive.db.list_peers()] == [
        (K(1), "10.8.0.2", "active"), (K(2), "10.9.0.2", "active"), (K(3), "10.8.0.3", "revoked"),
    ]

    # Une revocation ulterieure rejoint aussi le passif, et un pair revoque encore vivant y est retire.
    passive.wg.put_raw("wg-user", K(3), ["10.8.0.3/32"])
    active.svc.revoke(K(1), "account_suspended")
    passive.svc.apply_replica(active.db.snapshot_bytes())
    assert passive.wg.keys("wg-user") == set()


def test_failover_promotes_the_passive_node_without_losing_state(tmp_path):
    active = active_env(tmp_path, "actif.db")
    active.svc.enrol("josue", K(1), "pc", "user")
    data = active.db.snapshot_bytes()
    promoted = make_env(tmp_path, name="passif.db", ha={"enabled": True, "role": "active", "peer_url": "http://x:1"})
    promoted.db.restore_bytes(data)
    promoted.jobs.wg_watch()  # restaure les pairs dans son WireGuard
    peer, _ = promoted.svc.enrol("hussel", K(2), "pc", "user")
    assert peer.address == "10.8.0.3"  # pas de collision avec les adresses deja attribuees
    assert promoted.wg.keys("wg-user") == {K(1), K(2)}


def test_replica_validation(tmp_path):
    passive = make_env(tmp_path, ha={"enabled": True, "role": "passive", "peer_url": "http://actif:8080"})
    with pytest.raises(ValidationFailed) as exc:
        passive.svc.apply_replica(b"pas une base")
    assert exc.value.code == "invalid_snapshot"
    active = make_env(tmp_path, name="b.db")
    with pytest.raises(Conflict):
        active.svc.apply_replica(active.db.snapshot_bytes())  # un noeud actif refuse (anti split-brain)


def test_service_changes_trigger_replication(tmp_path):
    e = active_env(tmp_path)
    assert not e.rt.replicator._wake.is_set()
    e.svc.enrol("josue", K(1), "pc", "user")
    assert e.rt.replicator._wake.is_set()
    e.rt.replicator._wake.clear()
    e.svc.revoke(K(1), "x")
    assert e.rt.replicator._wake.is_set()
