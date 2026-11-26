import logging

from conftest import events, make_env, make_key
from vpn_manager.http import HttpError
from vpn_manager.journal import HANDSHAKE_LOGGER
from vpn_manager.iam import Account

K = make_key
DAY = 86400


def enrol(e, n=1, iam="josue", device="pc", profile="user"):
    return e.svc.enrol(iam, K(n), device, profile)[0]


# ------------------------------------------------------------------ surveillance WireGuard


def test_watch_restores_peers_after_reboot(env, caplog):
    caplog.set_level(logging.INFO)
    enrol(env, 1, device="a")
    enrol(env, 2, device="b")
    for key in list(env.wg.keys("wg-user")):  # le noyau repart sans les pairs `wg set`
        env.wg.remove_peer("wg-user", key)
    env.jobs.wg_watch()
    assert env.wg.keys("wg-user") == {K(1), K(2)}
    assert {p.public_key: p.allowed_ips for p in env.wg.dump("wg-user")} == {
        K(1): ("10.8.0.2/32",), K(2): ("10.8.0.3/32",),
    }
    assert len(events(caplog, event="peer.restored")) == 2


def test_watch_fixes_allowed_ips_drift(env):
    enrol(env)
    env.wg.add_peer("wg-user", K(1), ["10.8.0.2/32", "10.8.0.200/32"])  # elargissement indu
    env.jobs.wg_watch()
    assert env.wg.dump("wg-user")[0].allowed_ips == ("10.8.0.2/32",)


def test_watch_removes_peer_from_wrong_interface(env):
    enrol(env)
    env.wg.put_raw("wg-admin", K(1), ["10.9.0.9/32"])  # cle d'un pair `user` apparue sur wg-admin
    env.jobs.wg_watch()
    assert env.wg.keys("wg-admin") == set() and env.wg.keys("wg-user") == {K(1)}


def test_watch_removes_revoked_peer_that_is_still_live(env):
    peer = enrol(env)
    env.db.mark_inactive(peer.id, "revoked", "test", env.clock())
    env.jobs.wg_watch()
    assert env.wg.keys("wg-user") == set()


def test_unmanaged_peer_policies(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    warn = make_env(tmp_path, name="w.db")
    warn.wg.put_raw("wg-user", K(90), ["10.8.0.2/32"])
    warn.jobs.wg_watch()
    warn.jobs.wg_watch()
    assert warn.wg.keys("wg-user") == {K(90)}  # conserve
    assert len(events(caplog, event="peer.unmanaged_detected")) == 1  # signale une seule fois
    assert warn.rt.metrics.gauge_value("vpn_unmanaged_peers") == 1

    revoke = make_env(tmp_path, name="r.db", reconcile={"unmanaged_peers": "revoke"})
    revoke.wg.put_raw("wg-user", K(90), ["10.8.0.2/32"])
    revoke.jobs.wg_watch()
    assert revoke.wg.keys("wg-user") == set()

    ignore = make_env(tmp_path, name="i.db", reconcile={"unmanaged_peers": "ignore"})
    ignore.wg.put_raw("wg-user", K(90), ["10.8.0.2/32"])
    ignore.jobs.wg_watch()
    assert ignore.wg.keys("wg-user") == {K(90)}


def test_interface_down_is_survived_without_restoring_elsewhere(env):
    enrol(env)
    env.wg.set_down("wg-user")
    env.jobs.wg_watch()  # ne leve rien
    assert env.rt.metrics.gauge_value("vpn_wg_up", interface="wg-user") == 0
    assert env.rt.metrics.gauge_value("vpn_wg_up", interface="wg-admin") == 1
    env.wg.set_down("wg-user", False)
    env.wg.remove_peer("wg-user", K(1))
    env.jobs.wg_watch()
    assert env.wg.keys("wg-user") == {K(1)}  # restaure des le retour de l'interface


def test_job_wrapper_never_raises(env):
    def boom():
        raise RuntimeError("panne")

    assert env.jobs.run("boom", boom) is False
    assert env.rt.metrics.counter_value("vpn_job_runs_total", job="boom", result="error") == 1
    assert env.jobs.run("ok", lambda: None) is True


# ------------------------------------------------------------------ journal des handshakes


def handshakes(caplog):
    return events(caplog, HANDSHAKE_LOGGER, "vpn.handshake")


def test_handshake_is_logged_with_client_ip(env, caplog):
    caplog.set_level(logging.INFO)
    peer = enrol(env, iam="josue", device="PC maison")
    env.jobs.wg_watch()
    assert handshakes(caplog) == []  # pas encore de handshake
    t = env.clock() + 5
    env.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:40123", t)
    env.jobs.wg_watch()
    (rec,) = handshakes(caplog)
    assert rec["kind"] == "session_start" and rec["client_ip"] == "198.51.100.7" and rec["client_port"] == 40123
    assert rec["iam_id"] == "josue" and rec["device"] == "PC maison" and rec["tunnel_ip"] == peer.address
    assert rec["profile"] == "user" and rec["via_relay"] is False and rec["endpoint_changed"] is False
    env.jobs.wg_watch()
    assert len(handshakes(caplog)) == 1  # le meme handshake n'est pas journalise deux fois
    stored = env.db.get_active_by_key(K(1))
    assert (stored.last_handshake, stored.last_endpoint_ip) == (t, "198.51.100.7")


def test_rekey_roaming_and_new_session(env, caplog):
    caplog.set_level(logging.INFO)
    enrol(env)
    t = env.clock()
    env.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:40000", t + 1)
    env.jobs.wg_watch()
    env.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:40000", t + 121)  # renegociation periodique
    env.jobs.wg_watch()
    env.wg.simulate_handshake("wg-user", K(1), "203.0.113.50:5000", t + 241)  # le client change de reseau
    env.jobs.wg_watch()
    env.wg.simulate_handshake("wg-user", K(1), "203.0.113.50:5000", t + 241 + 3600)  # longue pause
    env.jobs.wg_watch()
    kinds = [(r["kind"], r["endpoint_changed"]) for r in handshakes(caplog)]
    assert kinds == [("session_start", False), ("rekey", False), ("rekey", True), ("session_start", False)]


def test_rekeys_can_be_silenced_but_roaming_is_always_logged(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    e = make_env(tmp_path, handshake={"log_rekeys": False})
    enrol(e)
    t = e.clock()
    for dt, endpoint in [(1, "198.51.100.7:1"), (121, "198.51.100.7:1"), (241, "203.0.113.9:1")]:
        e.wg.simulate_handshake("wg-user", K(1), endpoint, t + dt)
        e.jobs.wg_watch()
    assert [(r["kind"], r["endpoint_changed"]) for r in handshakes(caplog)] == [
        ("session_start", False), ("rekey", True),
    ]
    assert e.db.get_active_by_key(K(1)).last_handshake == t + 241  # l'etat reste a jour


def test_relay_ip_is_flagged(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    e = make_env(tmp_path, handshake={"relay_ips": ["10.99.0.1"]})
    enrol(e)
    e.wg.simulate_handshake("wg-user", K(1), "10.99.0.1:51830", e.clock() + 1)
    e.jobs.wg_watch()
    assert handshakes(caplog)[0]["via_relay"] is True


def test_passive_node_does_not_log_handshakes(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    e = make_env(tmp_path, ha={"enabled": True, "role": "passive", "peer_url": "http://x:8080"})
    e.db.insert_peer(
        public_key=K(1), iam_id="josue", device_name="pc", profile="user", interface="wg-user",
        address="10.8.0.2", created_at=1, expires_at=2 * 10**9,
    )
    e.jobs.wg_watch()  # applique quand meme les pairs repliques
    assert e.wg.keys("wg-user") == {K(1)}
    e.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:1", e.clock() + 1)
    e.jobs.wg_watch()
    assert handshakes(caplog) == []


def test_handshake_sink_receives_records(tmp_path):
    e = make_env(tmp_path, handshake={"sink_urls": ["http://sectraffic.invalid/ingest"]})
    e.rt.sink.start()
    try:
        enrol(e)
        e.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:40000", e.clock() + 1)
        e.jobs.wg_watch()
        e.rt.sink.flush()
    finally:
        e.rt.sink.stop()
    (call,) = [c for c in e.http.calls if c["url"] == "http://sectraffic.invalid/ingest"]
    assert call["json"]["client_ip"] == "198.51.100.7" and call["json"]["iam_id"] == "josue"
    assert call["json"]["node"] == "test-node"


def test_handshake_sink_survives_unreachable_destination(tmp_path):
    e = make_env(tmp_path, handshake={"sink_urls": ["http://down.invalid/x"]})
    e.http.error = HttpError("refuse")
    e.rt.sink.start()
    try:
        enrol(e)
        e.wg.simulate_handshake("wg-user", K(1), "198.51.100.7:1", e.clock() + 1)
        e.jobs.wg_watch()
        e.rt.sink.flush()
    finally:
        e.rt.sink.stop()
    assert e.rt.sink.failed == 1


# ------------------------------------------------------------------ echeances


def notified(e):
    return [c["json"] for c in e.http.calls if c.get("json") and c["json"]["type"] == "vpn.peer.expiring"]


def test_expiry_notifies_each_threshold_once(tmp_path):
    e = make_env(tmp_path, backend={"notify_url": "http://backend.invalid/notify", "api_key": "k"})
    peer = enrol(e)  # validite 90 jours
    e.clock.advance(80 * DAY)
    e.jobs.expiry()
    assert notified(e) == []  # reste 10 jours
    e.clock.advance(3.5 * DAY)  # reste 6,5 jours : seuil 7
    e.jobs.expiry()
    e.jobs.expiry()
    assert [n["threshold_days"] for n in notified(e)] == [7]
    e.clock.advance(4 * DAY)  # reste 2,5 jours : seuil 3
    e.jobs.expiry()
    e.clock.advance(1.8 * DAY)  # reste 0,7 jour : seuil 1
    e.jobs.expiry()
    e.jobs.expiry()
    assert [n["threshold_days"] for n in notified(e)] == [7, 3, 1]
    assert notified(e)[0]["iam_id"] == "josue" and notified(e)[0]["expires_at"].endswith("Z")
    assert e.http.calls[0]["headers"]["X-API-Key"] == "k"
    assert e.db.get_by_id(peer.id).last_notified_days == 1


def test_expiry_skips_missed_thresholds_with_one_notification(tmp_path):
    e = make_env(tmp_path)
    enrol(e)
    e.clock.advance(87.5 * DAY)  # l'agent etait arrete : reste 2,5 jours
    e.jobs.expiry()
    assert [n["threshold_days"] for n in notified(e)] == []  # sans URL : journalise seulement
    assert e.db.active_peers()[0].last_notified_days == 3


def test_failed_notification_is_retried(tmp_path):
    e = make_env(tmp_path, backend={"notify_url": "http://backend.invalid/notify"})
    peer = enrol(e)
    e.clock.advance(85 * DAY)
    e.http.error = HttpError("backend hors ligne")
    e.jobs.expiry()
    assert e.db.get_by_id(peer.id).last_notified_days is None
    e.http.error = None
    e.jobs.expiry()
    assert e.db.get_by_id(peer.id).last_notified_days == 7


def test_expired_peer_is_revoked_and_notified(tmp_path):
    e = make_env(tmp_path, backend={"notify_url": "http://backend.invalid/notify"})
    peer = enrol(e)
    e.clock.advance(90 * DAY + 1)
    e.jobs.expiry()
    assert e.wg.keys("wg-user") == set()
    row = e.db.get_by_id(peer.id)
    assert row.status == "revoked" and row.revoke_reason == "expired"
    assert any(c.get("json", {}).get("type") == "vpn.peer.expired" for c in e.http.calls)


def test_renewal_resets_notification_state(tmp_path):
    e = make_env(tmp_path)
    enrol(e)
    e.clock.advance(85 * DAY)
    e.jobs.expiry()
    new, _ = e.svc.renew(K(1), K(2))
    assert new.last_notified_days is None and new.expires_at > e.clock() + 89 * DAY


# ------------------------------------------------------------------ rapprochement IAM


def test_reconcile_revokes_absent_inactive_and_demoted(strict_env, caplog):
    caplog.set_level(logging.INFO)
    e = strict_env
    e.svc.enrol("josue", K(1), "pc", "user")
    e.svc.enrol("hussel", K(2), "pc", "user")
    e.svc.enrol("stevinie", K(3), "pc", "user")
    e.svc.enrol("stevinie", K(4), "console", "admin")
    e.iam.remove("josue")  # compte supprime
    e.iam.add("hussel", active=False)  # compte suspendu
    e.iam.add("stevinie", profiles=("user",))  # perd le droit admin
    e.jobs.iam_reconcile()
    assert e.wg.keys("wg-user") == {K(3)} and e.wg.keys("wg-admin") == set()
    reasons = {r["reason"] for r in events(caplog, event="peer.revoked")}
    assert reasons == {"iam_account_absent", "iam_account_inactive", "iam_profile_not_allowed"}
    assert len(events(caplog, event="reconcile.mismatch")) == 3


def test_reconcile_does_nothing_when_iam_is_down(strict_env):
    e = strict_env
    e.svc.enrol("josue", K(1), "pc", "user")
    e.iam.down = True
    e.jobs.iam_reconcile()
    assert e.wg.keys("wg-user") == {K(1)}  # session maintenue
    assert e.rt.metrics.gauge_value("vpn_iam_up") == 0


def test_reconcile_circuit_breaker(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    e = make_env(tmp_path, strict=True, reconcile={"max_revocations_per_run": 2})
    for n in range(3):
        e.iam.add(f"u{n}")
        e.svc.enrol(f"u{n}", K(n), "pc", "user")
    e.iam.accounts.clear()  # reponse IAM suspecte : tout le monde disparait
    e.jobs.iam_reconcile()
    assert len(e.wg.keys("wg-user")) == 3  # rien n'est applique
    assert e.rt.metrics.counter_value("vpn_reconcile_aborted_total") == 1
    assert events(caplog, event="reconcile.aborted")[0]["pending"] == 3


def test_reconcile_is_a_noop_when_iam_disabled(env):
    enrol(env)
    env.jobs.iam_reconcile()
    assert env.wg.keys("wg-user") == {K(1)}


def test_reconcile_ignores_ids_missing_from_a_partial_answer(strict_env):
    e = strict_env
    e.svc.enrol("josue", K(1), "pc", "user")
    e.iam.get_accounts = lambda ids: {}  # IAM qui oublie de repondre
    e.jobs.iam_reconcile()
    assert e.wg.keys("wg-user") == {K(1)}


def test_account_type_is_shared():
    assert Account("a", True, frozenset()).active


# ------------------------------------------------------------------ controle HA


def test_ha_verify_flags_persistent_drift_only(tmp_path):
    from vpn_manager.ha import live_fingerprint
    from vpn_manager.http import HttpResponse

    e = make_env(tmp_path, ha={"enabled": True, "role": "active", "peer_url": "http://passif:8080"})
    enrol(e)
    url = "http://passif:8080/internal/fingerprint"
    same = live_fingerprint(e.wg, e.settings.interfaces)
    e.http.by_url[url] = HttpResponse(200, f'{{"fingerprint": "{same}"}}'.encode())
    e.jobs.ha_verify()
    assert e.rt.metrics.gauge_value("vpn_ha_drift") == 0
    e.http.by_url[url] = HttpResponse(200, b'{"fingerprint": "differente"}')
    e.jobs.ha_verify()  # premier constat : tolere (le passif applique peut-etre encore)
    assert e.rt.metrics.gauge_value("vpn_ha_drift") == 0
    e.jobs.ha_verify()
    assert e.rt.metrics.gauge_value("vpn_ha_drift") == 1
    e.http.by_url[url] = HttpResponse(200, f'{{"fingerprint": "{same}"}}'.encode())
    e.jobs.ha_verify()
    assert e.rt.metrics.gauge_value("vpn_ha_drift") == 0
    e.http.error = HttpError("coupe")
    e.http.by_url.clear()
    e.jobs.ha_verify()
    assert e.rt.metrics.gauge_value("vpn_ha_drift") == 1
