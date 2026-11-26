import sqlite3

import pytest

from conftest import make_key
from vpn_manager.db import Database


def new_db(tmp_path, name="a.db"):
    return Database(str(tmp_path / name))


def add(db, n, iam="u1", device="pc", address=None, iface="wg-user", profile="user"):
    return db.insert_peer(
        public_key=make_key(n), iam_id=iam, device_name=device, profile=profile, interface=iface,
        address=address or f"10.8.0.{n + 1}", created_at=100, expires_at=200,
    )


def test_insert_and_read(tmp_path):
    db = new_db(tmp_path)
    peer = add(db, 1)
    assert peer.status == "active" and peer.last_handshake == 0
    assert db.get_active_by_key(make_key(1)) == peer
    assert db.active_addresses("wg-user") == {"10.8.0.2"}
    assert db.count_active("u1", "user") == 1
    assert db.device_exists("u1", "user", "pc")


def test_unique_among_active_only(tmp_path):
    db = new_db(tmp_path)
    p1 = add(db, 1)
    with pytest.raises(sqlite3.IntegrityError):
        add(db, 1, device="autre", address="10.8.0.50")  # meme cle
    with pytest.raises(sqlite3.IntegrityError):
        add(db, 2, address="10.8.0.2")  # meme adresse
    with pytest.raises(sqlite3.IntegrityError):
        add(db, 3, device="pc", address="10.8.0.9")  # meme appareil
    db.mark_inactive(p1.id, "revoked", "test", 150)
    add(db, 1, address="10.8.0.2")  # cle, adresse et nom redeviennent libres


def test_inactive_keys_excludes_keys_active_again(tmp_path):
    db = new_db(tmp_path)
    p1, p2 = add(db, 1), add(db, 2, device="tel")
    db.mark_inactive(p1.id, "revoked", "x", 1)
    db.mark_inactive(p2.id, "replaced", "key_renewed", 1)
    assert db.inactive_keys() == {make_key(1), make_key(2)}
    add(db, 1, address="10.8.0.2")  # re-enrolee
    assert db.inactive_keys() == {make_key(2)}


def test_transaction_rolls_back(tmp_path):
    db = new_db(tmp_path)
    with pytest.raises(RuntimeError):
        with db.transaction():
            add(db, 1)
            raise RuntimeError("boom")
    assert db.active_peers() == []
    with db.transaction():
        add(db, 1)
    assert len(db.active_peers()) == 1


def test_handshake_and_notified_updates(tmp_path):
    db = new_db(tmp_path)
    peer = add(db, 1)
    db.update_handshake(peer.id, 12345, "198.51.100.7", 4000)
    db.set_notified(peer.id, 7)
    again = db.get_by_id(peer.id)
    assert (again.last_handshake, again.last_endpoint_ip, again.last_endpoint_port) == (12345, "198.51.100.7", 4000)
    assert again.last_notified_days == 7


def test_snapshot_roundtrip_between_databases(tmp_path):
    src, dst = new_db(tmp_path, "src.db"), new_db(tmp_path, "dst.db")
    add(dst, 9, iam="ancien", address="10.8.0.99")
    add(src, 1)
    revoked = add(src, 2, device="tel")
    src.mark_inactive(revoked.id, "revoked", "r", 5)
    dst.restore_bytes(src.snapshot_bytes())
    assert [p.public_key for p in dst.list_peers()] == [make_key(1), make_key(2)]
    assert dst.get_active_by_key(make_key(9)) is None
    add(dst, 3, device="nouveau", address="10.8.0.30")  # la base reste utilisable et inscriptible
    assert len(dst.active_peers()) == 2


def test_restore_rejects_garbage_and_wrong_schema(tmp_path):
    db = new_db(tmp_path)
    add(db, 1)
    with pytest.raises(ValueError):
        db.restore_bytes(b"ceci n'est pas une base sqlite")
    other = tmp_path / "x.db"
    conn = sqlite3.connect(other)
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO meta VALUES ('schema_version', '999')")
    conn.execute("CREATE TABLE peers (id INTEGER)")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="schema"):
        db.restore_bytes(other.read_bytes())
    assert len(db.active_peers()) == 1  # inchangee


def test_reopen_keeps_data(tmp_path):
    db = new_db(tmp_path)
    add(db, 1)
    db.close()
    assert len(new_db(tmp_path).active_peers()) == 1
