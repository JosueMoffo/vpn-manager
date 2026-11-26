"""Persistance SQLite : correspondance cle publique <-> identite IAM."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .models import Peer

SCHEMA_VERSION = "1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_key TEXT NOT NULL,
  iam_id TEXT NOT NULL,
  device_name TEXT NOT NULL,
  profile TEXT NOT NULL,
  interface TEXT NOT NULL,
  address TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'replaced')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  renewed_from TEXT,
  revoked_at INTEGER,
  revoke_reason TEXT,
  last_notified_days INTEGER,
  last_handshake INTEGER NOT NULL DEFAULT 0,
  last_endpoint_ip TEXT,
  last_endpoint_port INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_key ON peers (public_key) WHERE status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_addr ON peers (interface, address) WHERE status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_device ON peers (iam_id, profile, device_name) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS ix_peers_iam ON peers (iam_id);
CREATE INDEX IF NOT EXISTS ix_peers_key ON peers (public_key);
"""

_INSERT = """
INSERT INTO peers (public_key, iam_id, device_name, profile, interface, address, status,
                   created_at, expires_at, renewed_from)
VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
"""


def _peer(row: sqlite3.Row) -> Peer:
    return Peer(**dict(row))


class Database:
    """Acces SQLite thread-safe. `lock` est le verrou unique de l'agent (RLock)."""

    def __init__(self, path: str) -> None:
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._init_schema()

    # ------------------------------------------------------------------ schema

    def _init_schema(self) -> None:
        with self.lock:
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,)
            )
            found = self._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
            if found != SCHEMA_VERSION:
                raise RuntimeError(f"version de schema {found} non geree (attendue : {SCHEMA_VERSION})")

    def close(self) -> None:
        with self.lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Transaction exclusive (verrou + BEGIN IMMEDIATE). Ne pas imbriquer."""
        with self.lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    # ------------------------------------------------------------------ lecture

    def get_by_id(self, peer_id: int) -> Peer | None:
        with self.lock:
            row = self._conn.execute("SELECT * FROM peers WHERE id = ?", (peer_id,)).fetchone()
        return _peer(row) if row else None

    def get_active_by_key(self, public_key: str) -> Peer | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT * FROM peers WHERE public_key = ? AND status = 'active'", (public_key,)
            ).fetchone()
        return _peer(row) if row else None

    def active_peers(self) -> list[Peer]:
        return self.list_peers(status="active")

    def list_peers(self, status: str | None = None, iam_id: str | None = None) -> list[Peer]:
        sql, args = "SELECT * FROM peers", []
        clauses = []
        if status is not None:
            clauses.append("status = ?")
            args.append(status)
        if iam_id is not None:
            clauses.append("iam_id = ?")
            args.append(iam_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        with self.lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [_peer(r) for r in rows]

    def count_active(self, iam_id: str, profile: str) -> int:
        with self.lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM peers WHERE iam_id = ? AND profile = ? AND status = 'active'",
                (iam_id, profile),
            ).fetchone()[0]

    def device_exists(self, iam_id: str, profile: str, device_name: str) -> bool:
        with self.lock:
            row = self._conn.execute(
                "SELECT 1 FROM peers WHERE iam_id = ? AND profile = ? AND device_name = ? AND status = 'active'",
                (iam_id, profile, device_name),
            ).fetchone()
        return row is not None

    def active_addresses(self, interface: str) -> set[str]:
        with self.lock:
            rows = self._conn.execute(
                "SELECT address FROM peers WHERE interface = ? AND status = 'active'", (interface,)
            ).fetchall()
        return {r[0] for r in rows}

    def inactive_keys(self) -> set[str]:
        """Cles revoquees ou remplacees qui n'ont plus aucune ligne active."""
        with self.lock:
            rows = self._conn.execute(
                "SELECT DISTINCT public_key FROM peers WHERE status != 'active' "
                "AND public_key NOT IN (SELECT public_key FROM peers WHERE status = 'active')"
            ).fetchall()
        return {r[0] for r in rows}

    # ------------------------------------------------------------------ ecriture

    def insert_peer(
        self,
        *,
        public_key: str,
        iam_id: str,
        device_name: str,
        profile: str,
        interface: str,
        address: str,
        created_at: int,
        expires_at: int,
        renewed_from: str | None = None,
    ) -> Peer:
        with self.lock:
            cur = self._conn.execute(
                _INSERT,
                (public_key, iam_id, device_name, profile, interface, address, created_at, expires_at, renewed_from),
            )
            peer = self.get_by_id(cur.lastrowid)
        assert peer is not None
        return peer

    def mark_inactive(self, peer_id: int, status: str, reason: str, ts: int) -> None:
        if status not in ("revoked", "replaced"):
            raise ValueError(status)
        with self.lock:
            self._conn.execute(
                "UPDATE peers SET status = ?, revoke_reason = ?, revoked_at = ? WHERE id = ?",
                (status, reason, ts, peer_id),
            )

    def set_notified(self, peer_id: int, days: int) -> None:
        with self.lock:
            self._conn.execute("UPDATE peers SET last_notified_days = ? WHERE id = ?", (days, peer_id))

    def update_handshake(self, peer_id: int, handshake: int, ip: str | None, port: int | None) -> None:
        with self.lock:
            self._conn.execute(
                "UPDATE peers SET last_handshake = ?, last_endpoint_ip = ?, last_endpoint_port = ? WHERE id = ?",
                (handshake, ip, port, peer_id),
            )

    # ------------------------------------------------------------------ replication HA

    def snapshot_bytes(self) -> bytes:
        """Copie coherente de la base (API de sauvegarde SQLite), sous forme d'octets."""
        fd, tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            with self.lock:
                dst = sqlite3.connect(tmp)
                try:
                    self._conn.backup(dst)
                finally:
                    dst.close()
            with open(tmp, "rb") as handle:
                return handle.read()
        finally:
            _unlink_db(tmp)

    def restore_bytes(self, data: bytes) -> None:
        """Remplace le contenu de la base par un instantane valide. ValueError si invalide."""
        fd, tmp = tempfile.mkstemp(suffix=".db")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            src = sqlite3.connect(tmp)
            try:
                try:
                    verdict = src.execute("PRAGMA integrity_check").fetchone()[0]
                    version = src.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
                    src.execute("SELECT COUNT(*) FROM peers").fetchone()
                except sqlite3.DatabaseError as exc:
                    raise ValueError(f"instantane illisible : {exc}") from exc
                if verdict != "ok":
                    raise ValueError("instantane corrompu (integrity_check)")
                if not version or version[0] != SCHEMA_VERSION:
                    raise ValueError("version de schema de l'instantane differente")
                with self.lock:
                    src.backup(self._conn)
                    self._conn.execute("PRAGMA journal_mode=WAL")
            finally:
                src.close()
        finally:
            _unlink_db(tmp)


def _unlink_db(path: str) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            os.unlink(path + suffix)
        except FileNotFoundError:
            pass
