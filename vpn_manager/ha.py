"""Haute disponibilite : role actif/passif, replication de la base, empreinte des pairs."""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import threading

from .config import HaCfg, Settings
from .db import Database
from .errors import WireGuardError
from .http import Http, HttpError
from .journal import JsonEventLog
from .metrics import Metrics
from .wireguard import WgBackend

log = logging.getLogger("vpn_manager.ha")


class ActiveChecker:
    """Dit si ce noeud detient le role actif.

    Mode auto : le noeud est actif s'il porte l'adresse virtuelle (VIP) geree par keepalived.
    En cas de doute (commande `ip` en echec), le noeud se considere passif : mieux vaut ne
    rien modifier que creer deux noeuds actifs.
    """

    def __init__(self, cfg: HaCfg, runner=subprocess.run) -> None:
        self._cfg = cfg
        self._runner = runner

    def is_active(self) -> bool:
        cfg = self._cfg
        if not cfg.enabled or cfg.role == "active":
            return True
        if cfg.role == "passive":
            return False
        try:
            done = self._runner(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.error("role HA indeterminable (%s) : noeud considere passif", exc)
            return False
        if done.returncode != 0:
            log.error("role HA indeterminable (ip a echoue) : noeud considere passif")
            return False
        pattern = re.compile(rf"\binet6? {re.escape(cfg.vip)}/")
        return any(pattern.search(line) for line in done.stdout.splitlines())


def live_fingerprint(wg: WgBackend, interfaces: list[str]) -> str:
    """Empreinte de l'etat reel de WireGuard (interface, cle, allowed-ips) : identique sur les deux noeuds."""
    rows = []
    for iface in interfaces:
        for peer in wg.dump(iface):
            rows.append(f"{iface} {peer.public_key} {','.join(sorted(peer.allowed_ips))}")
    return hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()


class Replicator:
    """Envoie la base au noeud passif : a chaque modification, et a intervalle regulier."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        http: Http,
        active: ActiveChecker,
        audit: JsonEventLog,
        metrics: Metrics,
    ) -> None:
        self._cfg = settings.ha
        self._api_key = settings.security.api_key
        self._db = db
        self._http = http
        self._active = active
        self._audit = audit
        self._metrics = metrics
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def notify_change(self) -> None:
        self._wake.set()

    def push_once(self) -> bool:
        """Envoie un instantane au pair. False si rien n'est envoye ou si l'envoi echoue."""
        cfg = self._cfg
        if not cfg.enabled or not self._active.is_active():
            return False
        data = self._db.snapshot_bytes()
        headers = {"Content-Type": "application/octet-stream"}
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        try:
            resp = self._http.request(
                "PUT", cfg.peer_url.rstrip("/") + "/internal/replica", headers=headers, data=data, timeout=cfg.timeout_s
            )
        except HttpError as exc:
            self._metrics.inc("vpn_ha_push_total", result="unreachable")
            log.warning("replication : noeud passif injoignable (%s)", exc)
            return False
        if resp.status in (200, 204):
            self._metrics.inc("vpn_ha_push_total", result="ok")
            return True
        if resp.status == 409:
            self._metrics.inc("vpn_ha_push_total", result="split_brain")
            self._audit.emit("ha.split_brain_suspected", level=logging.CRITICAL, peer_url=cfg.peer_url)
            return False
        self._metrics.inc("vpn_ha_push_total", result="refused")
        log.warning("replication refusee par le noeud passif (HTTP %s)", resp.status)
        return False

    def start(self) -> None:
        if not self._cfg.enabled or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ha-replicator", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            triggered = self._wake.wait(timeout=self._cfg.push_interval_s)
            if self._stop.is_set():
                break
            self._wake.clear()
            if triggered:
                self._stop.wait(0.5)  # regroupe les modifications rapprochees
            try:
                self.push_once()
            except Exception:  # la boucle ne doit jamais mourir
                log.exception("echec inattendu de la replication")


def remote_fingerprint(settings: Settings, http: Http) -> str | None:
    """Empreinte du noeud pair (None si injoignable ou illisible)."""
    cfg = settings.ha
    headers = {"Accept": "application/json"}
    if settings.security.api_key:
        headers["X-API-Key"] = settings.security.api_key
    try:
        resp = http.request("GET", cfg.peer_url.rstrip("/") + "/internal/fingerprint", headers=headers, timeout=cfg.timeout_s)
        if resp.status != 200:
            return None
        value = resp.json().get("fingerprint")
        return value if isinstance(value, str) else None
    except (HttpError, ValueError, AttributeError):
        return None


__all__ = ["ActiveChecker", "Replicator", "live_fingerprint", "remote_fingerprint", "WireGuardError"]
