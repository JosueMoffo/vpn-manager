"""Taches periodiques : surveillance WireGuard, echeances, rapprochement IAM, controle HA."""

from __future__ import annotations

import ipaddress
import logging
from typing import Callable

from .config import Settings
from .db import Database
from .errors import AgentError, IamUnavailable, WireGuardError
from .ha import ActiveChecker, live_fingerprint, remote_fingerprint
from .http import Http
from .iam import IamClient
from .journal import JsonEventLog
from .metrics import Metrics
from .models import Peer
from .outbound import HandshakeSink, Notifier
from .service import VpnService
from .utils import iso, key_id, now_epoch, split_endpoint
from .wireguard import LivePeer, WgBackend

log = logging.getLogger("vpn_manager.jobs")


class Jobs:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        wg: WgBackend,
        iam: IamClient,
        service: VpnService,
        audit: JsonEventLog,
        handshake_log: JsonEventLog,
        metrics: Metrics,
        notifier: Notifier,
        sink: HandshakeSink,
        active: ActiveChecker,
        http: Http,
        clock: Callable[[], int] = now_epoch,
    ) -> None:
        self.settings = settings
        self.db = db
        self.wg = wg
        self.iam = iam
        self.service = service
        self.audit = audit
        self.handshake_log = handshake_log
        self.metrics = metrics
        self.notifier = notifier
        self.sink = sink
        self.active = active
        self.http = http
        self.clock = clock
        self._warned_unmanaged: set[str] = set()
        self._drift_strikes = 0

    # ------------------------------------------------------------------ enveloppe commune

    def run(self, name: str, fn: Callable[[], None]) -> bool:
        """Execute une tache sans jamais laisser remonter d'exception (le planificateur survit)."""
        try:
            fn()
        except Exception:
            log.exception("echec de la tache %s", name)
            self.metrics.inc("vpn_job_runs_total", job=name, result="error")
            return False
        self.metrics.inc("vpn_job_runs_total", job=name, result="ok")
        self.metrics.set("vpn_job_last_success_timestamp", self.clock(), job=name)
        return True

    # ------------------------------------------------------------------ surveillance WireGuard

    def wg_watch(self) -> None:
        """Compare l'etat reel de WireGuard a la base, corrige, puis journalise les handshakes.

        Sert aussi de restauration apres un redemarrage (WireGuard repart sans les pairs ajoutes
        par `wg set`) et de relais pour une revocation dont le retrait avait echoue.
        """
        with self.db.lock:
            live = self._snapshot()
            self._enforce(live)
            if self.active.is_active():
                self._log_handshakes(live)

    def _snapshot(self) -> dict[str, list[LivePeer]]:
        live: dict[str, list[LivePeer]] = {}
        for iface in self.settings.interfaces:
            try:
                live[iface] = self.wg.dump(iface)
                self.metrics.set("vpn_wg_up", 1, interface=iface)
            except WireGuardError as exc:
                self.metrics.set("vpn_wg_up", 0, interface=iface)
                log.error("interface %s illisible : %s", iface, exc.message)
        return live

    def _try(self, action: str, fn: Callable[[], None], **fields) -> bool:
        try:
            fn()
            return True
        except WireGuardError as exc:
            self.audit.emit("wg.action_failed", level=logging.ERROR, action=action, error=exc.message, **fields)
            return False

    def _enforce(self, live: dict[str, list[LivePeer]]) -> None:
        active = {p.public_key: p for p in self.db.active_peers()}
        inactive = self.db.inactive_keys()
        unmanaged = 0
        for iface, peers in live.items():
            for lp in peers:
                key = lp.public_key
                mine = active.get(key)
                if mine is not None and mine.interface == iface:
                    expected = {f"{mine.address}/32"}
                    seen = {str(ipaddress.ip_network(a, strict=False)) for a in lp.allowed_ips}
                    if seen != expected and self._try(
                        "fix_allowed_ips", lambda m=mine, i=iface: self.wg.add_peer(i, m.public_key, [f"{m.address}/32"]),
                        key=key_id(key),
                    ):
                        self.audit.emit("peer.drift_fixed", level=logging.WARNING, key=key_id(key), interface=iface)
                elif mine is not None:
                    # Un pair d'une interface ne doit jamais apparaitre sur une autre.
                    if self._try("remove_wrong_interface", lambda i=iface, k=key: self.wg.remove_peer(i, k), key=key_id(key)):
                        self.audit.emit(
                            "peer.wrong_interface_removed", level=logging.WARNING, key=key_id(key), interface=iface,
                            expected=mine.interface,
                        )
                elif key in inactive:
                    if self._try("remove_revoked", lambda i=iface, k=key: self.wg.remove_peer(i, k), key=key_id(key)):
                        self.audit.emit("peer.revocation_enforced", level=logging.WARNING, key=key_id(key), interface=iface)
                else:
                    unmanaged += self._unmanaged(iface, lp)
        for peer in active.values():
            peers = live.get(peer.interface)
            if peers is not None and not any(lp.public_key == peer.public_key for lp in peers):
                if self._try(
                    "restore", lambda p=peer: self.wg.add_peer(p.interface, p.public_key, [f"{p.address}/32"]),
                    key=key_id(peer.public_key),
                ):
                    self.audit.emit("peer.restored", key=key_id(peer.public_key), interface=peer.interface)
        self.metrics.set("vpn_unmanaged_peers", unmanaged)

    def _unmanaged(self, iface: str, lp: LivePeer) -> int:
        """Pair inconnu de l'agent. Retourne 1 s'il reste en place (pour le compteur)."""
        policy = self.settings.reconcile.unmanaged_peers
        if policy == "revoke":
            if self._try("remove_unmanaged", lambda: self.wg.remove_peer(iface, lp.public_key), key=key_id(lp.public_key)):
                self.audit.emit("peer.unmanaged_removed", level=logging.WARNING, key=key_id(lp.public_key), interface=iface)
                return 0
            return 1
        if policy == "warn" and lp.public_key not in self._warned_unmanaged:
            self._warned_unmanaged.add(lp.public_key)
            self.audit.emit(
                "peer.unmanaged_detected", level=logging.WARNING, key=key_id(lp.public_key), interface=iface,
                allowed_ips=",".join(lp.allowed_ips),
            )
        return 1

    # ------------------------------------------------------------------ journal des handshakes

    def _log_handshakes(self, live: dict[str, list[LivePeer]]) -> None:
        cfg = self.settings.handshake
        for peer in self.db.active_peers():
            lp = next((p for p in live.get(peer.interface, []) if p.public_key == peer.public_key), None)
            if lp is None or lp.latest_handshake <= peer.last_handshake:
                continue
            ip, port = split_endpoint(lp.endpoint)
            endpoint_changed = ip is not None and peer.last_endpoint_ip is not None and ip != peer.last_endpoint_ip
            new_session = peer.last_handshake == 0 or (lp.latest_handshake - peer.last_handshake) > cfg.session_gap_s
            kind = "session_start" if new_session else "rekey"
            self.db.update_handshake(peer.id, lp.latest_handshake, ip, port)
            if kind == "rekey" and not endpoint_changed and not cfg.log_rekeys:
                continue
            record = {
                "event": "vpn.handshake",
                "kind": kind,
                "endpoint_changed": endpoint_changed,
                "iam_id": peer.iam_id,
                "device": peer.device_name,
                "profile": peer.profile,
                "interface": peer.interface,
                "tunnel_ip": peer.address,
                "client_ip": ip,
                "client_port": port,
                "via_relay": ip in cfg.relay_ips if ip else False,
                "handshake_at": iso(lp.latest_handshake),
                "key": key_id(peer.public_key),
            }
            self.handshake_log.emit(
                "vpn.handshake", **{k: v for k, v in record.items() if k != "event"}
            )
            self.sink.submit({**record, "node": self.settings.node.id, "ts": iso(self.clock())})
            self.metrics.inc("vpn_handshakes_logged_total", kind=kind)

    # ------------------------------------------------------------------ echeances

    def expiry(self) -> None:
        if not self.active.is_active():
            return
        now = self.clock()
        thresholds = self.settings.expiry.notify_days
        for peer in self.db.active_peers():
            if peer.expires_at <= now:
                self._expire(peer)
                continue
            remaining_days = (peer.expires_at - now) / 86400
            due = [d for d in thresholds if remaining_days <= d]
            if not due:
                continue
            threshold = min(due)
            if peer.last_notified_days is not None and threshold >= peer.last_notified_days:
                continue
            event = {
                "type": "vpn.peer.expiring",
                "iam_id": peer.iam_id,
                "device": peer.device_name,
                "profile": peer.profile,
                "tunnel_ip": peer.address,
                "expires_at": iso(peer.expires_at),
                "threshold_days": threshold,
                "days_left": round(remaining_days, 2),
            }
            if self.notifier.send(event):
                self.db.set_notified(peer.id, threshold)
                self.audit.emit(
                    "peer.expiry_notified", iam_id=peer.iam_id, device=peer.device_name, threshold_days=threshold
                )

    def _safe_revoke(self, peer: Peer, reason: str, actor: str) -> bool:
        """Revoque sans interrompre la boucle appelante (pair deja revoque entre-temps, etc.)."""
        try:
            self.service.revoke(peer.public_key, reason, actor=actor)
            return True
        except AgentError as exc:
            self.audit.emit(
                "job.revoke_skipped", level=logging.WARNING, key=key_id(peer.public_key), reason=exc.code
            )
            return False

    def _expire(self, peer: Peer) -> None:
        if not self._safe_revoke(peer, "expired", "job:expiry"):
            return
        self.notifier.send(
            {
                "type": "vpn.peer.expired",
                "iam_id": peer.iam_id,
                "device": peer.device_name,
                "profile": peer.profile,
                "expired_at": iso(peer.expires_at),
            }
        )

    # ------------------------------------------------------------------ rapprochement IAM

    def iam_reconcile(self) -> None:
        if not self.settings.iam.enabled or not self.active.is_active():
            return
        peers = self.db.active_peers()
        ids = sorted({p.iam_id for p in peers})
        if not ids:
            return
        try:
            accounts = self.iam.get_accounts(ids)
            self.metrics.set("vpn_iam_up", 1)
        except IamUnavailable as exc:
            # Resilience : IAM muet = on ne revoque rien, les sessions en cours se maintiennent.
            self.metrics.set("vpn_iam_up", 0)
            self.audit.emit("reconcile.iam_unavailable", level=logging.WARNING, error=exc.message)
            return
        decisions: list[tuple[Peer, str]] = []
        for peer in peers:
            if peer.iam_id not in accounts:
                continue
            account = accounts[peer.iam_id]
            if account is None:
                decisions.append((peer, "iam_account_absent"))
            elif not account.active:
                decisions.append((peer, "iam_account_inactive"))
            elif peer.profile not in account.vpn_profiles:
                decisions.append((peer, "iam_profile_not_allowed"))
        limit = self.settings.reconcile.max_revocations_per_run
        if limit and len(decisions) > limit:
            self.metrics.inc("vpn_reconcile_aborted_total")
            self.audit.emit(
                "reconcile.aborted", level=logging.CRITICAL, pending=len(decisions), limit=limit,
                hint="reponse IAM suspecte ou suspension massive : verifier puis traiter par evenements",
            )
            return
        for peer, reason in decisions:
            self.audit.emit(
                "reconcile.mismatch", level=logging.WARNING, iam_id=peer.iam_id, device=peer.device_name,
                key=key_id(peer.public_key), reason=reason,
            )
            self._safe_revoke(peer, reason, "job:iam_reconcile")

    # ------------------------------------------------------------------ controle HA

    def ha_verify(self) -> None:
        """Noeud actif : compare l'etat reel de WireGuard avec celui du noeud passif (objectif : 0 ecart)."""
        if not self.settings.ha.enabled or not self.active.is_active():
            return
        interfaces = self.settings.interfaces
        local = live_fingerprint(self.wg, interfaces)
        remote = remote_fingerprint(self.settings, self.http)
        if remote is None:
            self.metrics.set("vpn_ha_drift", 1)
            self.audit.emit("ha.peer_unreachable", level=logging.WARNING)
            return
        if local == remote:
            self._drift_strikes = 0
            self.metrics.set("vpn_ha_drift", 0)
            return
        # Deux constats consecutifs : laisse au noeud passif le temps d'appliquer le dernier instantane.
        self._drift_strikes += 1
        if self._drift_strikes >= 2:
            self.metrics.set("vpn_ha_drift", 1)
            self.audit.emit("ha.drift", level=logging.ERROR, local=local[:12], remote=remote[:12])
