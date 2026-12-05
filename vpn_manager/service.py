"""Logique metier : enrolement, revocation, renouvellement, evenements IAM."""

from __future__ import annotations

import ipaddress
import logging
import re
import sqlite3
from typing import Callable

from .config import ProfileCfg, Settings
from .db import Database
from .errors import (
    AccessDenied,
    AgentError,
    Conflict,
    NotActiveNode,
    NotFound,
    ValidationFailed,
    WireGuardError,
)
from .ha import ActiveChecker
from .iam import Account, IamClient
from .journal import JsonEventLog
from .metrics import Metrics
from .models import ClientConfig, Peer
from .utils import iso, is_valid_wg_key, key_id, now_epoch
from .wireguard import LivePeer, WgBackend

PLACEHOLDER_KEY = "COLLER_VOTRE_CLE_PRIVEE_ICI"

EVENT_REASONS = {
    "account.suspended": "account_suspended",
    "account.deleted": "account_deleted",
    "subscription.expired": "subscription_expired",
}

_DEVICE_RE = re.compile(r"^[\w .@()+-]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class VpnService:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        wg: WgBackend,
        iam: IamClient,
        audit: JsonEventLog,
        metrics: Metrics,
        active: ActiveChecker,
        clock: Callable[[], int] = now_epoch,
    ) -> None:
        self.settings = settings
        self.db = db
        self.wg = wg
        self.iam = iam
        self.audit = audit
        self.metrics = metrics
        self.active = active
        self.clock = clock
        self.lock = db.lock
        # Crochets branches par bootstrap : replication apres modification, application d'un instantane.
        self.on_change: Callable[[], None] = lambda: None
        self.on_replica_applied: Callable[[], None] = lambda: None
        # Branche par bootstrap : notifie l'agent reseau a chaque ouverture/fermeture de tunnel.
        self.on_tunnel_open: Callable[[object, str, str], bool] = lambda peer, node, ts: True
        self.on_tunnel_close: Callable[[object, str, str, str], bool] = lambda peer, reason, node, ts: True

    # ================================================================= lecture

    def get_active(self, public_key: str) -> Peer:
        peer = self.db.get_active_by_key(public_key)
        if peer is None:
            raise NotFound("aucun pair actif avec cette cle", code="peer_not_found")
        return peer

    def list_peers(self, include_inactive: bool = False) -> list[Peer]:
        return self.db.list_peers() if include_inactive else self.db.active_peers()

    def list_for_account(self, iam_id: str, include_inactive: bool = False) -> list[Peer]:
        status = None if include_inactive else "active"
        return self.db.list_peers(status=status, iam_id=iam_id)

    # ================================================================= enrolement

    def enrol(
        self, iam_id: str, public_key: str, device_name: str, profile: str = "user", actor: str = "service"
    ) -> tuple[Peer, ClientConfig]:
        with self.metrics.timer("enrol"):
            try:
                result = self._enrol(iam_id, public_key, device_name, profile)
            except AgentError as exc:
                self.metrics.inc("vpn_refusals_total", operation="enrol", reason=exc.code)
                self.audit.emit(
                    "peer.enrol_refused", level=logging.WARNING, iam_id=iam_id, device=device_name,
                    profile=profile, reason=exc.code, actor=actor,
                )
                raise
        peer, _ = result
        self.metrics.inc("vpn_enrolments_total", profile=peer.profile)
        self.audit.emit(
            "peer.enrolled", iam_id=peer.iam_id, device=peer.device_name, profile=peer.profile,
            interface=peer.interface, tunnel_ip=peer.address, key=key_id(peer.public_key),
            expires_at=iso(peer.expires_at), actor=actor,
        )
        self.on_change()
        self.on_tunnel_open(peer, self.settings.node.id, iso(self.clock()))
        return result

    def _enrol(self, iam_id: str, public_key: str, device_name: str, profile: str) -> tuple[Peer, ClientConfig]:
        self._require_active()
        prof = self._profile(profile)
        iam_id = self._clean_iam_id(iam_id)
        if not is_valid_wg_key(public_key):
            raise ValidationFailed("cle publique WireGuard invalide", code="invalid_public_key")
        name = self._clean_device(device_name)

        # Appels reseau (IAM, WireGuard) avant de prendre le verrou.
        self._check_account(self.iam.get_account(iam_id), profile)
        server_key = self.wg.server_public_key(prof.interface)

        try:
            with self.db.transaction():
                if self.db.get_active_by_key(public_key):
                    raise Conflict("cette cle publique est deja enrolee", code="key_already_enrolled")
                live = self._live_all(prof.interface)
                if any(p.public_key == public_key for peers in live.values() for p in peers):
                    raise Conflict("cette cle est deja presente dans WireGuard", code="key_in_use")
                if self.db.count_active(iam_id, profile) >= prof.max_devices:
                    raise Conflict(
                        f"plafond de {prof.max_devices} appareil(s) atteint pour ce profil", code="device_limit"
                    )
                if self.db.device_exists(iam_id, profile, name):
                    raise Conflict("un appareil porte deja ce nom", code="device_name_taken")
                address = self._allocate(prof, live.get(prof.interface, []))
                now = self.clock()
                peer = self.db.insert_peer(
                    public_key=public_key, iam_id=iam_id, device_name=name, profile=profile,
                    interface=prof.interface, address=address, created_at=now,
                    expires_at=now + prof.validity_days * 86400,
                )
                self.wg.add_peer(prof.interface, public_key, [f"{address}/32"])
        except sqlite3.IntegrityError as exc:
            raise Conflict("conflit d'unicite en base", code="conflict") from exc
        return peer, self._client_config(peer, prof, server_key)

    # ================================================================= revocation

    def revoke(self, public_key: str, reason: str, actor: str = "service") -> tuple[Peer, bool]:
        """Revoque un pair actif. Retourne (pair, applique) ; `applique` est faux si WireGuard
        n'a pas pu retirer le pair : la tache de surveillance recommence alors jusqu'au succes."""
        self._require_active()
        with self.metrics.timer("revoke"), self.lock:
            peer = self.get_active(public_key)
            enforced = self._revoke_peer(peer, reason, actor)
        self.on_change()
        return peer, enforced

    def _revoke_peer(self, peer: Peer, reason: str, actor: str) -> bool:
        # L'intention est durcie en base d'abord ; le retrait WireGuard suit (et se repete si besoin).
        self.db.mark_inactive(peer.id, "revoked", reason, self.clock())
        enforced = True
        try:
            self.wg.remove_peer(peer.interface, peer.public_key)
        except WireGuardError as exc:
            enforced = False
            self.audit.emit(
                "peer.revoke_not_enforced", level=logging.ERROR, iam_id=peer.iam_id, key=key_id(peer.public_key),
                error=exc.message,
            )
        self.metrics.inc("vpn_revocations_total", reason=reason)
        self.audit.emit(
            "peer.revoked", iam_id=peer.iam_id, device=peer.device_name, profile=peer.profile,
            interface=peer.interface, tunnel_ip=peer.address, key=key_id(peer.public_key),
            reason=reason, enforced=enforced, actor=actor,
        )
        self.on_tunnel_close(peer, reason, self.settings.node.id, iso(self.clock()))
        return enforced

    def revoke_account(self, iam_id: str, reason: str, actor: str = "service") -> tuple[int, int]:
        """Revoque tous les appareils actifs d'un compte. Retourne (revoques, non appliques)."""
        self._require_active()
        revoked = not_enforced = 0
        with self.metrics.timer("revoke_account"), self.lock:
            for peer in self.db.list_peers(status="active", iam_id=iam_id):
                if not self._revoke_peer(peer, reason, actor):
                    not_enforced += 1
                revoked += 1
        if revoked:
            self.on_change()
        return revoked, not_enforced

    def handle_event(self, event_type: str, iam_id: str, actor: str = "service") -> dict:
        reason = EVENT_REASONS.get(event_type)
        if reason is None:
            raise ValidationFailed(f"type d'evenement inconnu : {event_type}", code="unknown_event")
        self.audit.emit("iam.event", event_type=event_type, iam_id=iam_id, actor=actor)
        revoked, not_enforced = self.revoke_account(iam_id, reason, actor)
        return {"iam_id": iam_id, "revoked": revoked, "not_enforced": not_enforced}

    # ================================================================= renouvellement

    def renew(self, old_key: str, new_key: str, actor: str = "service") -> tuple[Peer, ClientConfig]:
        with self.metrics.timer("renew"):
            try:
                new, config = self._renew(old_key, new_key)
            except AgentError as exc:
                self.metrics.inc("vpn_refusals_total", operation="renew", reason=exc.code)
                self.audit.emit(
                    "peer.renew_refused", level=logging.WARNING, key=key_id(old_key or ""), reason=exc.code,
                    actor=actor,
                )
                raise
        self.metrics.inc("vpn_renewals_total", profile=new.profile)
        self.audit.emit(
            "peer.renewed", iam_id=new.iam_id, device=new.device_name, profile=new.profile,
            tunnel_ip=new.address, old_key=key_id(old_key), key=key_id(new.public_key),
            expires_at=iso(new.expires_at), actor=actor,
        )
        self.on_change()
        return new, config

    def _renew(self, old_key: str, new_key: str) -> tuple[Peer, ClientConfig]:
        self._require_active()
        if not is_valid_wg_key(new_key):
            raise ValidationFailed("nouvelle cle publique invalide", code="invalid_public_key")
        old = self.get_active(old_key)
        if new_key == old_key:
            raise ValidationFailed("la nouvelle cle doit differer de l'ancienne", code="same_key")
        self._check_account(self.iam.get_account(old.iam_id), old.profile)
        prof = self._profile(old.profile)
        server_key = self.wg.server_public_key(old.interface)

        with self.db.transaction():
            old = self.get_active(old_key)  # relu sous verrou
            if self.db.get_active_by_key(new_key):
                raise Conflict("la nouvelle cle est deja enrolee", code="key_already_enrolled")
            live = self._live_all(old.interface)
            if any(p.public_key == new_key for peers in live.values() for p in peers):
                raise Conflict("la nouvelle cle est deja presente dans WireGuard", code="key_in_use")
            now = self.clock()
            self.db.mark_inactive(old.id, "replaced", "key_renewed", now)
            new = self.db.insert_peer(
                public_key=new_key, iam_id=old.iam_id, device_name=old.device_name, profile=old.profile,
                interface=old.interface, address=old.address, created_at=now,
                expires_at=now + prof.validity_days * 86400, renewed_from=old_key,
            )
            # Ajout avant retrait : un echec d'ajout n'a rien change ; un echec de retrait laisse un
            # pair sans adresse (le noyau a transfere l'adresse), que la surveillance retire ensuite.
            self.wg.add_peer(new.interface, new_key, [f"{new.address}/32"])
            try:
                self.wg.remove_peer(old.interface, old_key)
            except WireGuardError as exc:
                self.audit.emit(
                    "peer.old_key_not_removed", level=logging.ERROR, key=key_id(old_key), error=exc.message
                )
        return new, self._client_config(new, prof, server_key)

    # ================================================================= replication HA

    def apply_replica(self, data: bytes) -> None:
        """Applique un instantane recu du noeud actif. Refuse si ce noeud est lui-meme actif."""
        if self.active.is_active():
            raise Conflict("ce noeud est actif : instantane refuse", code="node_is_active")
        try:
            self.db.restore_bytes(data)
        except ValueError as exc:
            raise ValidationFailed(str(exc), code="invalid_snapshot") from exc
        self.audit.emit("ha.replica_applied", size=len(data))
        self.on_replica_applied()

    # ================================================================= aides internes

    def _require_active(self) -> None:
        if not self.active.is_active():
            raise NotActiveNode("ce noeud est passif : adresser la requete au noeud actif")

    def _profile(self, name: str) -> ProfileCfg:
        prof = self.settings.profiles.get(name)
        if prof is None:
            raise ValidationFailed(
                f"profil inconnu : {name}", code="unknown_profile", allowed=sorted(self.settings.profiles)
            )
        return prof

    @staticmethod
    def _clean_iam_id(iam_id: str) -> str:
        value = (iam_id or "").strip()
        if not value or len(value) > 128 or _CONTROL_RE.search(value):
            raise ValidationFailed("identifiant IAM invalide", code="invalid_iam_id")
        return value

    @staticmethod
    def _clean_device(device_name: str) -> str:
        value = " ".join((device_name or "").split())
        if not _DEVICE_RE.match(value):
            raise ValidationFailed(
                "nom d'appareil invalide (1 a 64 caracteres : lettres, chiffres, espace, . _ - @ ( ) +)",
                code="invalid_device_name",
            )
        return value

    @staticmethod
    def _check_account(account: Account | None, profile: str) -> None:
        if account is None:
            raise AccessDenied("compte inconnu de l'IAM", code="account_unknown")
        if not account.active:
            raise AccessDenied("compte suspendu ou inactif", code="account_inactive")
        if profile not in account.vpn_profiles:
            raise AccessDenied(f"le compte n'a pas le droit au profil {profile}", code="profile_not_allowed")

    def _live_all(self, target_interface: str) -> dict[str, list[LivePeer]]:
        """Etat reel de toutes les interfaces. L'interface cible doit repondre ; les autres sont facultatives."""
        live: dict[str, list[LivePeer]] = {}
        for iface in self.settings.interfaces:
            try:
                live[iface] = self.wg.dump(iface)
            except WireGuardError:
                if iface == target_interface:
                    raise
        return live

    def _allocate(self, prof: ProfileCfg, live_target: list[LivePeer]) -> str:
        used = set(self.db.active_addresses(prof.interface)) | set(prof.reserved)
        for peer in live_target:  # adresses prises par des pairs hors agent
            for item in peer.allowed_ips:
                net = ipaddress.ip_network(item, strict=False)
                if net.prefixlen == 32:
                    used.add(str(net.network_address))
        for host in prof.network.hosts():
            if str(host) not in used:
                return str(host)
        raise Conflict(f"plus d'adresse libre dans le pool {prof.pool}", code="pool_exhausted")

    def _client_config(self, peer: Peer, prof: ProfileCfg, server_public_key: str) -> ClientConfig:
        cfg = self.settings.client
        endpoint = f"{cfg.endpoint_host}:{prof.endpoint_port}"
        lines = ["[Interface]", f"PrivateKey = {PLACEHOLDER_KEY}", f"Address = {peer.address}/32"]
        if cfg.dns:
            lines.append("DNS = " + ", ".join(cfg.dns))
        lines.append(f"MTU = {cfg.mtu}")
        lines += ["", "[Peer]", f"PublicKey = {server_public_key}", f"Endpoint = {endpoint}",
                  f"AllowedIPs = {', '.join(prof.allowed_ips)}"]
        if cfg.keepalive:
            lines.append(f"PersistentKeepalive = {cfg.keepalive}")
        return ClientConfig(
            text="\n".join(lines) + "\n",
            address=f"{peer.address}/32",
            dns=tuple(cfg.dns),
            mtu=cfg.mtu,
            server_public_key=server_public_key,
            endpoint=endpoint,
            allowed_ips=tuple(prof.allowed_ips),
            keepalive=cfg.keepalive,
        )
