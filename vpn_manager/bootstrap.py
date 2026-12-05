"""Assemblage de l'agent : construit tous les composants a partir de la configuration."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable

from .config import Settings
from .db import Database
from .ha import ActiveChecker, Replicator, live_fingerprint
from .http import Http
from .iam import IamClient, build_iam
from .jobs import Jobs
from .journal import HANDSHAKE_LOGGER, JsonEventLog
from .metrics import Metrics
from .outbound import HandshakeSink, Notifier
from .security import Authenticator
from .service import VpnService
from .utils import now_epoch
from .wireguard import CommandWg, MemoryWg, WgBackend

log = logging.getLogger("vpn_manager")


@dataclass
class Runtime:
    settings: Settings
    db: Database
    wg: WgBackend
    iam: IamClient
    auth: Authenticator
    service: VpnService
    jobs: Jobs
    metrics: Metrics
    audit: JsonEventLog
    handshake_log: JsonEventLog
    notifier: Notifier
    sink: HandshakeSink
    replicator: Replicator
    active: ActiveChecker
    http: Http
    use_scheduler: bool = True
    scheduler: object | None = None

    def start(self) -> None:
        self._warn_about_mode()
        self.sink.start()
        self.replicator.start()
        # Restauration immediate : WireGuard repart sans les pairs ajoutes par `wg set`.
        self.jobs.run("wg_watch", self.jobs.wg_watch)
        if self.use_scheduler:
            from .scheduler import build_scheduler  # import tardif : APScheduler n'est requis qu'ici

            self.scheduler = build_scheduler(self)
            self.scheduler.start()
        self.audit.emit(
            "agent.started", iam_enabled=self.settings.iam.enabled, active=self.active.is_active(),
            ha_enabled=self.settings.ha.enabled, profiles=sorted(self.settings.profiles),
        )

    def stop(self) -> None:
        if self.scheduler is not None:
            self.scheduler.shutdown(wait=False)
            self.scheduler = None
        self.replicator.stop()
        self.sink.stop()
        self.audit.emit("agent.stopped")

    def _warn_about_mode(self) -> None:
        s = self.settings
        if not s.iam.enabled:
            log.warning("IAM DESACTIVE (iam.enabled: false) : connexion utilisateur non verifiee, mode laboratoire")
        if not s.security.api_key:
            log.warning("security.api_key vide : l'API n'est pas authentifiee, mode laboratoire")
        if s.wireguard.backend == "memory":
            log.warning("backend WireGuard 'memory' : simulation, aucun vrai pair n'est cree")
        if s.handshake.relay_ips:
            log.info("relais declares %s : l'IP cliente journalisee est celle du relais", s.handshake.relay_ips)

    def fingerprint(self) -> str:
        return live_fingerprint(self.wg, self.settings.interfaces)

    def render_metrics(self) -> str:
        extra = [("vpn_node_active", {}, 1 if self.active.is_active() else 0),
                 ("vpn_iam_enabled", {}, 1 if self.settings.iam.enabled else 0)]
        counts = {name: 0 for name in self.settings.profiles}
        for peer in self.db.active_peers():
            counts[peer.profile] = counts.get(peer.profile, 0) + 1
        extra += [("vpn_peers_active", {"profile": name}, n) for name, n in sorted(counts.items())]
        return self.metrics.render(extra)


def build_runtime(
    settings: Settings,
    *,
    wg: WgBackend | None = None,
    iam: IamClient | None = None,
    http: Http | None = None,
    clock: Callable[[], int] = now_epoch,
    use_scheduler: bool = True,
) -> Runtime:
    http = http or Http(settings.http.ca_file)
    if wg is None:
        if settings.wireguard.backend == "memory":
            wg = MemoryWg(settings.interfaces)
        else:
            wg = CommandWg(settings.wireguard.binary, settings.wireguard.timeout_s)
    iam = iam or build_iam(settings, http)

    metrics = Metrics()
    audit = JsonEventLog(settings.node.id)
    handshake_log = JsonEventLog(settings.node.id, HANDSHAKE_LOGGER)
    db = Database(settings.database.path)
    active = ActiveChecker(settings.ha)
    auth = Authenticator(settings.security, settings.iam, iam, clock)
    service = VpnService(settings, db, wg, iam, audit, metrics, active, clock)
    notifier = Notifier(settings.backend, http)
    sink = HandshakeSink(settings.handshake, http)
    replicator = Replicator(settings, db, http, active, audit, metrics)
    jobs = Jobs(settings, db, wg, iam, service, audit, handshake_log, metrics, notifier, sink, active, http, clock)

    service.on_change = replicator.notify_change
    service.on_replica_applied = lambda: jobs.run("wg_watch", jobs.wg_watch)
    service.on_tunnel_open = notifier.notify_tunnel_open
    service.on_tunnel_close = notifier.notify_tunnel_close

    return Runtime(
        settings=settings, db=db, wg=wg, iam=iam, auth=auth, service=service, jobs=jobs, metrics=metrics,
        audit=audit, handshake_log=handshake_log, notifier=notifier, sink=sink, replicator=replicator,
        active=active, http=http, use_scheduler=use_scheduler,
    )
