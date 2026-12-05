"""Envois sortants : notifications vers le Backend, destinations des journaux de handshake."""

from __future__ import annotations

import logging
import queue
import threading

from .config import BackendCfg, HandshakeCfg
from .http import Http, HttpError

log = logging.getLogger("vpn_manager.outbound")


class Notifier:
    """Notifie le Backend (qui previent l'utilisateur via le portail)."""

    def __init__(self, cfg: BackendCfg, http: Http) -> None:
        self._cfg = cfg
        self._http = http

    def notify_tunnel_open(self, peer: object, node: str, ts: str) -> bool:
        """Notifie gandal-agent (ou le Backend) de l'ouverture d'un tunnel VPN."""
        from .utils import key_id
        return self.send({
            "type": "vpn.tunnel.open",
            "action": "open",
            "iam_id": peer.iam_id,
            "tunnel_ip": peer.address,
            "interface": peer.interface,
            "profile": peer.profile,
            "device_name": peer.device_name,
            "public_key": key_id(peer.public_key),
            "expires_at": peer.expires_at,
            "node": node,
            "ts": ts,
        })

    def notify_tunnel_close(self, peer: object, reason: str, node: str, ts: str) -> bool:
        """Notifie gandal-agent (ou le Backend) de la fermeture d'un tunnel VPN."""
        from .utils import key_id
        return self.send({
            "type": "vpn.tunnel.close",
            "action": "close",
            "iam_id": peer.iam_id,
            "tunnel_ip": peer.address,
            "interface": peer.interface,
            "reason": reason,
            "public_key": key_id(peer.public_key),
            "node": node,
            "ts": ts,
        })

    def send(self, event: dict) -> bool:
        """True si l'evenement est livre (ou si aucune URL n'est configuree : journalisation seule)."""
        if not self._cfg.notify_url:
            log.info("notification (sans URL Backend) : %s", event)
            return True
        headers = {"Authorization": f"Bearer {self._cfg.api_key}"} if self._cfg.api_key else {}
        try:
            resp = self._http.post_json(self._cfg.notify_url, event, headers=headers, timeout=self._cfg.timeout_s)
        except HttpError as exc:
            log.warning("notification non livree (%s) : %s", event.get("type"), exc)
            return False
        if 200 <= resp.status < 300:
            return True
        log.warning("notification refusee par le Backend (HTTP %s) : %s", resp.status, event.get("type"))
        return False


class HandshakeSink:
    """Transmet les enregistrements de handshake (SecTraffic, Monitoring) sans bloquer l'agent."""

    def __init__(self, cfg: HandshakeCfg, http: Http, maxsize: int = 2000) -> None:
        self._urls = list(cfg.sink_urls)
        self._timeout = cfg.sink_timeout_s
        self._http = http
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.dropped = 0
        self.failed = 0

    def submit(self, record: dict) -> None:
        if not self._urls:
            return
        try:
            self._queue.put_nowait(record)
        except queue.Full:
            self.dropped += 1

    def start(self) -> None:
        if not self._urls or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="handshake-sink", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def flush(self) -> None:
        """Attend que la file soit videe (tests, arret propre)."""
        self._queue.join()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                record = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                for url in self._urls:
                    try:
                        resp = self._http.post_json(url, record, timeout=self._timeout)
                        if resp.status >= 300:
                            self.failed += 1
                            log.warning("destination %s : HTTP %s", url, resp.status)
                    except HttpError as exc:
                        self.failed += 1
                        log.warning("destination %s injoignable : %s", url, exc)
            finally:
                self._queue.task_done()
