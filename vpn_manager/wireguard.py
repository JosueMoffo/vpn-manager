"""Pilotage de WireGuard : implementation reelle (`wg`) et implementation en memoire."""

from __future__ import annotations

import base64
import hashlib
import subprocess
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, replace

from .errors import WireGuardError
from .utils import is_valid_iface, is_valid_wg_key


@dataclass(frozen=True)
class LivePeer:
    """Un pair tel que le noyau le voit (`wg show <if> dump`)."""

    interface: str
    public_key: str
    endpoint: str | None
    allowed_ips: tuple[str, ...]
    latest_handshake: int
    rx: int = 0
    tx: int = 0


class WgBackend(ABC):
    @abstractmethod
    def dump(self, interface: str) -> list[LivePeer]: ...

    @abstractmethod
    def add_peer(self, interface: str, public_key: str, allowed_ips: list[str]) -> None:
        """Ajoute le pair, ou remplace ses allowed-ips s'il existe deja."""

    @abstractmethod
    def remove_peer(self, interface: str, public_key: str) -> None:
        """Retire le pair. Sans effet (et sans erreur) s'il n'existe pas."""

    @abstractmethod
    def server_public_key(self, interface: str) -> str: ...


def parse_dump(interface: str, text: str) -> list[LivePeer]:
    """Analyse la sortie de `wg show <interface> dump`.

    Ligne 1 : interface (4 champs). Lignes suivantes : un pair par ligne, 8 champs separes
    par des tabulations : cle, preshared, endpoint, allowed-ips, handshake, rx, tx, keepalive.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    peers: list[LivePeer] = []
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            raise WireGuardError("sortie inattendue de wg dump", line=line[:80])
        key, _psk, endpoint, allowed, handshake, rx, tx = fields[:7]
        try:
            peers.append(
                LivePeer(
                    interface=interface,
                    public_key=key,
                    endpoint=None if endpoint == "(none)" else endpoint,
                    allowed_ips=() if allowed == "(none)" else tuple(a for a in allowed.split(",") if a),
                    latest_handshake=int(handshake),
                    rx=int(rx),
                    tx=int(tx),
                )
            )
        except ValueError as exc:
            raise WireGuardError("champ numerique invalide dans wg dump", line=line[:80]) from exc
    return peers


class CommandWg(WgBackend):
    """Backend reel : appelle le binaire `wg` (jamais via un shell)."""

    def __init__(self, binary: str = "wg", timeout_s: float = 10.0, runner=subprocess.run) -> None:
        self._binary = binary
        self._timeout = timeout_s
        self._runner = runner

    def _run(self, *args: str) -> str:
        try:
            done = self._runner([self._binary, *args], capture_output=True, text=True, timeout=self._timeout)
        except FileNotFoundError as exc:
            raise WireGuardError(f"binaire introuvable : {self._binary}") from exc
        except subprocess.TimeoutExpired as exc:
            raise WireGuardError(f"delai depasse pour wg {args[0]}") from exc
        if done.returncode != 0:
            raise WireGuardError(f"wg {args[0]} a echoue", stderr=(done.stderr or "").strip()[:300])
        return done.stdout

    @staticmethod
    def _check(interface: str, public_key: str | None = None) -> None:
        if not is_valid_iface(interface):
            raise WireGuardError("nom d'interface invalide")
        if public_key is not None and not is_valid_wg_key(public_key):
            raise WireGuardError("cle publique invalide")

    def dump(self, interface: str) -> list[LivePeer]:
        self._check(interface)
        return parse_dump(interface, self._run("show", interface, "dump"))

    def add_peer(self, interface: str, public_key: str, allowed_ips: list[str]) -> None:
        self._check(interface, public_key)
        self._run("set", interface, "peer", public_key, "allowed-ips", ",".join(allowed_ips))

    def remove_peer(self, interface: str, public_key: str) -> None:
        self._check(interface, public_key)
        self._run("set", interface, "peer", public_key, "remove")

    def server_public_key(self, interface: str) -> str:
        self._check(interface)
        key = self._run("show", interface, "public-key").strip()
        if not is_valid_wg_key(key):
            raise WireGuardError("cle publique du serveur illisible")
        return key


class MemoryWg(WgBackend):
    """Simulation en memoire (developpement, tests, `wireguard.backend: memory`)."""

    def __init__(self, interfaces: list[str] | None = None) -> None:
        self._lock = threading.RLock()
        self._peers: dict[str, dict[str, LivePeer]] = {}
        self._down: set[str] = set()
        self.fail_next: dict[str, int] = {}
        self.calls: list[tuple] = []
        for name in interfaces or []:
            self._peers[name] = {}

    # ---- aides pour les tests et la simulation
    def set_down(self, interface: str, down: bool = True) -> None:
        with self._lock:
            (self._down.add if down else self._down.discard)(interface)

    def inject_failure(self, operation: str, times: int = 1) -> None:
        """Fait echouer les `times` prochains appels de `operation` ('add', 'remove', 'dump')."""
        with self._lock:
            self.fail_next[operation] = times

    def simulate_handshake(self, interface: str, public_key: str, endpoint: str, at: int) -> None:
        with self._lock:
            peer = self._peers[interface][public_key]
            self._peers[interface][public_key] = replace(peer, endpoint=endpoint, latest_handshake=at)

    def put_raw(self, interface: str, public_key: str, allowed_ips: list[str]) -> None:
        """Insere un pair 'hors agent' (simule un pair cree a la main avec `wg set`)."""
        with self._lock:
            self._peers.setdefault(interface, {})[public_key] = LivePeer(
                interface, public_key, None, tuple(allowed_ips), 0
            )

    def keys(self, interface: str) -> set[str]:
        with self._lock:
            return set(self._peers.get(interface, {}))

    def _maybe_fail(self, operation: str, interface: str) -> None:
        if interface in self._down:
            raise WireGuardError(f"interface {interface} indisponible")
        left = self.fail_next.get(operation, 0)
        if left > 0:
            self.fail_next[operation] = left - 1
            raise WireGuardError(f"echec injecte ({operation})")

    # ---- interface WgBackend
    def dump(self, interface: str) -> list[LivePeer]:
        with self._lock:
            self.calls.append(("dump", interface))
            self._maybe_fail("dump", interface)
            return list(self._peers.setdefault(interface, {}).values())

    def add_peer(self, interface: str, public_key: str, allowed_ips: list[str]) -> None:
        if not is_valid_wg_key(public_key):
            raise WireGuardError("cle publique invalide")
        with self._lock:
            self.calls.append(("add", interface, public_key, tuple(allowed_ips)))
            self._maybe_fail("add", interface)
            table = self._peers.setdefault(interface, {})
            # Comme le noyau : une adresse n'appartient qu'a un seul pair (le dernier gagne).
            for key, other in list(table.items()):
                if key != public_key and set(other.allowed_ips) & set(allowed_ips):
                    table[key] = replace(other, allowed_ips=tuple(a for a in other.allowed_ips if a not in allowed_ips))
            current = table.get(public_key)
            if current is None:
                table[public_key] = LivePeer(interface, public_key, None, tuple(allowed_ips), 0)
            else:
                table[public_key] = replace(current, allowed_ips=tuple(allowed_ips))

    def remove_peer(self, interface: str, public_key: str) -> None:
        with self._lock:
            self.calls.append(("remove", interface, public_key))
            self._maybe_fail("remove", interface)
            self._peers.setdefault(interface, {}).pop(public_key, None)

    def server_public_key(self, interface: str) -> str:
        return base64.b64encode(hashlib.sha256(f"server:{interface}".encode()).digest()).decode()
