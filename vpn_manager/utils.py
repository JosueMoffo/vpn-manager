"""Fonctions utilitaires sans dependance."""

from __future__ import annotations

import base64
import binascii
import re
import time
from datetime import datetime, timezone

_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")


def is_valid_wg_key(value: object) -> bool:
    """Vrai si `value` est une cle WireGuard (32 octets en base64 standard)."""
    if not isinstance(value, str) or not _KEY_RE.match(value):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def is_valid_iface(value: object) -> bool:
    return isinstance(value, str) and bool(_IFACE_RE.match(value))


def key_id(public_key: str) -> str:
    """Identifiant court d'une cle pour les journaux (8 premiers caracteres)."""
    return public_key[:8]


def now_epoch() -> int:
    return int(time.time())


def iso(ts: int | None) -> str | None:
    """Epoch en secondes vers ISO 8601 UTC ('2026-11-01T06:00:00Z')."""
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_endpoint(endpoint: str | None) -> tuple[str | None, int | None]:
    """Decoupe 'ip:port' ou '[ipv6]:port' en (ip, port)."""
    if not endpoint:
        return None, None
    host, sep, port = endpoint.rpartition(":")
    if not sep:
        return endpoint, None
    host = host.strip("[]")
    try:
        return host, int(port)
    except ValueError:
        return host, None
