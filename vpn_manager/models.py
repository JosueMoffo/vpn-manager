"""Modeles : objets metier internes et schemas de l'API."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .utils import iso

EventType = Literal["account.suspended", "account.deleted", "subscription.expired"]


@dataclass(frozen=True)
class Peer:
    """Une ligne de la table `peers` (correspondance cle publique <-> identite IAM)."""

    id: int
    public_key: str
    iam_id: str
    device_name: str
    profile: str
    interface: str
    address: str
    status: str
    created_at: int
    expires_at: int
    renewed_from: str | None
    revoked_at: int | None
    revoke_reason: str | None
    last_notified_days: int | None
    last_handshake: int
    last_endpoint_ip: str | None
    last_endpoint_port: int | None


@dataclass(frozen=True)
class ClientConfig:
    """Bloc de configuration remis au client (jamais de cle privee)."""

    text: str
    address: str
    dns: tuple[str, ...]
    mtu: int
    server_public_key: str
    endpoint: str
    allowed_ips: tuple[str, ...]
    keepalive: int


# ---------------------------------------------------------------- schemas de l'API


class EnrolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    iam_id: str = Field(min_length=1, max_length=128)
    public_key: str = Field(max_length=64)
    device_name: str = Field(min_length=1, max_length=64)
    profile: str = Field(default="user", max_length=32)


class RenewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_public_key: str = Field(max_length=64)


class EventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: EventType
    iam_id: str = Field(min_length=1, max_length=128)


class PeerOut(BaseModel):
    public_key: str
    iam_id: str
    device_name: str
    profile: str
    interface: str
    tunnel_ip: str
    status: str
    created_at: str
    expires_at: str
    revoked_at: str | None = None
    revoke_reason: str | None = None
    last_handshake: str | None = None
    last_client_ip: str | None = None
    last_client_port: int | None = None


class ClientConfigOut(BaseModel):
    text: str
    suggested_filename: str
    address: str
    dns: list[str]
    mtu: int
    server_public_key: str
    endpoint: str
    allowed_ips: list[str]
    persistent_keepalive: int


class EnrolResponse(BaseModel):
    peer: PeerOut
    config: ClientConfigOut


class RevokeResponse(BaseModel):
    status: Literal["revoked"]
    public_key: str
    iam_id: str
    enforced: bool


class EventResponse(BaseModel):
    iam_id: str
    revoked: int
    not_enforced: int


def peer_out(peer: Peer) -> PeerOut:
    return PeerOut(
        public_key=peer.public_key,
        iam_id=peer.iam_id,
        device_name=peer.device_name,
        profile=peer.profile,
        interface=peer.interface,
        tunnel_ip=peer.address,
        status=peer.status,
        created_at=iso(peer.created_at),
        expires_at=iso(peer.expires_at),
        revoked_at=iso(peer.revoked_at),
        revoke_reason=peer.revoke_reason,
        last_handshake=iso(peer.last_handshake) if peer.last_handshake else None,
        last_client_ip=peer.last_endpoint_ip,
        last_client_port=peer.last_endpoint_port,
    )


def config_out(peer: Peer, cfg: ClientConfig) -> ClientConfigOut:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", f"vpn-{peer.profile}-{peer.device_name}").strip("-")
    return ClientConfigOut(
        text=cfg.text,
        suggested_filename=f"{safe}.conf",
        address=cfg.address,
        dns=list(cfg.dns),
        mtu=cfg.mtu,
        server_public_key=cfg.server_public_key,
        endpoint=cfg.endpoint,
        allowed_ips=list(cfg.allowed_ips),
        persistent_keepalive=cfg.keepalive,
    )


def enrol_response(peer: Peer, cfg: ClientConfig) -> EnrolResponse:
    return EnrolResponse(peer=peer_out(peer), config=config_out(peer, cfg))
