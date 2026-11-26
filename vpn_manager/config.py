"""Chargement et validation de la configuration YAML.

Toutes les valeurs dynamiques de l'agent vivent ici : rien n'est code en dur
dans le reste du programme.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

DEFAULT_CONFIG_PATH = "/etc/vpn-manager/config.yaml"

_IFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")
_PROFILE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


class ConfigError(Exception):
    """Configuration illisible ou invalide."""


class _Model(BaseModel):
    # extra="forbid" : une faute de frappe dans le YAML est une erreur, pas un oubli silencieux.
    model_config = ConfigDict(extra="forbid")


class NodeCfg(_Model):
    id: str = "vpn-gw-1"


class ApiCfg(_Model):
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    docs_enabled: bool = True
    max_replica_bytes: int = Field(default=64 * 1024 * 1024, ge=1024)


class SecurityCfg(_Model):
    # Secret partage avec le Backend (en-tete X-API-Key). Vide = aucune authentification
    # de service : tolere uniquement quand iam.enabled est false (laboratoire).
    api_key: str = ""


class IamCfg(_Model):
    # Interrupteur principal : false = IAM simule (tous les comptes actifs, tous les profils,
    # connexion utilisateur non verifiee) ; true = verification stricte aupres de l'IAM.
    enabled: bool = False
    introspect_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    account_url: str = ""
    service_token: str = ""
    timeout_s: float = Field(default=3.0, gt=0)
    subject_claim: str = "sub"
    roles_claim: str = "roles"
    admin_role: str = "vpn-admin"
    account_active_field: str = "active"
    account_profiles_field: str = "vpn_profiles"
    token_cache_s: int = Field(default=30, ge=0)

    @model_validator(mode="after")
    def _required_when_enabled(self):
        if self.enabled:
            names = ("introspect_url", "account_url", "client_id", "client_secret")
            missing = [n for n in names if not getattr(self, n)]
            if missing:
                raise ValueError("iam.enabled est true mais ces champs sont vides : " + ", ".join(missing))
            if "{iam_id}" not in self.account_url:
                raise ValueError("iam.account_url doit contenir le marqueur {iam_id}")
        return self


class ProfileCfg(_Model):
    interface: str
    pool: str
    reserved: list[str] = Field(default_factory=list)
    endpoint_port: int = Field(ge=1, le=65535)
    allowed_ips: list[str] = Field(default_factory=lambda: ["10.0.0.0/8"])
    max_devices: int = Field(default=3, ge=1)
    validity_days: int = Field(default=90, ge=1)

    @field_validator("interface")
    @classmethod
    def _check_interface(cls, value: str) -> str:
        if not _IFACE_RE.match(value):
            raise ValueError("nom d'interface invalide (15 caracteres max : lettres, chiffres, _=+.-)")
        return value

    @field_validator("allowed_ips")
    @classmethod
    def _check_allowed_ips(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("allowed_ips ne peut pas etre vide")
        out = []
        for item in value:
            try:
                out.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise ValueError(f"reseau invalide dans allowed_ips : {item}") from exc
        return out

    @model_validator(mode="after")
    def _check_pool(self):
        try:
            net = ipaddress.ip_network(self.pool, strict=True)
        except ValueError as exc:
            raise ValueError(f"pool invalide : {self.pool}") from exc
        if net.version != 4 or net.prefixlen > 30:
            raise ValueError("le pool doit etre un reseau IPv4 de taille /30 ou plus grande")
        normalized = []
        for item in self.reserved:
            try:
                addr = ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError(f"adresse reservee invalide : {item}") from exc
            if addr not in net:
                raise ValueError(f"l'adresse reservee {item} n'est pas dans le pool {self.pool}")
            normalized.append(str(addr))
        self.reserved = normalized
        self.pool = str(net)
        return self

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.pool)


class ClientCfg(_Model):
    # Adresse publique vue par les clients (IP de la DMZ, ou du relais AWS en phase 2 bis).
    endpoint_host: str
    dns: list[str] = Field(default_factory=list)
    mtu: int = Field(default=1380, ge=576, le=1500)
    keepalive: int = Field(default=25, ge=0, le=65535)

    @field_validator("endpoint_host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        value = value.strip()
        if not value or any(c.isspace() for c in value) or "/" in value:
            raise ValueError("endpoint_host invalide")
        try:
            if ipaddress.ip_address(value.strip("[]")).version == 6:
                return "[" + value.strip("[]") + "]"
        except ValueError:
            pass
        return value

    @field_validator("dns")
    @classmethod
    def _check_dns(cls, value: list[str]) -> list[str]:
        for item in value:
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError(f"adresse DNS invalide : {item}") from exc
        return value


class WireguardCfg(_Model):
    # "command" : pilote le vrai WireGuard avec `wg`. "memory" : simulation en memoire
    # (developpement, tests, essais sur un poste sans WireGuard).
    backend: Literal["command", "memory"] = "command"
    binary: str = "wg"
    timeout_s: float = Field(default=10.0, gt=0)


class DatabaseCfg(_Model):
    path: str = "/var/lib/vpn-manager/vpn-manager.db"


class LoggingCfg(_Model):
    dir: str = "/var/log/vpn-manager"  # vide = pas de fichiers, stdout (journald) seulement
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    to_stdout: bool = True
    max_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    backups: int = Field(default=10, ge=1)


class JobsCfg(_Model):
    wg_watch_interval_s: int = Field(default=15, ge=1)
    expiry_interval_s: int = Field(default=600, ge=1)
    iam_reconcile_interval_s: int = Field(default=300, ge=1)


class ReconcileCfg(_Model):
    # Pair present dans WireGuard mais inconnu de l'agent : warn | revoke | ignore.
    unmanaged_peers: Literal["warn", "revoke", "ignore"] = "warn"
    # Coupe-circuit : au-dela, le rapprochement IAM n'applique rien et alerte (0 = illimite).
    max_revocations_per_run: int = Field(default=20, ge=0)


class HandshakeCfg(_Model):
    log_rekeys: bool = True
    session_gap_s: int = Field(default=300, ge=1)
    relay_ips: list[str] = Field(default_factory=list)
    sink_urls: list[str] = Field(default_factory=list)
    sink_timeout_s: float = Field(default=2.0, gt=0)

    @field_validator("relay_ips")
    @classmethod
    def _check_relays(cls, value: list[str]) -> list[str]:
        for item in value:
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError(f"adresse invalide dans relay_ips : {item}") from exc
        return value


class ExpiryCfg(_Model):
    notify_days: list[int] = Field(default_factory=lambda: [1, 3, 7])  # croissant, comme apres validation

    @field_validator("notify_days")
    @classmethod
    def _check_days(cls, value: list[int]) -> list[int]:
        if any(d < 1 for d in value) or len(set(value)) != len(value):
            raise ValueError("notify_days : entiers positifs, sans doublon")
        return sorted(value)


class BackendCfg(_Model):
    notify_url: str = ""  # vide = les notifications sont seulement journalisees
    api_key: str = ""
    timeout_s: float = Field(default=3.0, gt=0)


class HaCfg(_Model):
    enabled: bool = False
    role: Literal["auto", "active", "passive"] = "auto"
    vip: str = ""
    peer_url: str = ""
    push_interval_s: int = Field(default=30, ge=1)
    verify_interval_s: int = Field(default=60, ge=1)
    timeout_s: float = Field(default=5.0, gt=0)


class HttpCfg(_Model):
    ca_file: str = ""


class Settings(_Model):
    node: NodeCfg = Field(default_factory=NodeCfg)
    api: ApiCfg = Field(default_factory=ApiCfg)
    security: SecurityCfg = Field(default_factory=SecurityCfg)
    iam: IamCfg = Field(default_factory=IamCfg)
    profiles: dict[str, ProfileCfg]
    client: ClientCfg
    wireguard: WireguardCfg = Field(default_factory=WireguardCfg)
    database: DatabaseCfg = Field(default_factory=DatabaseCfg)
    logging: LoggingCfg = Field(default_factory=LoggingCfg)
    jobs: JobsCfg = Field(default_factory=JobsCfg)
    reconcile: ReconcileCfg = Field(default_factory=ReconcileCfg)
    handshake: HandshakeCfg = Field(default_factory=HandshakeCfg)
    expiry: ExpiryCfg = Field(default_factory=ExpiryCfg)
    backend: BackendCfg = Field(default_factory=BackendCfg)
    ha: HaCfg = Field(default_factory=HaCfg)
    http: HttpCfg = Field(default_factory=HttpCfg)

    @model_validator(mode="after")
    def _cross_checks(self):
        if not self.profiles:
            raise ValueError("au moins un profil est requis")
        for name in self.profiles:
            if not _PROFILE_RE.match(name):
                raise ValueError(f"nom de profil invalide : {name}")
        items = list(self.profiles.items())
        for i, (name_a, a) in enumerate(items):
            for name_b, b in items[i + 1:]:
                if a.interface == b.interface:
                    raise ValueError(f"les profils {name_a} et {name_b} utilisent la meme interface")
                if a.network.overlaps(b.network):
                    raise ValueError(f"les pools des profils {name_a} et {name_b} se chevauchent")
        if self.iam.enabled and not self.security.api_key:
            raise ValueError("security.api_key est obligatoire quand iam.enabled est true")
        if self.ha.enabled:
            if not self.ha.peer_url:
                raise ValueError("ha.peer_url est obligatoire quand ha.enabled est true")
            if self.ha.role == "auto" and not self.ha.vip:
                raise ValueError("ha.vip est obligatoire quand ha.role vaut auto")
            if not self.security.api_key:
                raise ValueError("security.api_key est obligatoire pour authentifier la replication HA")
        return self

    @property
    def interfaces(self) -> list[str]:
        return sorted({p.interface for p in self.profiles.values()})


def settings_from_dict(raw: object) -> Settings:
    if not isinstance(raw, dict):
        raise ConfigError("la racine de la configuration doit etre un mapping YAML")
    try:
        return Settings.model_validate(raw)
    except ValidationError as exc:
        parts = []
        for err in exc.errors():
            where = ".".join(str(x) for x in err["loc"]) or "(racine)"
            parts.append(f"{where} : {err['msg']}")
        raise ConfigError("configuration invalide : " + " ; ".join(parts)) from exc


def load_settings(path: str | Path | None = None) -> Settings:
    chosen = Path(path or os.environ.get("VPN_MANAGER_CONFIG", DEFAULT_CONFIG_PATH))
    try:
        raw = yaml.safe_load(chosen.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"fichier de configuration introuvable : {chosen}") from exc
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"configuration illisible ({chosen}) : {exc}") from exc
    return settings_from_dict(raw if raw is not None else {})
