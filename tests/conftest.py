"""Fixtures communes : configuration de test, IAM factice, horloge, HTTP factice."""

from __future__ import annotations

import base64
import copy
import logging
from dataclasses import dataclass, field

import pytest

from vpn_manager.bootstrap import Runtime, build_runtime
from vpn_manager.config import Settings, settings_from_dict
from vpn_manager.errors import IamUnavailable
from vpn_manager.http import HttpError, HttpResponse
from vpn_manager.iam import Account, IamClient, IamTokenInvalid, Identity
from vpn_manager.journal import AUDIT_LOGGER, HANDSHAKE_LOGGER
from vpn_manager.wireguard import MemoryWg

T0 = 1_800_000_000


def make_key(n: int) -> str:
    """Cle WireGuard valide et deterministe (32 octets identiques)."""
    return base64.b64encode(bytes([n % 256]) * 32).decode()


class Clock:
    def __init__(self, start: int = T0) -> None:
        self.t = start

    def __call__(self) -> int:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += int(seconds)


class FakeIam(IamClient):
    def __init__(self) -> None:
        self.accounts: dict[str, Account] = {}
        self.tokens: dict[str, Identity] = {}
        self.down = False
        self.verify_calls = 0
        self.get_calls = 0

    def add(self, iam_id: str, active: bool = True, profiles=("user",)) -> None:
        self.accounts[iam_id] = Account(iam_id, active, frozenset(profiles))

    def remove(self, iam_id: str) -> None:
        self.accounts.pop(iam_id, None)

    def verify_token(self, token: str) -> Identity:
        self.verify_calls += 1
        if self.down:
            raise IamUnavailable("IAM hors service")
        if token not in self.tokens:
            raise IamTokenInvalid("jeton refuse")
        return self.tokens[token]

    def get_account(self, iam_id: str):
        self.get_calls += 1
        if self.down:
            raise IamUnavailable("IAM hors service")
        return self.accounts.get(iam_id)


class FakeHttp:
    """Remplace Http : enregistre les appels, reponses programmables."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.status = 200
        self.body = b"{}"
        self.error: Exception | None = None
        self.by_url: dict[str, HttpResponse] = {}

    def request(self, method, url, *, headers=None, data=None, timeout=3.0):
        self.calls.append({"method": method, "url": url, "headers": headers or {}, "data": data})
        if self.error:
            raise self.error
        return self.by_url.get(url) or HttpResponse(self.status, self.body)

    def post_json(self, url, payload, *, headers=None, timeout=3.0):
        import json

        self.calls.append({"method": "POST", "url": url, "headers": headers or {}, "json": payload})
        if self.error:
            raise self.error
        return self.by_url.get(url) or HttpResponse(self.status, self.body)


def base_config(tmp_path, **overrides) -> dict:
    cfg = {
        "node": {"id": "test-node"},
        "security": {"api_key": "secret"},
        "profiles": {
            "user": {
                "interface": "wg-user", "pool": "10.8.0.0/24", "reserved": ["10.8.0.1"],
                "endpoint_port": 51820, "max_devices": 2, "validity_days": 90,
            },
            "admin": {
                "interface": "wg-admin", "pool": "10.9.0.0/28", "reserved": ["10.9.0.1"],
                "endpoint_port": 51821, "max_devices": 1, "validity_days": 30,
            },
        },
        "client": {"endpoint_host": "56.228.102.242", "dns": ["10.30.4.12"]},
        "wireguard": {"backend": "memory"},
        "database": {"path": str(tmp_path / "agent.db")},
        "logging": {"dir": ""},
    }
    for section, value in overrides.items():
        if isinstance(value, dict) and isinstance(cfg.get(section), dict):
            cfg[section] = {**cfg[section], **copy.deepcopy(value)}
        else:
            cfg[section] = copy.deepcopy(value)
    return cfg


def strict_iam_section() -> dict:
    return {
        "enabled": True,
        "introspect_url": "http://iam.invalid/introspect",
        "account_url": "http://iam.invalid/accounts/{iam_id}",
        "client_id": "vpn-manager",
        "client_secret": "s3cret",
    }


@dataclass
class Env:
    rt: Runtime
    wg: MemoryWg
    iam: FakeIam
    clock: Clock
    http: FakeHttp
    settings: Settings
    tmp_path: object = field(default=None)

    @property
    def svc(self):
        return self.rt.service

    @property
    def jobs(self):
        return self.rt.jobs

    @property
    def db(self):
        return self.rt.db


def make_env(tmp_path, *, strict: bool = False, name: str = "agent.db", **overrides) -> Env:
    if strict:
        overrides["iam"] = {**strict_iam_section(), **overrides.get("iam", {})}
    cfg = base_config(tmp_path, **overrides)
    cfg["database"] = {"path": str(tmp_path / name)}
    settings = settings_from_dict(cfg)
    wg, iam, clock, http = MemoryWg(settings.interfaces), FakeIam(), Clock(), FakeHttp()
    # En mode IAM desactive, l'IAM reel est remplace par DisabledIam : on ne l'injecte que si strict.
    rt = build_runtime(settings, wg=wg, iam=iam if strict else None, http=http, clock=clock, use_scheduler=False)
    return Env(rt=rt, wg=wg, iam=iam, clock=clock, http=http, settings=settings, tmp_path=tmp_path)


@pytest.fixture
def env(tmp_path) -> Env:
    """Agent en mode IAM desactive (laboratoire)."""
    return make_env(tmp_path)


@pytest.fixture
def strict_env(tmp_path) -> Env:
    """Agent en mode IAM actif, avec IAM factice et trois comptes."""
    e = make_env(tmp_path, strict=True)
    e.iam.add("josue", profiles=("user",))
    e.iam.add("stevinie", profiles=("user", "admin"))
    e.iam.add("hussel", profiles=("user",))
    return e


@pytest.fixture(autouse=True)
def _reset_logging():
    for name in (AUDIT_LOGGER, HANDSHAKE_LOGGER):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
        logger.propagate = True
        logger.setLevel(logging.INFO)
    yield


def events(caplog, logger_name: str = AUDIT_LOGGER, event: str | None = None) -> list[dict]:
    """Evenements JSON captures par caplog pour un logger donne."""
    out = [r.json for r in caplog.records if r.name == logger_name and hasattr(r, "json")]
    return [e for e in out if event is None or e["event"] == event]
