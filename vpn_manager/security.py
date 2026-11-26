"""Authentification et autorisation de l'API.

Deux niveaux :
- cle de service (`X-API-Key`) : le Backend est bien le Backend ;
- connexion utilisateur (`Authorization: Bearer <jeton IAM>`) : qui agit.

Le parametre `iam.enabled` regle la rigueur de la connexion utilisateur :
- true  : jeton obligatoire, verifie par l'IAM ; chacun n'agit que sur ses propres appareils
          (sauf le role administrateur) ;
- false : aucun jeton verifie ; l'identite annoncee par l'appelant est acceptee (laboratoire).
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from dataclasses import dataclass

from .config import IamCfg, SecurityCfg
from .errors import AccessDenied, Unauthorized
from .iam import IamClient
from .utils import now_epoch


@dataclass(frozen=True)
class Caller:
    subject: str | None = None
    roles: frozenset[str] = frozenset()
    authenticated: bool = False
    admin: bool = False

    @property
    def label(self) -> str:
        return f"user:{self.subject}" if self.authenticated else "service"


def authorize_self(caller: Caller, iam_id: str) -> None:
    """L'appelant agit pour lui-meme (enrolement : un utilisateur decide pour son propre compte)."""
    if caller.authenticated and caller.subject != iam_id:
        raise AccessDenied("un utilisateur ne peut agir que pour son propre compte", code="not_account_owner")


def authorize_owner(caller: Caller, iam_id: str) -> None:
    """L'appelant est le proprietaire de la ressource, ou administrateur."""
    if caller.authenticated and not caller.admin and caller.subject != iam_id:
        raise AccessDenied("cette ressource appartient a un autre compte", code="not_account_owner")


class Authenticator:
    def __init__(self, security: SecurityCfg, iam_cfg: IamCfg, iam: IamClient, clock=now_epoch) -> None:
        self._security = security
        self._iam_cfg = iam_cfg
        self._iam = iam
        self._clock = clock
        self._cache: dict[str, tuple[int, Caller]] = {}
        self._cache_lock = threading.Lock()

    def check_service_key(self, provided: str | None) -> None:
        expected = self._security.api_key
        if not expected:
            return  # tolere en laboratoire seulement (avertissement au demarrage)
        if not provided or not hmac.compare_digest(provided.encode(), expected.encode()):
            raise Unauthorized("cle d'API absente ou invalide", code="invalid_api_key")

    def login(self, authorization: str | None) -> Caller:
        if not self._iam_cfg.enabled:
            return Caller()
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise Unauthorized("connexion requise : en-tete Authorization: Bearer <jeton IAM>", code="login_required")
        return self._verify(token.strip())

    def _verify(self, token: str) -> Caller:
        ttl = self._iam_cfg.token_cache_s
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self._clock()
        if ttl:
            with self._cache_lock:
                hit = self._cache.get(digest)
            if hit and hit[0] > now:
                return hit[1]
        identity = self._iam.verify_token(token)  # IamTokenInvalid ou IamUnavailable
        caller = Caller(
            subject=identity.subject,
            roles=identity.roles,
            authenticated=True,
            admin=self._iam_cfg.admin_role in identity.roles,
        )
        if ttl:
            with self._cache_lock:
                if len(self._cache) > 1024:
                    self._cache.clear()
                self._cache[digest] = (now + ttl, caller)
        return caller
