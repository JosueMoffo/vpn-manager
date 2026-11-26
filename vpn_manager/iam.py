"""Communication avec l'IAM : seul fichier a modifier pour brancher le vrai IAM.

Contrat attendu par l'agent (a aligner avec la cellule IAM) :

1. Introspection de jeton (RFC 7662) : `POST iam.introspect_url`, corps
   `token=<jeton>&token_type_hint=access_token`, authentification HTTP Basic
   (client_id, client_secret). Reponse JSON :
   `{"active": true, "sub": "...", "roles": ["vpn-admin"], ...}`.
   Les noms des champs identifiant et roles se reglent par `iam.subject_claim`
   et `iam.roles_claim` (chemin pointe possible, ex. `realm_access.roles`).

2. Lecture d'un compte : `GET iam.account_url` avec `{iam_id}` remplace (encode URL),
   en-tete `Authorization: Bearer <iam.service_token>` si renseigne. Reponse :
   - 404 si le compte n'existe pas ;
   - 200 + JSON `{"active": true, "vpn_profiles": ["user", "admin"]}` sinon
     (noms des champs reglables par `iam.account_active_field` et
     `iam.account_profiles_field`).

Toute autre reponse (5xx, delai, erreur reseau) est traitee comme "IAM indisponible".
"""

from __future__ import annotations

import base64
import urllib.parse
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterable

from .config import IamCfg, Settings
from .errors import IamUnavailable, Unauthorized
from .http import Http, HttpError, HttpResponse


class IamTokenInvalid(Unauthorized):
    code = "invalid_token"


@dataclass(frozen=True)
class Identity:
    """Utilisateur authentifie par un jeton IAM."""

    subject: str
    roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Account:
    """Etat d'un compte vu par l'IAM."""

    iam_id: str
    active: bool
    vpn_profiles: frozenset[str]


class IamClient(ABC):
    @abstractmethod
    def verify_token(self, token: str) -> Identity:
        """Valide un jeton. IamTokenInvalid si refuse, IamUnavailable si l'IAM ne repond pas."""

    @abstractmethod
    def get_account(self, iam_id: str) -> Account | None:
        """Retourne le compte, ou None s'il n'existe pas. IamUnavailable si l'IAM ne repond pas."""

    def get_accounts(self, iam_ids: Iterable[str]) -> dict[str, Account | None]:
        """Version groupee. Doit contenir chaque identifiant demande. A surcharger si l'IAM a un lot."""
        return {iam_id: self.get_account(iam_id) for iam_id in iam_ids}


class DisabledIam(IamClient):
    """IAM desactive (iam.enabled: false) : tout compte est actif, avec tous les profils."""

    def __init__(self, profiles: Iterable[str]) -> None:
        self._profiles = frozenset(profiles)

    def verify_token(self, token: str) -> Identity:
        raise IamTokenInvalid("IAM desactive : aucun jeton n'est verifie")

    def get_account(self, iam_id: str) -> Account | None:
        return Account(iam_id=iam_id, active=True, vpn_profiles=self._profiles)


def _dig(data: object, path: str):
    """Lit un champ par chemin pointe ('realm_access.roles')."""
    current = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


class HttpIam(IamClient):
    """Implementation HTTP du contrat decrit en tete de fichier."""

    def __init__(self, cfg: IamCfg, http: Http) -> None:
        self._cfg = cfg
        self._http = http

    def _call(self, method: str, url: str, headers: dict[str, str], data: bytes | None = None) -> HttpResponse:
        try:
            return self._http.request(method, url, headers=headers, data=data, timeout=self._cfg.timeout_s)
        except HttpError as exc:
            raise IamUnavailable(f"IAM injoignable : {exc}") from exc

    @staticmethod
    def _json(resp: HttpResponse) -> dict:
        try:
            data = resp.json()
        except ValueError as exc:
            raise IamUnavailable("reponse IAM illisible") from exc
        if not isinstance(data, dict):
            raise IamUnavailable("reponse IAM inattendue")
        return data

    def verify_token(self, token: str) -> Identity:
        cfg = self._cfg
        basic = base64.b64encode(f"{cfg.client_id}:{cfg.client_secret}".encode()).decode()
        body = urllib.parse.urlencode({"token": token, "token_type_hint": "access_token"}).encode()
        resp = self._call(
            "POST",
            cfg.introspect_url,
            {
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            body,
        )
        if resp.status != 200:
            # Y compris 401/403 : ce sont nos identifiants de client qui sont refuses, pas le jeton.
            raise IamUnavailable(f"introspection IAM refusee (HTTP {resp.status})")
        data = self._json(resp)
        if not data.get("active"):
            raise IamTokenInvalid("jeton inactif ou expire")
        subject = _dig(data, cfg.subject_claim)
        if not subject:
            raise IamTokenInvalid("jeton sans identifiant utilisateur")
        roles = _dig(data, cfg.roles_claim) or []
        if isinstance(roles, str):
            roles = roles.split()
        if not isinstance(roles, list):
            roles = []
        return Identity(subject=str(subject), roles=frozenset(str(r) for r in roles))

    def get_account(self, iam_id: str) -> Account | None:
        cfg = self._cfg
        url = cfg.account_url.replace("{iam_id}", urllib.parse.quote(iam_id, safe=""))
        headers = {"Accept": "application/json"}
        if cfg.service_token:
            headers["Authorization"] = f"Bearer {cfg.service_token}"
        resp = self._call("GET", url, headers)
        if resp.status == 404:
            return None
        if resp.status != 200:
            raise IamUnavailable(f"lecture de compte IAM refusee (HTTP {resp.status})")
        data = self._json(resp)
        profiles = _dig(data, cfg.account_profiles_field) or []
        if not isinstance(profiles, list):
            profiles = []
        return Account(
            iam_id=iam_id,
            active=bool(_dig(data, cfg.account_active_field)),
            vpn_profiles=frozenset(str(p) for p in profiles),
        )


def build_iam(settings: Settings, http: Http) -> IamClient:
    if settings.iam.enabled:
        return HttpIam(settings.iam, http)
    return DisabledIam(settings.profiles.keys())
