"""Client HTTP sortant minimal (bibliotheque standard), sans proxy d'environnement."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass


class HttpError(Exception):
    """Erreur reseau (connexion, delai, TLS). Une reponse 4xx/5xx n'en est pas une."""


@dataclass
class HttpResponse:
    status: int
    body: bytes

    def json(self):
        return json.loads(self.body.decode("utf-8") or "null")


class Http:
    def __init__(self, ca_file: str = "") -> None:
        context = ssl.create_default_context(cafile=ca_file or None)
        # Reseau de gestion interne : on ignore volontairement http_proxy / https_proxy.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        timeout: float = 3.0,
    ) -> HttpResponse:
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return HttpResponse(resp.status, resp.read())
        except urllib.error.HTTPError as exc:
            return HttpResponse(exc.code, exc.read() or b"")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise HttpError(str(exc)) from exc

    def post_json(self, url: str, payload: dict, *, headers: dict[str, str] | None = None, timeout: float = 3.0):
        merged = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return self.request("POST", url, headers=merged, data=body, timeout=timeout)
