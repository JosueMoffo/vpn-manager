"""HttpIam contre un faux serveur IAM local (vraie pile HTTP, sans reseau externe)."""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

import pytest

from conftest import base_config, strict_iam_section
from vpn_manager.config import settings_from_dict
from vpn_manager.errors import IamUnavailable
from vpn_manager.http import Http
from vpn_manager.iam import DisabledIam, HttpIam, IamTokenInvalid, build_iam


class FakeIamServer(BaseHTTPRequestHandler):
    seen: list = []
    tokens = {
        "good": {"active": True, "sub": "josue", "realm_access": {"roles": ["vpn-admin", "other"]}},
        "plain": {"active": True, "sub": "stevinie"},
        "old": {"active": False},
        "nosub": {"active": True},
    }
    accounts = {
        "josue@gandal": {"active": True, "vpn_profiles": ["user", "admin"]},
        "gone": {"active": False, "vpn_profiles": []},
    }

    def log_message(self, *args):
        pass

    def _send(self, status, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        FakeIamServer.seen.append(("POST", self.path, dict(self.headers)))
        expected = "Basic " + base64.b64encode(b"vpn-manager:s3cret").decode()
        if self.headers.get("Authorization") != expected:
            return self._send(401, {"error": "bad client"})
        if self.path == "/boom":
            return self._send(500, {})
        if self.path == "/garbage":
            return self._send(200, None)
        self._send(200, self.tokens.get(form["token"][0], {"active": False}))

    def do_GET(self):
        FakeIamServer.seen.append(("GET", self.path, dict(self.headers)))
        if self.headers.get("Authorization") != "Bearer svc-token":
            return self._send(403, {})
        who = unquote(self.path.rsplit("/", 1)[1])
        if who == "broken":
            return self._send(500, {})
        if who in self.accounts:
            return self._send(200, self.accounts[who])
        self._send(404, {})


@pytest.fixture
def server():
    FakeIamServer.seen = []
    httpd = HTTPServer(("127.0.0.1", 0), FakeIamServer)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def client(tmp_path, base, **iam_over):
    iam = {
        **strict_iam_section(), "introspect_url": base + "/introspect", "account_url": base + "/accounts/{iam_id}",
        "service_token": "svc-token", "roles_claim": "realm_access.roles", "timeout_s": 2, **iam_over,
    }
    settings = settings_from_dict(base_config(tmp_path, iam=iam))
    return HttpIam(settings.iam, Http())


def test_verify_token_reads_subject_and_nested_roles(tmp_path, server):
    ident = client(tmp_path, server).verify_token("good")
    assert ident.subject == "josue" and ident.roles == frozenset({"vpn-admin", "other"})
    assert client(tmp_path, server).verify_token("plain").roles == frozenset()
    method, path, headers = FakeIamServer.seen[0]
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"


@pytest.mark.parametrize("token", ["old", "nosub", "inconnu"])
def test_verify_token_refuses_inactive_or_incomplete(tmp_path, server, token):
    with pytest.raises(IamTokenInvalid):
        client(tmp_path, server).verify_token(token)


def test_wrong_client_credentials_are_unavailable_not_invalid(tmp_path, server):
    with pytest.raises(IamUnavailable):
        client(tmp_path, server, client_secret="mauvais").verify_token("good")


def test_introspection_failures_are_unavailable(tmp_path, server):
    for path in ("/boom", "/garbage"):
        with pytest.raises(IamUnavailable):
            client(tmp_path, server, introspect_url=server + path).verify_token("good")


def test_get_account(tmp_path, server):
    c = client(tmp_path, server)
    account = c.get_account("josue@gandal")
    assert account.active and account.vpn_profiles == frozenset({"user", "admin"})
    assert FakeIamServer.seen[-1][1] == "/accounts/josue%40gandal"  # identifiant encode dans l'URL
    assert c.get_account("gone").active is False
    assert c.get_account("inexistant") is None


def test_get_accounts_returns_every_requested_id(tmp_path, server):
    result = client(tmp_path, server).get_accounts(["josue@gandal", "inexistant"])
    assert set(result) == {"josue@gandal", "inexistant"} and result["inexistant"] is None


def test_account_errors_are_unavailable(tmp_path, server):
    with pytest.raises(IamUnavailable):
        client(tmp_path, server).get_account("broken")
    with pytest.raises(IamUnavailable):  # mauvais jeton de service : 403
        client(tmp_path, server, service_token="faux").get_account("josue@gandal")


def test_unreachable_iam_is_unavailable(tmp_path):
    c = client(tmp_path, "http://127.0.0.1:9", timeout_s=1)  # port ferme
    with pytest.raises(IamUnavailable):
        c.verify_token("good")
    with pytest.raises(IamUnavailable):
        c.get_account("josue@gandal")


def test_custom_field_names(tmp_path, server):
    c = client(tmp_path, server, subject_claim="sub", account_active_field="active", account_profiles_field="nope")
    assert c.get_account("josue@gandal").vpn_profiles == frozenset()


def test_build_iam_selects_implementation(tmp_path):
    off = settings_from_dict(base_config(tmp_path))
    assert isinstance(build_iam(off, Http()), DisabledIam)
    on = settings_from_dict(base_config(tmp_path, iam=strict_iam_section()))
    assert isinstance(build_iam(on, Http()), HttpIam)
    disabled = build_iam(off, Http())
    assert disabled.get_account("x").vpn_profiles == frozenset({"user", "admin"})
    with pytest.raises(IamTokenInvalid):
        disabled.verify_token("t")
