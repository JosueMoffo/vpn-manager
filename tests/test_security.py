import pytest

from conftest import make_env
from vpn_manager.errors import AccessDenied, IamUnavailable, Unauthorized
from vpn_manager.iam import IamTokenInvalid, Identity
from vpn_manager.security import Caller, authorize_owner, authorize_self


def test_service_key(strict_env):
    auth = strict_env.rt.auth
    auth.check_service_key("secret")
    for bad in (None, "", "faux", "secre", "secret "):
        with pytest.raises(Unauthorized) as exc:
            auth.check_service_key(bad)
        assert exc.value.code == "invalid_api_key"


def test_empty_api_key_means_lab_mode(tmp_path):
    e = make_env(tmp_path, security={"api_key": ""})
    e.rt.auth.check_service_key(None)  # tolere : iam.enabled est false


def test_lax_login_never_verifies_anything(env):
    for header in (None, "", "Bearer n-importe-quoi", "Basic xyz"):
        caller = env.rt.auth.login(header)
        assert caller == Caller() and caller.label == "service"


def test_strict_login_requires_a_valid_token(strict_env):
    e = strict_env
    e.iam.tokens["tok-user"] = Identity("josue")
    e.iam.tokens["tok-admin"] = Identity("stevinie", frozenset({"vpn-admin"}))
    for header in (None, "", "Bearer", "Bearer   ", "Basic abc", "tok-user"):
        with pytest.raises(Unauthorized) as exc:
            e.rt.auth.login(header)
        assert exc.value.code == "login_required"
    with pytest.raises(IamTokenInvalid):
        e.rt.auth.login("Bearer inconnu")
    user = e.rt.auth.login("Bearer tok-user")
    assert (user.subject, user.authenticated, user.admin, user.label) == ("josue", True, False, "user:josue")
    assert e.rt.auth.login("bearer tok-admin").admin is True  # schema insensible a la casse


def test_strict_login_propagates_iam_outage(strict_env):
    strict_env.iam.down = True
    with pytest.raises(IamUnavailable):
        strict_env.rt.auth.login("Bearer tok")


def test_token_verification_is_cached_then_expires(strict_env):
    e = strict_env
    e.iam.tokens["t"] = Identity("josue")
    for _ in range(3):
        e.rt.auth.login("Bearer t")
    assert e.iam.verify_calls == 1
    e.clock.advance(31)  # token_cache_s = 30
    e.rt.auth.login("Bearer t")
    assert e.iam.verify_calls == 2


def test_revoked_token_is_refused_once_cache_expires(strict_env):
    e = strict_env
    e.iam.tokens["t"] = Identity("josue")
    e.rt.auth.login("Bearer t")
    del e.iam.tokens["t"]
    e.clock.advance(31)
    with pytest.raises(IamTokenInvalid):
        e.rt.auth.login("Bearer t")


def test_cache_can_be_disabled(tmp_path):
    e = make_env(tmp_path, strict=True, iam={"token_cache_s": 0})
    e.iam.tokens["t"] = Identity("josue")
    e.rt.auth.login("Bearer t")
    e.rt.auth.login("Bearer t")
    assert e.iam.verify_calls == 2


def test_ownership_rules():
    alice = Caller("alice", authenticated=True)
    admin = Caller("root", frozenset({"vpn-admin"}), authenticated=True, admin=True)
    lax = Caller()
    authorize_self(alice, "alice")
    authorize_owner(alice, "alice")
    with pytest.raises(AccessDenied):
        authorize_self(alice, "bob")
    with pytest.raises(AccessDenied):
        authorize_owner(alice, "bob")
    authorize_owner(admin, "bob")  # l'administrateur peut agir sur les appareils d'autrui
    with pytest.raises(AccessDenied):
        authorize_self(admin, "bob")  # mais ne s'enrole pas a la place d'un autre
    authorize_self(lax, "bob")
    authorize_owner(lax, "bob")  # mode laboratoire : pas de controle
