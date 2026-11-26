import subprocess
from types import SimpleNamespace

import pytest

from conftest import make_key
from vpn_manager.errors import WireGuardError
from vpn_manager.utils import is_valid_wg_key, split_endpoint
from vpn_manager.wireguard import CommandWg, MemoryWg, parse_dump

K1, K2 = make_key(1), make_key(2)

DUMP = (
    "PRIVATEKEYxxxx\tPUBLICKEYyyyy\t51820\toff\n"
    f"{K1}\t(none)\t198.51.100.7:40000\t10.8.0.2/32\t1800000100\t1234\t5678\t25\n"
    f"{K2}\t(none)\t(none)\t10.8.0.3/32,10.8.0.4/32\t0\t0\t0\toff\n"
)


def test_parse_dump():
    peers = parse_dump("wg-user", DUMP)
    assert [p.public_key for p in peers] == [K1, K2]
    assert peers[0].endpoint == "198.51.100.7:40000"
    assert peers[0].allowed_ips == ("10.8.0.2/32",)
    assert peers[0].latest_handshake == 1800000100
    assert peers[1].endpoint is None
    assert peers[1].allowed_ips == ("10.8.0.3/32", "10.8.0.4/32")


def test_parse_dump_without_peers():
    assert parse_dump("wg-user", "PRIV\tPUB\t51820\toff\n") == []


def test_parse_dump_rejects_malformed():
    with pytest.raises(WireGuardError):
        parse_dump("wg-user", "PRIV\tPUB\t51820\toff\nshort\tline\n")
    with pytest.raises(WireGuardError):
        parse_dump("wg-user", f"P\tQ\t1\toff\n{K1}\t(none)\t(none)\t(none)\tnotnum\t0\t0\toff\n")


def test_key_validation():
    assert is_valid_wg_key(K1)
    for bad in ["", "abc", K1[:-1], K1 + "=", "-" * 44, None, 12, "A" * 43 + "x"]:
        assert not is_valid_wg_key(bad)


def test_split_endpoint():
    assert split_endpoint("198.51.100.7:40000") == ("198.51.100.7", 40000)
    assert split_endpoint("[2001:db8::1]:51820") == ("2001:db8::1", 51820)
    assert split_endpoint(None) == (None, None)
    assert split_endpoint("garbage") == ("garbage", None)


class Recorder:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.calls, self.result = [], SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        return self.result


def test_command_wg_argv_has_no_shell_and_exact_arguments():
    rec = Recorder()
    wg = CommandWg("wg", runner=rec)
    wg.add_peer("wg-user", K1, ["10.8.0.2/32"])
    wg.remove_peer("wg-user", K1)
    assert rec.calls == [
        ["wg", "set", "wg-user", "peer", K1, "allowed-ips", "10.8.0.2/32"],
        ["wg", "set", "wg-user", "peer", K1, "remove"],
    ]


def test_command_wg_rejects_bad_input_before_running():
    rec = Recorder()
    wg = CommandWg(runner=rec)
    with pytest.raises(WireGuardError):
        wg.add_peer("wg-user", "--evil", ["10.8.0.2/32"])
    with pytest.raises(WireGuardError):
        wg.dump("wg-user; reboot")
    assert rec.calls == []


def test_command_wg_errors():
    with pytest.raises(WireGuardError, match="echoue"):
        CommandWg(runner=Recorder(returncode=1, stderr="Operation not permitted")).remove_peer("wg-user", K1)

    def missing(*a, **k):
        raise FileNotFoundError

    with pytest.raises(WireGuardError, match="introuvable"):
        CommandWg(runner=missing).dump("wg-user")

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("wg", 1)

    with pytest.raises(WireGuardError, match="delai"):
        CommandWg(runner=slow).dump("wg-user")


def test_command_wg_dump_and_server_key():
    wg = CommandWg(runner=Recorder(stdout=DUMP))
    assert len(wg.dump("wg-user")) == 2
    assert CommandWg(runner=Recorder(stdout=K1 + "\n")).server_public_key("wg-user") == K1
    with pytest.raises(WireGuardError):
        CommandWg(runner=Recorder(stdout="n'importe quoi")).server_public_key("wg-user")


def test_memory_wg_address_belongs_to_one_peer_like_the_kernel():
    wg = MemoryWg(["wg-user"])
    wg.add_peer("wg-user", K1, ["10.8.0.2/32"])
    wg.add_peer("wg-user", K2, ["10.8.0.2/32"])
    owners = {p.public_key: p.allowed_ips for p in wg.dump("wg-user")}
    assert owners[K2] == ("10.8.0.2/32",)
    assert owners[K1] == ()


def test_memory_wg_remove_is_idempotent():
    wg = MemoryWg(["wg-user"])
    wg.remove_peer("wg-user", K1)
    wg.add_peer("wg-user", K1, ["10.8.0.2/32"])
    wg.remove_peer("wg-user", K1)
    wg.remove_peer("wg-user", K1)
    assert wg.keys("wg-user") == set()
