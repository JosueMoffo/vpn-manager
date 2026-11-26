import pytest
import yaml

from conftest import base_config, strict_iam_section
from vpn_manager.config import ConfigError, load_settings, settings_from_dict


def test_minimal_config_gets_defaults(tmp_path):
    s = settings_from_dict(base_config(tmp_path))
    assert s.iam.enabled is False
    assert s.expiry.notify_days == [1, 3, 7]
    assert s.profiles["user"].network.num_addresses == 256
    assert s.interfaces == ["wg-admin", "wg-user"]


def test_unknown_key_is_rejected(tmp_path):
    cfg = base_config(tmp_path)
    cfg["iam"] = {"enable": True}  # faute de frappe
    with pytest.raises(ConfigError, match="iam.enable"):
        settings_from_dict(cfg)


def test_overlapping_pools_rejected(tmp_path):
    cfg = base_config(tmp_path)
    cfg["profiles"]["admin"].update(pool="10.8.0.0/28", reserved=["10.8.0.1"])
    with pytest.raises(ConfigError, match="chevauchent"):
        settings_from_dict(cfg)


def test_same_interface_rejected(tmp_path):
    cfg = base_config(tmp_path)
    cfg["profiles"]["admin"]["interface"] = "wg-user"
    with pytest.raises(ConfigError, match="meme interface"):
        settings_from_dict(cfg)


def test_reserved_outside_pool_rejected(tmp_path):
    cfg = base_config(tmp_path)
    cfg["profiles"]["user"]["reserved"] = ["10.9.0.1"]
    with pytest.raises(ConfigError, match="pas dans le pool"):
        settings_from_dict(cfg)


def test_non_network_pool_rejected(tmp_path):
    cfg = base_config(tmp_path)
    cfg["profiles"]["user"]["pool"] = "10.8.0.5/24"  # bits d'hote non nuls
    with pytest.raises(ConfigError, match="pool invalide"):
        settings_from_dict(cfg)


def test_iam_enabled_requires_fields(tmp_path):
    cfg = base_config(tmp_path, iam={"enabled": True})
    with pytest.raises(ConfigError, match="champs sont vides"):
        settings_from_dict(cfg)


def test_iam_enabled_requires_api_key(tmp_path):
    cfg = base_config(tmp_path, iam=strict_iam_section(), security={"api_key": ""})
    with pytest.raises(ConfigError, match="security.api_key"):
        settings_from_dict(cfg)


def test_iam_account_url_needs_marker(tmp_path):
    iam = strict_iam_section()
    iam["account_url"] = "http://iam/accounts"
    with pytest.raises(ConfigError, match="iam_id"):
        settings_from_dict(base_config(tmp_path, iam=iam))


def test_ha_requires_peer_and_vip(tmp_path):
    with pytest.raises(ConfigError, match="peer_url"):
        settings_from_dict(base_config(tmp_path, ha={"enabled": True}))
    with pytest.raises(ConfigError, match="ha.vip"):
        settings_from_dict(base_config(tmp_path, ha={"enabled": True, "peer_url": "http://x:8080"}))


def test_ipv6_endpoint_is_bracketed(tmp_path):
    s = settings_from_dict(base_config(tmp_path, client={"endpoint_host": "2001:db8::1"}))
    assert s.client.endpoint_host == "[2001:db8::1]"


def test_notify_days_validated_and_sorted(tmp_path):
    s = settings_from_dict(base_config(tmp_path, expiry={"notify_days": [3, 14, 1]}))
    assert s.expiry.notify_days == [1, 3, 14]
    with pytest.raises(ConfigError):
        settings_from_dict(base_config(tmp_path, expiry={"notify_days": [3, 3]}))


def test_load_from_yaml_file_and_missing_file(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump(base_config(tmp_path)), encoding="utf-8")
    assert load_settings(path).node.id == "test-node"
    with pytest.raises(ConfigError, match="introuvable"):
        load_settings(tmp_path / "absent.yaml")


def test_non_mapping_root_rejected():
    with pytest.raises(ConfigError, match="mapping"):
        settings_from_dict(["a"])
