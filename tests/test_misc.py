import json
import logging
from pathlib import Path

import yaml

from conftest import make_key
from vpn_manager.__main__ import main
from vpn_manager.config import LoggingCfg, load_settings
from vpn_manager.journal import AUDIT_LOGGER, HANDSHAKE_LOGGER, JsonEventLog, setup_logging
from vpn_manager.metrics import Metrics

ROOT = Path(__file__).resolve().parent.parent


def test_example_config_is_valid_and_documents_every_section():
    settings = load_settings(ROOT / "config" / "config.example.yaml")
    assert set(settings.profiles) == {"user", "admin", "s2s"}
    assert settings.iam.enabled is False
    raw = yaml.safe_load((ROOT / "config" / "config.example.yaml").read_text(encoding="utf-8"))
    assert set(raw) == set(type(settings).model_fields)  # aucune section absente de l'exemple


# ------------------------------------------------------------------ metriques


def test_metrics_render_prometheus_text():
    m = Metrics()
    m.inc("vpn_enrolments_total", profile="user")
    m.inc("vpn_enrolments_total", profile="user")
    m.set("vpn_wg_up", 1, interface="wg-user")
    with m.timer("enrol"):
        pass
    text = m.render([("vpn_peers_active", {"profile": 'a"b'}, 3)])
    assert '# TYPE vpn_enrolments_total counter' in text
    assert 'vpn_enrolments_total{profile="user"} 2' in text
    assert 'vpn_wg_up{interface="wg-user"} 1' in text
    assert 'vpn_peers_active{profile="a\\"b"} 3' in text  # echappement des guillemets
    assert 'vpn_operation_seconds_count{operation="enrol"} 1' in text
    assert text.endswith("\n")


def test_runtime_metrics_endpoint_content(env):
    env.svc.enrol("josue", make_key(1), "pc", "user")
    text = env.rt.render_metrics()
    assert 'vpn_peers_active{profile="user"} 1' in text and 'vpn_peers_active{profile="admin"} 0' in text
    assert "vpn_node_active 1" in text and "vpn_iam_enabled 0" in text
    assert 'vpn_enrolments_total{profile="user"} 1' in text


# ------------------------------------------------------------------ journaux


def test_log_files_are_json_lines(tmp_path):
    setup_logging(LoggingCfg(dir=str(tmp_path / "logs"), to_stdout=False))
    JsonEventLog("n1").emit("peer.enrolled", iam_id="josue", tunnel_ip="10.8.0.2", ignored=None)
    JsonEventLog("n1", HANDSHAKE_LOGGER).emit("vpn.handshake", client_ip="198.51.100.7")
    logging.getLogger("vpn_manager.test").warning("message libre")
    for handler in logging.getLogger(AUDIT_LOGGER).handlers + logging.getLogger(HANDSHAKE_LOGGER).handlers:
        handler.flush()
    audit = [json.loads(line) for line in (tmp_path / "logs" / "audit.jsonl").read_text().splitlines()]
    assert audit[0]["event"] == "peer.enrolled" and audit[0]["node"] == "n1" and "ignored" not in audit[0]
    assert audit[0]["ts"].endswith("Z") and audit[0]["level"] == "INFO"
    hand = [json.loads(line) for line in (tmp_path / "logs" / "handshakes.jsonl").read_text().splitlines()]
    assert hand[0]["client_ip"] == "198.51.100.7"
    assert "vpn.handshake" not in (tmp_path / "logs" / "audit.jsonl").read_text()


def test_setup_logging_is_idempotent_and_survives_unwritable_dir(tmp_path):
    for _ in range(3):
        setup_logging(LoggingCfg(dir=str(tmp_path / "l"), to_stdout=False))
    assert len(logging.getLogger(AUDIT_LOGGER).handlers) == 1
    blocker = tmp_path / "fichier"
    blocker.write_text("x")
    setup_logging(LoggingCfg(dir=str(blocker / "sous-dossier"), to_stdout=False))  # ne leve rien
    setup_logging(LoggingCfg(dir="", to_stdout=False))
    assert logging.getLogger(AUDIT_LOGGER).handlers == []


# ------------------------------------------------------------------ ligne de commande


def test_check_config_command(tmp_path, capsys):
    path = ROOT / "config" / "config.example.yaml"
    assert main(["--config", str(path), "check-config"]) == 0
    out = capsys.readouterr().out
    assert "configuration valide" in out and "wg-user" in out and "IAM active       : False" in out


def test_invalid_config_exits_with_code_2(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("profiles: {}\nclient: {endpoint_host: x}\n")
    assert main(["--config", str(bad), "check-config"]) == 2
    assert "ERREUR" in capsys.readouterr().err
    assert main(["--config", str(tmp_path / "absent.yaml")]) == 2


def test_runtime_start_restores_peers_and_stop_is_clean(env):
    env.svc.enrol("josue", make_key(1), "pc", "user")
    env.wg.remove_peer("wg-user", make_key(1))  # redemarrage : le noyau a perdu le pair
    env.rt.start()
    try:
        assert env.wg.keys("wg-user") == {make_key(1)}
    finally:
        env.rt.stop()
