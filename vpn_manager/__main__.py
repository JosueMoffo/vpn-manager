"""Point d'entree : `python -m vpn_manager [--config FICHIER] serve|check-config`."""

from __future__ import annotations

import argparse
import os
import stat
import sys

from .config import DEFAULT_CONFIG_PATH, ConfigError, load_settings


def _summary(settings) -> str:
    lines = [
        f"noeud            : {settings.node.id}",
        f"API              : {settings.api.host}:{settings.api.port}",
        f"IAM active       : {settings.iam.enabled}",
        f"cle d'API        : {'definie' if settings.security.api_key else 'VIDE (laboratoire)'}",
        f"endpoint client  : {settings.client.endpoint_host}",
        f"backend WireGuard: {settings.wireguard.backend}",
        f"HA               : {'activee' if settings.ha.enabled else 'desactivee'}",
        "profils          :",
    ]
    for name, prof in sorted(settings.profiles.items()):
        lines.append(
            f"  - {name}: {prof.interface} pool {prof.pool} port {prof.endpoint_port} "
            f"max {prof.max_devices} appareil(s), validite {prof.validity_days} j"
        )
    return "\n".join(lines)


def _warn_permissions(path: str, settings) -> None:
    has_secret = settings.security.api_key or settings.iam.client_secret or settings.iam.service_token
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return
    if has_secret and mode & (stat.S_IRGRP | stat.S_IROTH):
        print(f"AVERTISSEMENT : {path} contient des secrets et est lisible par d'autres (chmod 600).", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vpn_manager", description="Agent VPN Manager")
    parser.add_argument("--config", default=os.environ.get("VPN_MANAGER_CONFIG", DEFAULT_CONFIG_PATH))
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "check-config"])
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 2

    if args.command == "check-config":
        print(_summary(settings))
        _warn_permissions(args.config, settings)
        print("configuration valide")
        return 0

    import uvicorn

    from .api import create_app
    from .bootstrap import build_runtime
    from .journal import setup_logging

    setup_logging(settings.logging)
    runtime = build_runtime(settings)
    app = create_app(runtime)
    # Un seul processus : l'etat des taches et le verrou sont en memoire.
    uvicorn.run(app, host=settings.api.host, port=settings.api.port, log_config=None, workers=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
