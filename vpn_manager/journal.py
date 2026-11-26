"""Journalisation structuree (JSON lignes) : audit, handshakes, journal applicatif."""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import time

from .config import LoggingCfg
from .utils import iso

AUDIT_LOGGER = "vpn_manager.audit"
HANDSHAKE_LOGGER = "vpn_manager.handshake"
_MARK = "_vpn_manager_handler"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = getattr(record, "json", None)
        if data is None:
            data = {
                "ts": iso(int(record.created)),
                "level": record.levelname,
                "logger": record.name,
                "msg": record.getMessage(),
            }
            if record.exc_info:
                data["exc"] = self.formatException(record.exc_info)
        else:
            data = {**data, "level": record.levelname}
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)


class JsonEventLog:
    """Ecrit des evenements `{ts, event, node, ...}` vers un logger nomme."""

    def __init__(self, node_id: str, logger_name: str = AUDIT_LOGGER, clock=time.time) -> None:
        self._node = node_id
        self._logger = logging.getLogger(logger_name)
        self._clock = clock

    def emit(self, event: str, level: int = logging.INFO, **fields) -> None:
        record = {"ts": iso(int(self._clock())), "event": event, "node": self._node}
        record.update({k: v for k, v in fields.items() if v is not None})
        self._logger.log(level, event, extra={"json": record})


def _managed(handler: logging.Handler) -> logging.Handler:
    setattr(handler, _MARK, True)
    handler.setFormatter(JsonFormatter())
    return handler


def _purge(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        if getattr(handler, _MARK, False):
            logger.removeHandler(handler)
            handler.close()


def setup_logging(cfg: LoggingCfg) -> None:
    """Installe les gestionnaires (idempotent). Fichiers : audit.jsonl et handshakes.jsonl."""
    root = logging.getLogger()
    _purge(root)
    root.setLevel(getattr(logging, cfg.level))
    if cfg.to_stdout:
        root.addHandler(_managed(logging.StreamHandler(sys.stdout)))

    audit = logging.getLogger(AUDIT_LOGGER)
    handshake = logging.getLogger(HANDSHAKE_LOGGER)
    for logger in (audit, handshake):
        _purge(logger)
        logger.setLevel(logging.INFO)
    handshake.propagate = True

    if not cfg.dir:
        return
    try:
        os.makedirs(cfg.dir, exist_ok=True)
        audit.addHandler(
            _managed(
                logging.handlers.RotatingFileHandler(
                    os.path.join(cfg.dir, "audit.jsonl"), maxBytes=cfg.max_bytes, backupCount=cfg.backups,
                    encoding="utf-8",
                )
            )
        )
        handshake.addHandler(
            _managed(
                logging.handlers.RotatingFileHandler(
                    os.path.join(cfg.dir, "handshakes.jsonl"), maxBytes=cfg.max_bytes, backupCount=cfg.backups,
                    encoding="utf-8",
                )
            )
        )
        # Les handshakes sont nombreux : fichier dedie seulement, pas de doublon dans journald.
        handshake.propagate = False
    except OSError as exc:
        logging.getLogger("vpn_manager").error("journaux fichier indisponibles (%s) : stdout seulement", exc)
