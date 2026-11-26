"""Metriques au format texte Prometheus (aucune dependance)."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Iterable, Iterator

_HELP = {
    "vpn_enrolments_total": "Enrolements reussis",
    "vpn_renewals_total": "Renouvellements de cle reussis",
    "vpn_revocations_total": "Revocations de pairs",
    "vpn_refusals_total": "Operations refusees",
    "vpn_operation_seconds": "Duree des operations",
    "vpn_job_runs_total": "Executions des taches periodiques",
    "vpn_job_last_success_timestamp": "Dernier succes d'une tache (epoch)",
    "vpn_wg_up": "Interface WireGuard lisible (1) ou non (0)",
    "vpn_iam_up": "Derniere interrogation de l'IAM reussie (1) ou non (0)",
    "vpn_unmanaged_peers": "Pairs presents dans WireGuard mais inconnus de l'agent",
    "vpn_reconcile_aborted_total": "Rapprochements IAM interrompus par le coupe-circuit",
    "vpn_ha_push_total": "Envois de la base vers le noeud passif",
    "vpn_ha_drift": "Ecart de pairs entre les deux noeuds (1 = ecart)",
    "vpn_peers_active": "Pairs actifs",
    "vpn_node_active": "Ce noeud detient le role actif (1) ou non (0)",
    "vpn_iam_enabled": "IAM active dans la configuration (1) ou non (0)",
}


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt_labels(labels: tuple) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_escape(str(v))}"' for k, v in labels) + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple, float] = {}
        self._gauges: dict[tuple, float] = {}
        self._sums: dict[tuple, list[float]] = {}

    @staticmethod
    def _key(name: str, labels: dict) -> tuple:
        return (name, tuple(sorted(labels.items())))

    def inc(self, name: str, value: float = 1.0, **labels) -> None:
        key = self._key(name, labels)
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + value

    def set(self, name: str, value: float, **labels) -> None:
        with self._lock:
            self._gauges[self._key(name, labels)] = float(value)

    def observe(self, name: str, seconds: float, **labels) -> None:
        key = self._key(name, labels)
        with self._lock:
            entry = self._sums.setdefault(key, [0.0, 0.0])
            entry[0] += seconds
            entry[1] += 1

    @contextmanager
    def timer(self, operation: str) -> Iterator[None]:
        started = time.monotonic()
        try:
            yield
        finally:
            self.observe("vpn_operation_seconds", time.monotonic() - started, operation=operation)

    def counter_value(self, name: str, **labels) -> float:
        with self._lock:
            return self._counters.get(self._key(name, labels), 0.0)

    def gauge_value(self, name: str, **labels) -> float | None:
        with self._lock:
            return self._gauges.get(self._key(name, labels))

    def render(self, extra: Iterable[tuple[str, dict, float]] = ()) -> str:
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
            sums = {k: list(v) for k, v in self._sums.items()}
        for name, labels, value in extra:
            gauges[self._key(name, labels)] = float(value)

        out: list[str] = []

        def block(kind: str, items: dict, suffixes: tuple = ("",)) -> None:
            names = sorted({k[0] for k in items})
            for name in names:
                if name in _HELP:
                    out.append(f"# HELP {name} {_HELP[name]}")
                out.append(f"# TYPE {name} {kind}")
                for (n, labels), value in sorted(items.items()):
                    if n != name:
                        continue
                    if kind == "summary":
                        out.append(f"{n}_sum{_fmt_labels(labels)} {value[0]:.10g}")
                        out.append(f"{n}_count{_fmt_labels(labels)} {value[1]:.10g}")
                    else:
                        out.append(f"{n}{_fmt_labels(labels)} {value:.10g}")

        block("counter", counters)
        block("gauge", gauges)
        block("summary", sums)
        return "\n".join(out) + "\n"
