"""Planificateur (APScheduler). Ignore automatiquement si apscheduler est absent."""

import pytest

pytest.importorskip("apscheduler")

from vpn_manager.scheduler import build_scheduler  # noqa: E402


def test_lab_mode_registers_only_local_jobs(env):
    scheduler = build_scheduler(env.rt)
    assert {j.id for j in scheduler.get_jobs()} == {"wg_watch", "expiry"}
    assert scheduler.get_job("wg_watch").trigger.interval.total_seconds() == 15
    assert scheduler.get_job("expiry").trigger.interval.total_seconds() == 600


def test_strict_mode_adds_iam_reconcile(strict_env):
    assert {j.id for j in build_scheduler(strict_env.rt).get_jobs()} == {"wg_watch", "expiry", "iam_reconcile"}


def test_scheduler_starts_and_stops(env):
    scheduler = build_scheduler(env.rt)
    scheduler.start()
    scheduler.shutdown(wait=False)
