"""Planification des taches periodiques (APScheduler 3.x)."""

from __future__ import annotations

from .bootstrap import Runtime


def build_scheduler(rt: Runtime):
    """Construit (sans le demarrer) le planificateur des taches de l'agent."""
    from apscheduler.schedulers.background import BackgroundScheduler

    scheduler = BackgroundScheduler(
        timezone="UTC",
        job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 30},
    )
    jobs, cfg = rt.jobs, rt.settings

    def add(name: str, fn, seconds: int) -> None:
        scheduler.add_job(jobs.run, "interval", args=[name, fn], seconds=seconds, id=name, replace_existing=True)

    add("wg_watch", jobs.wg_watch, cfg.jobs.wg_watch_interval_s)
    add("expiry", jobs.expiry, cfg.jobs.expiry_interval_s)
    if cfg.iam.enabled:
        add("iam_reconcile", jobs.iam_reconcile, cfg.jobs.iam_reconcile_interval_s)
    if cfg.ha.enabled:
        add("ha_verify", jobs.ha_verify, cfg.ha.verify_interval_s)
    return scheduler
