"""API HTTP interne (reseau de gestion uniquement), appelee par le Backend.

Ce module est volontairement mince : toute la logique est dans `service.py`.
"""

from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool

from . import __version__
from .bootstrap import Runtime
from .errors import AgentError, ValidationFailed
from .models import (
    EnrolRequest,
    EnrolResponse,
    EventRequest,
    EventResponse,
    PeerOut,
    RenewRequest,
    RevokeResponse,
    enrol_response,
    peer_out,
)
from .security import Caller, authorize_owner, authorize_self


def create_app(rt: Runtime) -> FastAPI:
    svc, auth, cfg = rt.service, rt.auth, rt.settings
    docs = cfg.api.docs_enabled

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await run_in_threadpool(rt.start)
        try:
            yield
        finally:
            await run_in_threadpool(rt.stop)

    app = FastAPI(
        title="VPN Manager",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )

    @app.exception_handler(AgentError)
    async def agent_error_handler(_request: Request, exc: AgentError):
        return JSONResponse(status_code=exc.status, content=exc.to_dict())

    # ------------------------------------------------------------- dependances d'authentification

    def service_key(x_api_key: str | None = Header(default=None)) -> None:
        """Le Backend est bien le Backend (secret partage)."""
        auth.check_service_key(x_api_key)

    def login(authorization: str | None = Header(default=None), _key=Depends(service_key)) -> Caller:
        """Connexion utilisateur : stricte si iam.enabled, sinon laboratoire (voir security.py)."""
        return auth.login(authorization)

    # ------------------------------------------------------------- sante et metriques

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "node": cfg.node.id,
            "active": rt.active.is_active(),
            "iam_enabled": cfg.iam.enabled,
            "version": __version__,
        }

    @app.get("/metrics")
    def metrics(_key=Depends(service_key)):
        return PlainTextResponse(rt.render_metrics(), media_type="text/plain; version=0.0.4")

    # ------------------------------------------------------------- pairs

    @app.post("/peers", response_model=EnrolResponse, status_code=201)
    def enrol(body: EnrolRequest, caller: Caller = Depends(login)):
        authorize_self(caller, body.iam_id)
        peer, config = svc.enrol(body.iam_id, body.public_key, body.device_name, body.profile, actor=caller.label)
        return enrol_response(peer, config)

    @app.get("/peers", response_model=list[PeerOut])
    def list_peers(status: Literal["active", "all"] = "active", _key=Depends(service_key)):
        return [peer_out(p) for p in svc.list_peers(include_inactive=(status == "all"))]

    @app.get("/peers/{iam_id:path}", response_model=list[PeerOut])
    def list_account_peers(
        iam_id: str, status: Literal["active", "all"] = "active", caller: Caller = Depends(login)
    ):
        authorize_owner(caller, iam_id)
        return [peer_out(p) for p in svc.list_for_account(iam_id, include_inactive=(status == "all"))]

    @app.put("/peers/{public_key:path}", response_model=EnrolResponse)
    def renew(public_key: str, body: RenewRequest, caller: Caller = Depends(login)):
        authorize_owner(caller, svc.get_active(public_key).iam_id)
        peer, config = svc.renew(public_key, body.new_public_key, actor=caller.label)
        return enrol_response(peer, config)

    @app.delete("/peers/{public_key:path}", response_model=RevokeResponse)
    def revoke(public_key: str, caller: Caller = Depends(login)):
        peer = svc.get_active(public_key)
        authorize_owner(caller, peer.iam_id)
        _peer, enforced = svc.revoke(public_key, "device_deleted", actor=caller.label)
        return RevokeResponse(status="revoked", public_key=public_key, iam_id=peer.iam_id, enforced=enforced)

    # ------------------------------------------------------------- evenements IAM (relayes par le Backend)

    @app.post("/events", response_model=EventResponse)
    def event(body: EventRequest, _key=Depends(service_key)):
        return svc.handle_event(body.type, body.iam_id, actor="service")

    # ------------------------------------------------------------- haute disponibilite (entre noeuds)

    @app.put("/internal/replica", status_code=204)
    async def replica(request: Request, _key=Depends(service_key)):
        limit = cfg.api.max_replica_bytes
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            raise ValidationFailed("instantane trop volumineux", code="snapshot_too_large")
        data = await request.body()
        if len(data) > limit:
            raise ValidationFailed("instantane trop volumineux", code="snapshot_too_large")
        await run_in_threadpool(svc.apply_replica, data)
        return Response(status_code=204)

    @app.get("/internal/fingerprint")
    def fingerprint(_key=Depends(service_key)) -> dict:
        return {"node": cfg.node.id, "active": rt.active.is_active(), "fingerprint": rt.fingerprint()}

    return app
