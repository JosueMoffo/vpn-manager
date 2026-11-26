"""Erreurs metier de l'agent, avec code stable et statut HTTP associe."""

from __future__ import annotations


class AgentError(Exception):
    """Erreur de base. `code` est stable et destine aux clients de l'API."""

    code = "agent_error"
    status = 500

    def __init__(self, message: str = "", *, code: str | None = None, **details):
        super().__init__(message or (code or self.code))
        self.message = message or (code or self.code)
        if code is not None:
            self.code = code
        self.details = details

    def to_dict(self) -> dict:
        body = {"error": self.code, "message": self.message}
        if self.details:
            body["details"] = self.details
        return body


class ValidationFailed(AgentError):
    code = "validation_failed"
    status = 422


class Unauthorized(AgentError):
    code = "unauthorized"
    status = 401


class AccessDenied(AgentError):
    code = "access_denied"
    status = 403


class NotFound(AgentError):
    code = "not_found"
    status = 404


class Conflict(AgentError):
    code = "conflict"
    status = 409


class IamUnavailable(AgentError):
    code = "iam_unavailable"
    status = 503


class NotActiveNode(AgentError):
    code = "not_active_node"
    status = 503


class WireGuardError(AgentError):
    code = "wireguard_error"
    status = 502
