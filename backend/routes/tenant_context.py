"""Who is calling and which organization they act for, shared by the routers that store per-tenant data.

In production a bearer token and an ``X-Organization-ID`` header are required. In development the bundled
app has no login, so work belongs to a single local organization unless a token is sent.
"""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from backend.control_plane import identity

LOCAL_ORG = "local"


@dataclass(frozen=True)
class Context:
    organization_id: str
    user_id: str | None
    role: str
    source_ip: str | None

    def require(self, *roles: str) -> None:
        if self.role not in roles:
            raise HTTPException(403, "Your role cannot do this in this organization.")


def resolve_context(request: Request, credentials, db: Session) -> Context:
    source = request.client.host if request.client else None
    if credentials is not None:
        user = identity.current_user(credentials, db)
        org = request.headers.get("x-organization-id", "").strip()
        if not org:
            raise HTTPException(400, "The X-Organization-ID header is required.")
        member = identity.active_membership(user, org, db)
        return Context(org, user.id, member.role, source)
    if identity.is_production():
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return Context(LOCAL_ORG, None, "owner", source)
