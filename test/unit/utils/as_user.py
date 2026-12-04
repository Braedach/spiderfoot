"""Attach a signed-in user to a bare test app, as the auth middleware does in the real application."""
from __future__ import annotations


def as_user(app, role: str = "admin"):
    """Every request to ``app`` carries a user with ``role``; roles are enforced (SF_RBAC_ENFORCE defaults to true)."""
    from spiderfoot.auth.rbac import Role, UserContext

    @app.middleware("http")
    async def _attach_user(request, call_next):
        request.state.user = UserContext(user_id="test", username="test", role=Role(role))
        return await call_next(request)

    return app
