"""Authentication router mounted under /api/v1/auth.

Re-exports the authentication router from app.authentication.router.
"""

from app.authentication.router import router

__all__ = ["router"]
