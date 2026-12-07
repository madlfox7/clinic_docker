"""Sign-in, registration, password reset and the user's own account pages."""

from fastapi import APIRouter

from routes.auth import password_reset, profile, signin

# Same registration order as the former single module.
router = APIRouter()
router.include_router(signin.router)
router.include_router(password_reset.router)
router.include_router(profile.router)
