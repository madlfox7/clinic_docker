"""Admin pages (/admin/...), one module per area."""

from fastapi import APIRouter

from admin.routes import (
    accounts,
    audit,
    doctors,
    schedule,
    services,
    settings,
    slot_generation,
    time_off,
    users,
)

# Same registration order as the former single module.
router = APIRouter()
router.include_router(audit.router)
router.include_router(users.router)
router.include_router(services.router)
router.include_router(doctors.router)
router.include_router(settings.router)
router.include_router(schedule.router)
router.include_router(time_off.router)
router.include_router(slot_generation.router)
router.include_router(accounts.router)
