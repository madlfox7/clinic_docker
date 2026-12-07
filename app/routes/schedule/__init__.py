"""Registrar and doctor pages: patients, calendars, time-off requests."""

from fastapi import APIRouter

from routes.schedule import calendar, registrar_patients

# Same registration order as the former single module.
router = APIRouter()
router.include_router(registrar_patients.router)
router.include_router(calendar.router)
