"""Booking: slots, booking and cancelling, appointment lists, rescheduling."""

from fastapi import APIRouter

from routes.booking import appointments, book, doctors, reschedule

router = APIRouter()
router.include_router(doctors.router)
router.include_router(book.router)
router.include_router(appointments.router)
router.include_router(reschedule.router)
