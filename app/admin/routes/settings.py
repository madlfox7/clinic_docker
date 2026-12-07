"""Admin clinic settings: contacts, session limits, change deadline."""

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    ADDRESS_MAX_LENGTH,
    clean_optional_text,
    clean_phone,
    contains_nul,
    db_as,
    parse_strict_int,
    record_audit_event,
    templates,
)
from security.session_config import (
    ABSOLUTE_HOURS,
    DEADLINE_MAX,
    DEADLINE_MIN,
    IDLE_MAX,
    IDLE_MIN,
)
from routes.auth.access import require_user


router = APIRouter()


@router.get("/admin/settings")
def admin_settings(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        "SELECT address, phone, session_idle_minutes, patient_change_deadline_hours"
        " FROM clinic_settings WHERE id = 1"
    )
    row = cur.fetchone()
    cur.close()
    conn.close()
    if row is None:
        raise RuntimeError("Clinic settings row is missing")
    return templates.TemplateResponse(
        request,
        "admin_settings.html",
        {
            "request": request,
            "role": admin_user["role"],
            "address": row[0],
            "phone": row[1],
            "idle_minutes": row[2],
            "idle_min": IDLE_MIN,
            "idle_max": IDLE_MAX,
            "absolute_hours": ABSOLUTE_HOURS,
            "deadline_hours": row[3],
            "deadline_min": DEADLINE_MIN,
            "deadline_max": DEADLINE_MAX,
            "saved": request.query_params.get("saved"),
            "error": request.query_params.get("error"),
        },
    )


@router.post("/admin/settings")
def update_admin_settings(
    request: Request,
    address: str = Form(...),
    phone: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    if contains_nul(address, phone):
        return RedirectResponse("/admin/settings?error=invalid_text", status_code=303)
    address = clean_optional_text(address, ADDRESS_MAX_LENGTH)
    phone = clean_phone(phone)
    if address is None:
        return RedirectResponse("/admin/settings?error=invalid_address", status_code=303)
    if phone is None:
        return RedirectResponse("/admin/settings?error=invalid_phone", status_code=303)

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE clinic_settings
                    SET address = %s, phone = %s
                    WHERE id = 1
                    """,
                    (address, phone),
                )
                if cur.rowcount != 1:
                    raise RuntimeError("Clinic settings row is missing")
                record_audit_event(cur, "clinic.settings.update", "clinic", 1)
    except psycopg2.errors.CheckViolation:
        return RedirectResponse("/admin/settings?error=invalid_address", status_code=303)
    finally:
        conn.close()
    return RedirectResponse("/admin/settings?saved=1", status_code=303)


@router.post("/admin/settings/session")
def update_session_settings(request: Request, idle_minutes: str = Form("")):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    minutes = parse_strict_int(idle_minutes, IDLE_MIN, IDLE_MAX)
    if minutes is None:
        return RedirectResponse("/admin/settings?error=invalid_idle", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                # The DEFINER function checks the admin, updates and journals in one transaction.
                cur.execute("SELECT public.set_session_idle_minutes(%s)", (minutes,))
    except (psycopg2.errors.CheckViolation, psycopg2.errors.InvalidParameterValue):
        return RedirectResponse("/admin/settings?error=invalid_idle", status_code=303)
    finally:
        conn.close()
    return RedirectResponse("/admin/settings?saved=session", status_code=303)


@router.post("/admin/settings/change-deadline")
def update_change_deadline(request: Request, deadline_hours: str = Form("")):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    hours = parse_strict_int(deadline_hours, DEADLINE_MIN, DEADLINE_MAX)
    if hours is None:
        return RedirectResponse("/admin/settings?error=invalid_deadline", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                # The DEFINER function checks the admin, updates and journals in one transaction.
                cur.execute("SELECT public.set_patient_change_deadline_hours(%s)", (hours,))
    except (psycopg2.errors.CheckViolation, psycopg2.errors.InvalidParameterValue):
        return RedirectResponse("/admin/settings?error=invalid_deadline", status_code=303)
    finally:
        conn.close()
    return RedirectResponse("/admin/settings?saved=deadline", status_code=303)
