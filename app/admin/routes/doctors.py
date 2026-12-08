"""Admin doctors: list, create, edit, (de)activate."""

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    EXPERIENCE_MAX_YEARS,
    clean_label,
    db_as,
    parse_strict_int,
    record_audit_event,
    templates,
)
from mailer import smtp_ready
from routes.auth.credentials import _normalize_registration_email
from routes.auth.password_reset import deliver_password_reset
from routes.auth.access import require_user
from admin.routes.users import _discard_invite


router = APIRouter()


@router.get("/admin/doctors")
def admin_doctors(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT d.id, d.user_id, u.email, u.blocked, d.full_name,
               d.specialty, d.experience_years,
               count(a.id) FILTER (
                 WHERE a.status = 'scheduled'
                   AND a.starts_at > CURRENT_TIMESTAMP
               ) AS future_appointments
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        LEFT JOIN appointments a ON a.doctor_id = d.id
        GROUP BY d.id, d.user_id, u.email, u.blocked, d.full_name,
                 d.specialty, d.experience_years
        ORDER BY d.full_name, d.id
        """
    )
    doctors = [
        {
            "id": row[0],
            "user_id": row[1],
            "email": row[2],
            "blocked": row[3],
            "full_name": row[4],
            "specialty": row[5],
            "experience_years": row[6],
            "future_appointments": row[7],
        }
        for row in cur.fetchall()
    ]
    cur.close()
    conn.close()
    return templates.TemplateResponse(
        request,
        "admin_doctors.html",
        {
            "request": request,
            "role": "admin",
            "doctors": doctors,
            "created": request.query_params.get("created"),
            "updated": request.query_params.get("updated"),
            "activation": request.query_params.get("activation"),
            "future_appointments": parse_strict_int(
                request.query_params.get("future_appointments"), min_value=0
            ),
            "error": request.query_params.get("error"),
            "password_link": request.query_params.get("password_link"),
        },
    )


@router.get("/admin/doctors/new")
def admin_new_doctor_form(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    return templates.TemplateResponse(
        request,
        "admin_doctor_form.html",
        {
            "request": request,
            "role": admin_user["role"],
            "error": request.query_params.get("error"),
        },
    )


@router.post("/admin/doctors")
def create_doctor(
    request: Request,
    email: str = Form(...),
    full_name: str = Form(...),
    specialty: str = Form(...),
    experience_years: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    normalized_email = _normalize_registration_email(email)
    full_name = clean_label(full_name)
    specialty = clean_label(specialty)
    parsed_experience = parse_strict_int(
        experience_years, min_value=0, max_value=EXPERIENCE_MAX_YEARS
    )
    if normalized_email is None:
        return RedirectResponse(
            "/admin/doctors/new?error=invalid_email", status_code=303
        )
    if full_name is None or specialty is None or parsed_experience is None:
        return RedirectResponse(
            "/admin/doctors/new?error=invalid_details", status_code=303
        )
    if not smtp_ready():
        return RedirectResponse("/admin/doctors/new?error=password_link_failed", status_code=303)

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT status, invited_user_id, invited_doctor_id, recipient, reset_token
                    FROM public.admin_invite_doctor(%s, %s, %s, %s)
                    """,
                    (normalized_email, full_name, specialty, parsed_experience),
                )
                row = cur.fetchone()
    except psycopg2.errors.UniqueViolation:
        return RedirectResponse(
            "/admin/doctors/new?error=email_exists", status_code=303
        )
    finally:
        conn.close()
    status, _user_id, _doctor_id, recipient, token = row if row else (
        "invalid", None, None, None, None
    )
    if status != "issued" or not recipient or not token:
        error = "password_link_failed" if status == "rate_limited" else "invalid_details"
        return RedirectResponse(f"/admin/doctors/new?error={error}", status_code=303)
    if not deliver_password_reset(recipient, token, invite_role="doctor"):
        _discard_invite(token)
        return RedirectResponse("/admin/doctors/new?error=password_link_failed", status_code=303)
    return RedirectResponse("/admin/doctors?created=1", status_code=303)


@router.post("/admin/doctors/{doctor_id}")
def update_doctor(
    request: Request,
    doctor_id: str,
    full_name: str = Form(...),
    specialty: str = Form(...),
    experience_years: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_doctor_id = parse_strict_int(doctor_id, min_value=1)
    full_name = clean_label(full_name)
    specialty = clean_label(specialty)
    parsed_experience = parse_strict_int(
        experience_years, min_value=0, max_value=EXPERIENCE_MAX_YEARS
    )
    if parsed_doctor_id is None:
        return RedirectResponse("/admin/doctors?error=doctor_not_found", status_code=303)
    if full_name is None or specialty is None or parsed_experience is None:
        return RedirectResponse("/admin/doctors?error=invalid_details", status_code=303)

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE doctors
                    SET full_name = %s, specialty = %s, experience_years = %s
                    WHERE id = %s
                    """,
                    (full_name, specialty, parsed_experience, parsed_doctor_id),
                )
                if cur.rowcount == 0:
                    return RedirectResponse(
                        "/admin/doctors?error=doctor_not_found", status_code=303
                    )
                record_audit_event(
                    cur, "doctor.update", "doctor", parsed_doctor_id
                )
    finally:
        conn.close()
    return RedirectResponse("/admin/doctors?updated=1", status_code=303)


def _set_doctor_blocked(request: Request, doctor_id: str, blocked: bool):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_doctor_id = parse_strict_int(doctor_id, min_value=1)
    if parsed_doctor_id is None:
        return RedirectResponse("/admin/doctors?error=doctor_not_found", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                future_appointments = 0
                if blocked:
                    cur.execute(
                        """
                        SELECT count(*)
                        FROM appointments
                        WHERE doctor_id = %s
                          AND status = 'scheduled'
                          AND starts_at > CURRENT_TIMESTAMP
                        """,
                        (parsed_doctor_id,),
                    )
                    future_appointments = cur.fetchone()[0]
                cur.execute(
                    """
                    UPDATE users u
                    SET blocked = %s
                    FROM doctors d
                    WHERE d.id = %s AND u.id = d.user_id AND u.role = 'doctor'
                    """,
                    (blocked, parsed_doctor_id),
                )
                if cur.rowcount == 0:
                    return RedirectResponse(
                        "/admin/doctors?error=doctor_not_found", status_code=303
                    )
                record_audit_event(
                    cur,
                    "doctor.deactivate" if blocked else "doctor.activate",
                    "doctor",
                    parsed_doctor_id,
                )
    finally:
        conn.close()
    return RedirectResponse(
        f"/admin/doctors?activation={'deactivated' if blocked else 'activated'}"
        f"&future_appointments={future_appointments}",
        status_code=303,
    )


@router.post("/admin/doctors/{doctor_id}/deactivate")
def deactivate_doctor(request: Request, doctor_id: str):
    return _set_doctor_blocked(request, doctor_id, True)


@router.post("/admin/doctors/{doctor_id}/activate")
def activate_doctor(request: Request, doctor_id: str):
    return _set_doctor_blocked(request, doctor_id, False)
