"""Admin account actions: block, unblock, cancel future appointments."""

import psycopg2.errors
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from db import db_as, load_appointment_notice, log, parse_strict_int, record_audit_event
from mailer import deliver_appointment_emails
from routes.auth.access import require_user


router = APIRouter()


def _set_blocked(request: Request, user_id: str, blocked: bool):
    """Block or unblock a patient, registrar or another admin; every refusal shows an error."""
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    user_id = parse_strict_int(user_id, min_value=1)
    if user_id is None:
        return RedirectResponse("/admin/users?error=user_not_found", status_code=303)
    if user_id == admin_user["id"]:
        return RedirectResponse("/admin/users?error=self_block", status_code=303)
    action = "user.block" if blocked else "user.unblock"
    conn = db_as(admin_user)
    cur = conn.cursor()
    try:
        cur.execute("SELECT role FROM users WHERE id = %s", (user_id,))
        row = cur.fetchone()
        if not row:
            return RedirectResponse("/admin/users?error=user_not_found", status_code=303)
        if row[0] == "doctor":
            return RedirectResponse("/admin/users?error=use_doctor_page", status_code=303)
        if row[0] not in ("patient", "registrar", "admin"):
            return RedirectResponse("/admin/users?error=block_not_allowed", status_code=303)
        try:
            cur.execute(
                """
                UPDATE users
                SET blocked = %s
                WHERE id = %s
                  AND role IN ('patient', 'registrar', 'admin')
                RETURNING role
                """,
                (blocked, user_id),
            )
            row = cur.fetchone()
            if not row:
                conn.rollback()
                return RedirectResponse("/admin/users?error=block_not_allowed", status_code=303)
            record_audit_event(cur, action, row[0], user_id)
            conn.commit()
        except psycopg2.errors.CheckViolation:
            # DB guard: the last active admin stays
            conn.rollback()
            return RedirectResponse("/admin/users?error=last_active_admin", status_code=303)
        return RedirectResponse("/admin/users", status_code=303)
    finally:
        cur.close()
        conn.close()


@router.post("/admin/users/{user_id}/block")
def block_user(request: Request, user_id: str):
    return _set_blocked(request, user_id, True)


@router.post("/admin/users/{user_id}/unblock")
def unblock_user(request: Request, user_id: str):
    return _set_blocked(request, user_id, False)


@router.post("/admin/users/{user_id}/cancel-future-appointments")
def cancel_future_appointments(request: Request, user_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    user_id = parse_strict_int(user_id, min_value=1)
    if user_id is None:
        return RedirectResponse("/admin/users", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE appointments a
        SET status='cancelled'
        FROM slots s, users u
        WHERE a.slot_id=s.id
          AND a.patient_user_id=u.id
          AND u.id=%s
          AND u.role='patient'
          AND a.status='scheduled'
          AND s.starts_at > CURRENT_TIMESTAMP
          AND a.starts_at > CURRENT_TIMESTAMP
        RETURNING a.id
        """,
        (user_id,),
    )
    cancelled_ids = [row[0] for row in cur.fetchall()]
    cancelled_count = len(cancelled_ids)
    notices = []
    if cancelled_count:
        record_audit_event(cur, "appointment.cancel_future", "patient", user_id)
        for appointment_id in cancelled_ids:
            try:
                notices.append(load_appointment_notice(cur, appointment_id))
            except Exception:
                log.exception("could not prepare appointment email")
    conn.commit()
    cur.close()
    conn.close()
    for notice in notices:
        deliver_appointment_emails(notice, "cancelled")
    return RedirectResponse(
        f"/admin/users?future_cancelled={cancelled_count}", status_code=303
    )
