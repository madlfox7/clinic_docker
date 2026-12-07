"""Admin account actions: block, unblock, cancel future appointments."""

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from db import db_as, load_appointment_notice, log, parse_strict_int, record_audit_event
from mailer import deliver_appointment_emails
from routes.auth.access import require_user


router = APIRouter()


@router.post("/admin/users/{user_id}/block")
def block_user(request: Request, user_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    user_id = parse_strict_int(user_id, min_value=1)
    if user_id is None:
        return RedirectResponse("/admin/users", status_code=303)
    if user_id == admin_user["id"]:
        return RedirectResponse("/admin/users?error=self_block", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE users
        SET blocked = TRUE
        WHERE id = %s
          AND (role = 'patient' OR (role = 'admin' AND id <> %s))
        RETURNING role
        """,
        (user_id, admin_user["id"]),
    )
    row = cur.fetchone()
    if row:
        record_audit_event(cur, "user.block", row[0], user_id)
    conn.commit()
    cur.close()
    conn.close()
    return RedirectResponse("/admin/users", status_code=303)


@router.post("/admin/users/{user_id}/unblock")
def unblock_user(request: Request, user_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    user_id = parse_strict_int(user_id, min_value=1)
    if user_id is None:
        return RedirectResponse("/admin/users", status_code=303)
    if user_id == admin_user["id"]:
        return RedirectResponse("/admin/users?error=self_block", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE users
        SET blocked = FALSE
        WHERE id = %s
          AND (role = 'patient' OR (role = 'admin' AND id <> %s))
        RETURNING role
        """,
        (user_id, admin_user["id"]),
    )
    row = cur.fetchone()
    if row:
        record_audit_event(cur, "user.unblock", row[0], user_id)
    conn.commit()
    cur.close()
    conn.close()
    return RedirectResponse("/admin/users", status_code=303)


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
