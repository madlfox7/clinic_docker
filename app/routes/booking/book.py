"""Booking a slot and cancelling an appointment."""

from typing import Optional
from urllib.parse import quote, urlencode

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from date_filters import parse_iso_day
from db import db_as, load_appointment_notice, log, parse_strict_int, record_audit_event
from mailer import deliver_appointment_emails
from routes.auth.credentials import _normalize_registration_email
from routes.auth.access import require_user


router = APIRouter()


# Advisory lock (class, patient id), same key as in rls.sql: one booking/move per patient at a time.
PATIENT_LOCK_CLASS = 1


def _patient_email_query(email):
    normalized = _normalize_registration_email(email or "")
    if normalized is None:
        return ""
    return f"&patient_email={quote(normalized, safe='')}"


def _overlap_redirect(doctor_id, service_id, patient_email_query=""):
    return RedirectResponse(
        f"/doctors/{doctor_id}/slots?error=overlap"
        f"&service_id={service_id}{patient_email_query}",
        status_code=303,
    )


@router.post("/slots/{slot_id}/book")
def book_slot(
    request: Request,
    slot_id: str,
    patient_email: str = Form(None),
    service_id: Optional[str] = Form(None),
):
    user, denied = require_user(request, "patient", "registrar")
    if denied:
        return denied
    email = user["email"]
    role = user["role"]
    patient_email_query = (
        _patient_email_query(patient_email) if role == "registrar" else ""
    )
    slot_id = parse_strict_int(slot_id, min_value=1)
    if slot_id is None:
        return RedirectResponse("/doctors", status_code=303)
    raw_service_id = service_id
    requested_service_id = (
        parse_strict_int(raw_service_id, min_value=1)
        if raw_service_id is not None
        else None
    )
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT s.doctor_id, s.service_id, s.starts_at,
               s.starts_at + make_interval(mins => s.duration_minutes),
               s.ends_at,
               s.starts_at <= CURRENT_TIMESTAMP AS is_past,
               public.doctor_is_active(s.doctor_id) AS doctor_active,
               EXISTS (
                   SELECT 1 FROM services svc
                   WHERE svc.id = s.service_id AND svc.active
               ) AS service_active,
               EXISTS (
                   SELECT 1 FROM doctor_services ds
                   WHERE ds.doctor_id = s.doctor_id
                     AND ds.service_id = s.service_id
               ) AS service_assigned,
               EXISTS (
                   SELECT 1 FROM time_off t
                   WHERE t.doctor_id=s.doctor_id
                     AND s.starts_at::date BETWEEN t.starts_on AND t.ends_on
               ) OR EXISTS (
                   SELECT 1 FROM holidays h WHERE h.day=s.starts_at::date
               ) AS closed
        FROM slots s
        WHERE s.id=%s
        """,
        (slot_id,),
    )
    slot = cur.fetchone()
    if not slot:
        cur.close()
        conn.close()
        return RedirectResponse("/doctors", status_code=303)
    (
        doctor_id,
        service_id,
        starts_at,
        visit_ends_at,
        ends_at,
        is_past,
        doctor_active,
        service_active,
        service_assigned,
        is_closed,
    ) = slot
    if raw_service_id is not None and requested_service_id != service_id:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=service_mismatch"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    if not doctor_active:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=unavailable"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    if not service_active or not service_assigned:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=service_unavailable"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    if is_past:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=past"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    if is_closed:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=closed"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    if role == "patient":
        target_email = email
    else:
        supplied_email = patient_email or ""
        target_email = _normalize_registration_email(supplied_email) or ""
        if not supplied_email.strip():
            cur.close()
            conn.close()
            return RedirectResponse(
                f"/doctors/{doctor_id}/slots?error=patient_required"
                f"&service_id={service_id}{patient_email_query}",
                status_code=303,
            )
        if not target_email:
            cur.close()
            conn.close()
            return RedirectResponse(
                f"/doctors/{doctor_id}/slots?error=patient_not_found"
                f"&service_id={service_id}{patient_email_query}",
                status_code=303,
            )
    if role == "patient":
        patient_id = user["id"]
    else:
        cur.execute(
            "SELECT id, role, blocked FROM users WHERE lower(email)=%s",
            (target_email,),
        )
        target = cur.fetchone()
        if not target or target[1] != "patient":
            cur.close()
            conn.close()
            return RedirectResponse(
                f"/doctors/{doctor_id}/slots?error=patient_not_found"
                f"&service_id={service_id}{patient_email_query}",
                status_code=303,
            )
        patient_id = target[0]
        if target[2]:
            cur.close()
            conn.close()
            return RedirectResponse(
                f"/doctors/{doctor_id}/slots?error=patient_blocked"
                f"&service_id={service_id}{patient_email_query}",
                status_code=303,
            )
    cur.execute(
        "SELECT pg_advisory_xact_lock(%s::int, %s::int)", (PATIENT_LOCK_CLASS, patient_id)
    )

    cur.execute("SELECT public.scheduled_slot_is_taken(%s)", (slot_id,))
    if cur.fetchone()[0]:
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=unavailable"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )

    cur.execute(
        """
        SELECT a.id
        FROM appointments a
        WHERE a.patient_user_id = %s
          AND a.status IN ('scheduled', 'completed')
          AND a.starts_at < %s
          AND a.ends_at > %s
        """,
        (patient_id, visit_ends_at, starts_at),
    )
    conflict_row = cur.fetchone()
    if conflict_row:
        cur.close()
        conn.close()
        return _overlap_redirect(doctor_id, service_id, patient_email_query)

    try:
        cur.execute(
            """
            INSERT INTO appointments (
                slot_id, patient_user_id, doctor_id, starts_at, ends_at,
                reserved_ends_at
            )
            SELECT s.id, %s, s.doctor_id, s.starts_at,
                   s.starts_at + make_interval(mins => s.duration_minutes),
                   s.ends_at
            FROM slots s
            WHERE s.id = %s
              AND s.starts_at > CURRENT_TIMESTAMP
            RETURNING id
            """,
            (patient_id, slot_id),
        )
        appointment_row = cur.fetchone()
        if not appointment_row:
            conn.rollback()
            cur.close()
            conn.close()
            return RedirectResponse(
                f"/doctors/{doctor_id}/slots?error=unavailable"
                f"&service_id={service_id}{patient_email_query}",
                status_code=303,
            )
        record_audit_event(cur, "appointment.book", "appointment", appointment_row[0])
        notice = None
        try:
            notice = load_appointment_notice(cur, appointment_row[0])
        except Exception:
            log.exception("could not prepare appointment email")
        conn.commit()
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=unavailable"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    except psycopg2.errors.ExclusionViolation as exc:
        conn.rollback()
        constraint = exc.diag.constraint_name if exc.diag is not None else None
        cur.close()
        conn.close()
        if constraint == "appointments_no_overlap_per_patient":
            return _overlap_redirect(doctor_id, service_id, patient_email_query)
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=unavailable"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    except Exception:
        log.exception("could not book slot %s", slot_id)
        conn.rollback()
        cur.close()
        conn.close()
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?error=could_not_book"
            f"&service_id={service_id}{patient_email_query}",
            status_code=303,
        )
    cur.close()
    conn.close()
    deliver_appointment_emails(notice, "confirmed")
    if role == "registrar":
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?booked=1&service_id={service_id}"
            f"&appointment_id={appointment_row[0]}{patient_email_query}",
            status_code=303,
        )
    return RedirectResponse(
        f"/my?booked=1&appointment_id={appointment_row[0]}",
        status_code=303,
    )


def _calendar_back(key, value, view, day, doctor):
    """Registrar calendar URL: fixed path, every value parsed and re-encoded."""
    params = {"view": view if view in ("day", "week") else "day"}
    parsed, error = parse_iso_day(day)
    if parsed and not error:
        params["day"] = parsed.isoformat()
    doctor_id = parse_strict_int(doctor, min_value=1) if doctor else None
    if doctor_id:
        params["doctor_id"] = str(doctor_id)
    params[key] = value
    return "/registrar/appointments?" + urlencode(params)


@router.post("/appointments/{appointment_id}/cancel")
def cancel_appointment(
    request: Request,
    appointment_id: str,
    return_to: str = Form(""),
    view: str = Form(""),
    day: str = Form(""),
    calendar_doctor_id: str = Form(""),
):
    user, denied = require_user(request, "patient", "registrar", "admin")
    if denied:
        return denied
    role = user["role"]
    # return_to only ever matches the word "calendar"; no URL comes from the client.
    from_calendar = role == "registrar" and return_to == "calendar"

    def registrar_back(key, value, doctor_id, service_id):
        if from_calendar:
            url = _calendar_back(key, value, view, day, calendar_doctor_id)
        else:
            url = f"/doctors/{doctor_id}/slots?{key}={value}&service_id={service_id}"
        return RedirectResponse(url, status_code=303)

    appointment_id = parse_strict_int(appointment_id, min_value=1)
    if appointment_id is None:
        if role == "patient":
            return RedirectResponse("/my?cancel_error=1", status_code=303)
        return RedirectResponse("/doctors", status_code=303)
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
         SELECT s.doctor_id, s.service_id, a.patient_user_id,
              s.starts_at > CURRENT_TIMESTAMP AS is_future, a.status,
              a.starts_at > public.patient_change_cutoff() AS before_deadline
        FROM appointments a
        JOIN slots s ON s.id=a.slot_id
         WHERE a.id=%s
        """,
        (appointment_id,),
    )
    appointment = cur.fetchone()
    if not appointment:
        cur.close()
        conn.close()
        if role == "patient":
            return RedirectResponse("/my?cancel_error=1", status_code=303)
        return RedirectResponse("/doctors", status_code=303)

    doctor_id, service_id, patient_user_id, is_future, appointment_status, before_deadline = appointment
    if appointment_status != "scheduled":
        cur.close()
        conn.close()
        if role == "patient":
            return RedirectResponse("/my?cancel_error=1", status_code=303)
        if role == "registrar":
            return registrar_back("cancel_error", "1", doctor_id, service_id)
        return RedirectResponse("/doctors", status_code=303)

    if role in ("registrar", "admin") and not is_future:
        cur.close()
        conn.close()
        if role == "registrar":
            return registrar_back("cancel_error", "past", doctor_id, service_id)
        return RedirectResponse(
            f"/doctors/{doctor_id}/slots?cancel_error=past&service_id={service_id}",
            status_code=303,
        )

    if role == "patient":
        if not is_future:
            cur.close()
            conn.close()
            return RedirectResponse("/my?cancel_error=1", status_code=303)
        if not before_deadline:
            # Own, scheduled and ahead, but past the change deadline.
            cur.close()
            conn.close()
            return RedirectResponse("/my?cancel_error=too_late", status_code=303)
        cur.execute(
            """
            UPDATE appointments a
            SET status='cancelled'
            WHERE a.id=%s
              AND a.patient_user_id=%s
              AND a.status='scheduled'
              AND a.starts_at > public.patient_change_cutoff()
            """,
            (appointment_id, user["id"]),
        )
    elif role == "registrar":
        cur.execute(
            """
            UPDATE appointments a
            SET status='cancelled'
            WHERE a.id=%s
              AND a.status='scheduled'
              AND EXISTS (
                  SELECT 1 FROM slots s
                  WHERE s.id=a.slot_id AND s.starts_at > CURRENT_TIMESTAMP
              )
            """,
            (appointment_id,),
        )
    else:
        cur.execute(
            """
            UPDATE appointments
            SET status='cancelled'
            WHERE id=%s AND status='scheduled'
              AND starts_at > CURRENT_TIMESTAMP
            """,
            (appointment_id,),
        )
    updated = cur.rowcount
    notice = None
    if updated:
        record_audit_event(cur, "appointment.cancel", "appointment", appointment_id)
        try:
            notice = load_appointment_notice(cur, appointment_id)
        except Exception:
            log.exception("could not prepare appointment email")
    conn.commit()
    cur.close()
    conn.close()
    if updated:
        deliver_appointment_emails(notice, "cancelled")
    if role == "patient":
        if updated:
            return RedirectResponse("/my?cancelled=1", status_code=303)
        return RedirectResponse("/my?cancel_error=1", status_code=303)
    if role == "admin":
        return RedirectResponse("/admin/schedule?visit_cancelled=1", status_code=303)
    if updated:
        return registrar_back("cancelled", "1", doctor_id, service_id)
    return registrar_back("cancel_error", "1", doctor_id, service_id)
