"""Admin time off, doctors' time-off requests and holidays."""

from datetime import date, timedelta
from typing import List

import psycopg2
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_CLOSURE_DAYS,
    MAX_FUTURE_DAYS,
    clean_label,
    contains_nul,
    has_control_char,
    db_as,
    parse_strict_int,
    record_audit_event,
)
from routes.auth.access import require_user
from admin.routes.schedule_helpers import (
    _selected_doctor_ids,
    _active_doctor_ids,
    _close_slots_for_period,
)


router = APIRouter()


@router.post("/admin/time-off")
def admin_add_time_off(
    request: Request,
    doctor_ids: List[str] = Form(default=[]),
    doctor_id: str = Form(None),
    starts_on: date = Form(...),
    ends_on: date = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    selected_doctors = _selected_doctor_ids(doctor_ids, doctor_id)
    if selected_doctors is None or not selected_doctors:
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    doctor_id = selected_doctors[0]
    if starts_on > ends_on:
        return RedirectResponse("/admin/schedule?error=invalid_time_off", status_code=303)
    if starts_on < date.today():
        return RedirectResponse("/admin/schedule?error=time_off_past", status_code=303)
    if (
        (ends_on - starts_on).days > MAX_CLOSURE_DAYS
        or ends_on > date.today() + timedelta(days=MAX_FUTURE_DAYS)
    ):
        return RedirectResponse("/admin/schedule?error=time_off_too_long", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    if _active_doctor_ids(cur, selected_doctors) != set(selected_doctors):
        cur.close()
        conn.close()
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    removed_slots = 0
    try:
        for selected_doctor_id in selected_doctors:
            cur.execute(
                """
                INSERT INTO time_off (doctor_id, starts_on, ends_on)
                VALUES (%s, %s, %s)
                ON CONFLICT (doctor_id, starts_on, ends_on) DO NOTHING
                """,
                (selected_doctor_id, starts_on, ends_on),
            )
            removed, _ = _close_slots_for_period(
                cur, starts_on, ends_on, selected_doctor_id
            )
            removed_slots += removed
            record_audit_event(cur, "schedule.time_off.add", "doctor", selected_doctor_id)
        conn.commit()
    except psycopg2.errors.ForeignKeyViolation:
        conn.rollback()
        cur.close()
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="Could not close schedule slots because related records still exist.",
        )
    cur.close()
    conn.close()
    request.session["closure_report"] = {
        "kind": "time-off",
        "starts_on": starts_on.isoformat(),
        "ends_on": ends_on.isoformat(),
        "doctor_id": doctor_id,
        "doctor_count": len(selected_doctors),
        "removed_slots": removed_slots,
    }
    return RedirectResponse("/admin/schedule?saved=time-off", status_code=303)


@router.post("/admin/time-off-requests/{request_id}/decision")
def admin_decide_time_off_request(
    request: Request,
    request_id: str,
    decision: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    request_id = parse_strict_int(request_id, min_value=1)
    decision = decision.strip().lower()
    if request_id is None or decision not in ("approve", "reject"):
        return RedirectResponse(
            "/admin/schedule?error=invalid_time_off_request",
            status_code=303,
        )

    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT doctor_id, starts_on, ends_on
        FROM time_off_requests
        WHERE id = %s AND status = 'pending'
        FOR UPDATE
        """,
        (request_id,),
    )
    time_off_request = cur.fetchone()
    if time_off_request is None:
        conn.rollback()
        cur.close()
        conn.close()
        return RedirectResponse(
            "/admin/schedule?error=time_off_request_not_pending",
            status_code=303,
        )

    if decision == "approve" and (
        time_off_request[1] < date.today()
        or (time_off_request[2] - time_off_request[1]).days > MAX_CLOSURE_DAYS
        or time_off_request[2] > date.today() + timedelta(days=MAX_FUTURE_DAYS)
    ):
        conn.rollback()
        cur.close()
        conn.close()
        error = (
            "time_off_past"
            if time_off_request[1] < date.today()
            else "time_off_too_long"
        )
        return RedirectResponse(
            f"/admin/schedule?error={error}",
            status_code=303,
        )

    new_status = "approved" if decision == "approve" else "rejected"
    cur.execute(
        """
        UPDATE time_off_requests
        SET status = %s, decided_by = %s, decided_at = CURRENT_TIMESTAMP
        WHERE id = %s AND status = 'pending'
        """,
        (new_status, admin_user["id"], request_id),
    )
    if cur.rowcount != 1:
        conn.rollback()
        cur.close()
        conn.close()
        return RedirectResponse(
            "/admin/schedule?error=time_off_request_not_pending",
            status_code=303,
        )

    removed_slots = 0
    try:
        if decision == "approve":
            doctor_id, starts_on, ends_on = time_off_request
            cur.execute(
                """
                INSERT INTO time_off (doctor_id, starts_on, ends_on)
                VALUES (%s, %s, %s)
                ON CONFLICT (doctor_id, starts_on, ends_on) DO NOTHING
                """,
                (doctor_id, starts_on, ends_on),
            )
            removed_slots, _ = _close_slots_for_period(
                cur, starts_on, ends_on, doctor_id
            )
        record_audit_event(
            cur,
            f"schedule.time_off_request.{new_status}",
            "time_off_request",
            request_id,
        )
        conn.commit()
    except psycopg2.errors.ForeignKeyViolation:
        conn.rollback()
        cur.close()
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="Could not close schedule slots because related records still exist.",
        )
    cur.close()
    conn.close()
    if decision == "approve":
        request.session["closure_report"] = {
            "kind": "time-off-request",
            "starts_on": starts_on.isoformat(),
            "ends_on": ends_on.isoformat(),
            "doctor_id": doctor_id,
            "removed_slots": removed_slots,
        }
    return RedirectResponse(
        f"/admin/schedule?time_off_request_decision={new_status}",
        status_code=303,
    )


@router.post("/admin/holidays")
def admin_save_holiday(
    request: Request,
    holiday_day: date = Form(...),
    name: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    if contains_nul(name) or has_control_char(name):
        return RedirectResponse(
            "/admin/schedule?error=holiday_name_invalid", status_code=303
        )
    if not isinstance(name, str) or not name.strip():
        return RedirectResponse(
            "/admin/schedule?error=holiday_name_required", status_code=303
        )
    holiday_name = clean_label(name)
    if holiday_name is None:
        return RedirectResponse(
            "/admin/schedule?error=holiday_name_invalid", status_code=303
        )
    if holiday_day < date.today():
        return RedirectResponse("/admin/schedule?error=holiday_in_past", status_code=303)
    if holiday_day > date.today() + timedelta(days=MAX_FUTURE_DAYS):
        return RedirectResponse("/admin/schedule?error=holiday_too_far", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO holidays (day, name)
        VALUES (%s, %s)
        ON CONFLICT (day) DO UPDATE SET name=EXCLUDED.name
        """,
        (holiday_day, holiday_name),
    )
    removed_slots, _ = _close_slots_for_period(cur, holiday_day, holiday_day)
    record_audit_event(cur, "schedule.holiday.save", "holiday")
    conn.commit()
    cur.close()
    conn.close()
    request.session["closure_report"] = {
        "kind": "holiday",
        "starts_on": holiday_day.isoformat(),
        "ends_on": holiday_day.isoformat(),
        "doctor_id": None,
        "removed_slots": removed_slots,
    }
    return RedirectResponse("/admin/schedule?saved=holiday", status_code=303)
