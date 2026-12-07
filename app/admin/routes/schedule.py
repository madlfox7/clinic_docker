"""Admin schedule page and work hours."""

from datetime import date, datetime, timedelta, time as datetime_time
from typing import List

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_FUTURE_DAYS,
    SLOT_MINUTES_MAX,
    SLOT_MINUTES_MIN,
    db_as,
    parse_strict_int,
    record_audit_event,
    templates,
)
from routes.auth.access import require_user
from admin.routes.schedule_helpers import (
    _selected_doctor_ids,
    _active_doctor_ids,
    _purge_slots_without_scheduled,
    _outside_hours_sql,
    _scheduled_visit_rows,
)


router = APIRouter()


@router.get("/admin/schedule")
def admin_schedule(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT d.id, d.full_name
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE u.role = 'doctor' AND NOT u.blocked
        ORDER BY d.full_name
        """
    )
    doctors = [{"id": row[0], "full_name": row[1]} for row in cur.fetchall()]
    cur.execute(
        """
        SELECT id, name, duration_minutes, buffer_minutes
        FROM services
        WHERE active
        ORDER BY name, id
        """
    )
    active_services = [
        {
            "id": row[0],
            "name": row[1],
            "duration_minutes": row[2],
            "buffer_minutes": row[3],
        }
        for row in cur.fetchall()
    ]
    cur.execute(
        """
        SELECT d.full_name, w.weekday, w.start_time, w.end_time, w.slot_minutes
        FROM work_hours w
        JOIN doctors d ON d.id=w.doctor_id
        ORDER BY d.full_name, w.weekday
        """
    )
    work_hours = [
        {
            "doctor_name": row[0],
            "weekday": row[1],
            "start_time": row[2],
            "end_time": row[3],
            "slot_minutes": row[4],
        }
        for row in cur.fetchall()
    ]
    cur.execute(
        """
        SELECT d.full_name, w.weekday, w.start_time, w.end_time,
               svc.name, svc.duration_minutes + svc.buffer_minutes
        FROM work_hours w
        JOIN doctors d ON d.id = w.doctor_id
        JOIN doctor_services ds ON ds.doctor_id = d.id
        JOIN services svc ON svc.id = ds.service_id AND svc.active
        ORDER BY d.full_name, w.weekday, svc.name
        """
    )
    generation_warnings = []
    for doctor_name, weekday, start_time, end_time, service_name, total_minutes in cur.fetchall():
        work_window_minutes = int(
            (
                datetime.combine(date.min, end_time)
                - datetime.combine(date.min, start_time)
            ).total_seconds()
            // 60
        )
        if total_minutes > work_window_minutes:
            generation_warnings.append(
                {
                    "doctor_name": doctor_name,
                    "weekday": weekday,
                    "service_name": service_name,
                    "total_minutes": total_minutes,
                    "work_window_minutes": work_window_minutes,
                }
            )
    cur.execute(
        """
        SELECT d.full_name, t.starts_on, t.ends_on
        FROM time_off t
        JOIN doctors d ON d.id=t.doctor_id
        ORDER BY d.full_name, t.starts_on
        """
    )
    time_off = [
        {"doctor_name": row[0], "starts_on": row[1], "ends_on": row[2]}
        for row in cur.fetchall()
    ]
    cur.execute(
        """
        SELECT r.id, d.full_name, u.email, r.starts_on, r.ends_on,
               r.comment, r.status, r.created_at
        FROM time_off_requests r
        JOIN doctors d ON d.id = r.doctor_id
        JOIN users u ON u.id = d.user_id
        ORDER BY (r.status = 'pending') DESC, r.created_at DESC, r.id DESC
        LIMIT 100
        """
    )
    time_off_requests = [
        {
            "id": row[0],
            "doctor_name": row[1],
            "doctor_email": row[2],
            "starts_on": row[3],
            "ends_on": row[4],
            "comment": row[5],
            "status": row[6],
            "created_at": row[7],
        }
        for row in cur.fetchall()
    ]
    cur.execute("SELECT day, name FROM holidays ORDER BY day")
    holidays = [{"day": row[0], "name": row[1]} for row in cur.fetchall()]
    closure_report = request.session.pop("closure_report", None)
    hours_report = request.session.pop("hours_report", None)
    manual_cancel_visits = _scheduled_visit_rows(
        cur,
        """
        (
            EXISTS (SELECT 1 FROM holidays h WHERE h.day = s.starts_at::date)
            OR EXISTS (
                SELECT 1 FROM time_off t
                WHERE t.doctor_id = s.doctor_id
                  AND s.starts_at::date BETWEEN t.starts_on AND t.ends_on
            )
        )
        """,
        (),
    )
    outside_hours_visits = _scheduled_visit_rows(cur, _outside_hours_sql("s"), ())
    upcoming_visits = _scheduled_visit_rows(
        cur,
        "s.starts_at > CURRENT_TIMESTAMP",
        (),
    )
    cur.close()
    conn.close()
    return templates.TemplateResponse(
        request,
        "admin_schedule.html",
        {
            "request": request,
            "role": admin_user["role"],
            "doctors": doctors,
            "active_services": active_services,
            "work_hours": work_hours,
            "generation_warnings": generation_warnings,
            "default_from_date": date.today().isoformat(),
            "default_to_date": (date.today() + timedelta(days=14)).isoformat(),
            "min_schedule_date": date.today().isoformat(),
            "max_schedule_date": (date.today() + timedelta(days=MAX_FUTURE_DAYS)).isoformat(),
            "max_generation_date": (date.today() + timedelta(days=89)).isoformat(),
            "time_off": time_off,
            "time_off_requests": time_off_requests,
            "holidays": holidays,
            "closure_report": closure_report,
            "hours_report": hours_report,
            "manual_cancel_visits": manual_cancel_visits,
            "outside_hours_visits": outside_hours_visits,
            "upcoming_visits": upcoming_visits,
            "visit_cancelled": request.query_params.get("visit_cancelled"),
            "time_off_request_decision": request.query_params.get(
                "time_off_request_decision"
            ),
            "weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
            "saved": request.query_params.get("saved"),
            "error": request.query_params.get("error"),
            "generated": request.query_params.get("generated"),
            "skipped": request.query_params.get("skipped"),
        },
    )


@router.post("/admin/work-hours-bulk")
def admin_save_work_hours_bulk(
    request: Request,
    doctor_ids: List[str] = Form(default=[]),
    doctor_id: str = Form(None),
    weekdays: List[str] = Form(default=[]),
    start_time: datetime_time = Form(...),
    end_time: datetime_time = Form(...),
    slot_minutes: str = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    selected_doctors = _selected_doctor_ids(doctor_ids, doctor_id)
    parsed_slot_minutes = parse_strict_int(
        slot_minutes, min_value=SLOT_MINUTES_MIN, max_value=SLOT_MINUTES_MAX
    )
    if selected_doctors is None or parsed_slot_minutes is None:
        return RedirectResponse("/admin/schedule?error=invalid_id", status_code=303)
    if not selected_doctors:
        return RedirectResponse("/admin/schedule?error=no_doctors_selected", status_code=303)
    slot_minutes = parsed_slot_minutes
    if start_time >= end_time:
        return RedirectResponse("/admin/schedule?error=invalid_work_hours", status_code=303)
    selected = sorted({day for day in (parse_strict_int(raw, min_value=0, max_value=6) for raw in weekdays) if day is not None})
    if not selected:
        return RedirectResponse("/admin/schedule?error=no_weekdays", status_code=303)

    conn = db_as(admin_user)
    cur = conn.cursor()
    if _active_doctor_ids(cur, selected_doctors) != set(selected_doctors):
        cur.close()
        conn.close()
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)

    for selected_doctor_id in selected_doctors:
        for weekday in selected:
            cur.execute(
                """
                INSERT INTO work_hours (doctor_id, weekday, start_time, end_time, slot_minutes)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (doctor_id, weekday) DO UPDATE
                SET start_time=EXCLUDED.start_time,
                    end_time=EXCLUDED.end_time,
                    slot_minutes=EXCLUDED.slot_minutes
                """,
                (selected_doctor_id, weekday, start_time, end_time, slot_minutes),
            )
        record_audit_event(cur, "schedule.work_hours.save", "doctor", selected_doctor_id)
    conn.commit()
    cur.close()
    conn.close()
    return RedirectResponse("/admin/schedule?saved=work-hours-bulk", status_code=303)


@router.post("/admin/doctors/{doctor_id}/apply-hours")
def admin_apply_hours(request: Request, doctor_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    doctor_id = parse_strict_int(doctor_id, min_value=1)
    if doctor_id is None:
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT 1
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE d.id = %s AND u.role = 'doctor' AND NOT u.blocked
        """,
        (doctor_id,),
    )
    if cur.fetchone() is None:
        cur.close()
        conn.close()
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    where_sql = f"s.doctor_id=%s AND {_outside_hours_sql('s')}"
    removed = _purge_slots_without_scheduled(cur, where_sql, (doctor_id,))
    record_audit_event(cur, "schedule.work_hours.apply", "doctor", doctor_id)
    conn.commit()
    cur.close()
    conn.close()
    request.session["hours_report"] = {
        "doctor_id": doctor_id,
        "doctor_count": 1,
        "removed_slots": removed,
    }
    return RedirectResponse("/admin/schedule?saved=apply-hours", status_code=303)


@router.post("/admin/schedule/apply-hours")
def admin_apply_hours_bulk(
    request: Request,
    doctor_ids: List[str] = Form(default=[]),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    selected_doctors = _selected_doctor_ids(doctor_ids)
    if selected_doctors is None:
        return RedirectResponse("/admin/schedule?error=invalid_id", status_code=303)
    if not selected_doctors:
        return RedirectResponse("/admin/schedule?error=no_doctors_selected", status_code=303)
    conn = db_as(admin_user)
    cur = conn.cursor()
    if _active_doctor_ids(cur, selected_doctors) != set(selected_doctors):
        cur.close()
        conn.close()
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    removed = 0
    for doctor_id in selected_doctors:
        where_sql = f"s.doctor_id=%s AND {_outside_hours_sql('s')}"
        removed += _purge_slots_without_scheduled(cur, where_sql, (doctor_id,))
        record_audit_event(cur, "schedule.work_hours.apply", "doctor", doctor_id)
    conn.commit()
    cur.close()
    conn.close()
    request.session["hours_report"] = {
        "doctor_count": len(selected_doctors),
        "removed_slots": removed,
    }
    return RedirectResponse("/admin/schedule?saved=apply-hours", status_code=303)
