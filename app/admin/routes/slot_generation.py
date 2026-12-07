"""Admin slot generation from work hours."""

from datetime import date, datetime, timedelta
from typing import List

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import MAX_FUTURE_DAYS, db_as, parse_strict_int, record_audit_event
from routes.auth.access import require_user


router = APIRouter()


@router.post("/admin/doctors/{doctor_id}/generate")
def generate_doctor_slots(
    request: Request,
    doctor_id: str,
    from_date: date = Form(...),
    to_date: date = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    doctor_id = parse_strict_int(doctor_id, min_value=1)
    if doctor_id is None:
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    return _generate_slots_for_doctors(
        admin_user, [doctor_id], from_date, to_date
    )


@router.post("/admin/schedule/generate")
def generate_selected_doctor_slots(
    request: Request,
    doctor_ids: List[str] = Form(default=[]),
    from_date: date = Form(...),
    to_date: date = Form(...),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_doctor_ids = [
        parse_strict_int(raw, min_value=1) for raw in doctor_ids
    ]
    if not parsed_doctor_ids or any(doctor_id is None for doctor_id in parsed_doctor_ids):
        return RedirectResponse("/admin/schedule?error=no_doctors_selected", status_code=303)
    return _generate_slots_for_doctors(
        admin_user, sorted(set(parsed_doctor_ids)), from_date, to_date
    )


def _generate_slots_for_doctors(
    admin_user: dict, doctor_ids: List[int], from_date: date, to_date: date
):
    if from_date > to_date:
        return RedirectResponse("/admin/schedule?error=range_order", status_code=303)
    if from_date < date.today():
        return RedirectResponse("/admin/schedule?error=range_in_past", status_code=303)
    if (to_date - from_date).days + 1 > 90:
        return RedirectResponse("/admin/schedule?error=range_too_long", status_code=303)
    if to_date > date.today() + timedelta(days=MAX_FUTURE_DAYS):
        return RedirectResponse("/admin/schedule?error=range_too_far", status_code=303)

    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT 1
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE d.id = ANY(%s::int[]) AND u.role = 'doctor' AND NOT u.blocked
        """,
        (doctor_ids,),
    )
    if cur.rowcount != len(doctor_ids):
        cur.close()
        conn.close()
        return RedirectResponse("/admin/schedule?error=doctor_not_found", status_code=303)
    cur.execute(
        """
        SELECT d.id
        FROM doctors d
        WHERE d.id = ANY(%s::int[])
          AND NOT EXISTS (
              SELECT 1
              FROM doctor_services ds
              JOIN services svc ON svc.id = ds.service_id AND svc.active
              WHERE ds.doctor_id = d.id
          )
        """,
        (doctor_ids,),
    )
    if cur.fetchone() is not None:
        cur.close()
        conn.close()
        return RedirectResponse(
            "/admin/schedule?error=no_assigned_services", status_code=303
        )
    cur.execute(
        "SELECT day FROM holidays WHERE day BETWEEN %s AND %s",
        (from_date, to_date),
    )
    holidays = {row[0] for row in cur.fetchall()}
    created = 0
    skipped = 0
    cur.execute("SELECT CURRENT_TIMESTAMP::timestamp")
    now = cur.fetchone()[0]
    today = now.date()
    for doctor_id in doctor_ids:
        cur.execute(
            """
            SELECT weekday, start_time, end_time, slot_minutes
            FROM work_hours
            WHERE doctor_id=%s
            ORDER BY weekday
            """,
            (doctor_id,),
        )
        work_hours = cur.fetchall()
        cur.execute(
            """
            SELECT svc.id, svc.duration_minutes, svc.buffer_minutes
            FROM services svc
            JOIN doctor_services ds ON ds.service_id = svc.id
            WHERE svc.active AND ds.doctor_id = %s
            ORDER BY svc.id
            """,
            (doctor_id,),
        )
        services = cur.fetchall()
        cur.execute(
            """
            SELECT starts_on, ends_on
            FROM time_off
            WHERE doctor_id=%s AND starts_on <= %s AND ends_on >= %s
            """,
            (doctor_id, to_date, from_date),
        )
        time_off = cur.fetchall()

        current_date = from_date
        while current_date <= to_date:
            day_hours = [
                row for row in work_hours if row[0] == current_date.weekday()
            ]
            is_day_off = (
                current_date in holidays
                or any(start <= current_date <= end for start, end in time_off)
            )
            for _, start_time, end_time, work_step_minutes in day_hours:
                day_end = datetime.combine(current_date, end_time)
                for service_id, duration_minutes, buffer_minutes in services:
                    occupied_minutes = duration_minutes + buffer_minutes
                    step_minutes = max(work_step_minutes, occupied_minutes)
                    slot_duration = timedelta(minutes=occupied_minutes)
                    step_duration = timedelta(minutes=step_minutes)
                    start_at = datetime.combine(current_date, start_time)
                    if is_day_off:
                        while start_at + slot_duration <= day_end:
                            skipped += 1
                            start_at += step_duration
                        continue
                    while start_at + slot_duration <= day_end:
                        if current_date < today or start_at <= now:
                            skipped += 1
                            start_at += step_duration
                            continue
                        cur.execute("SAVEPOINT generate_slot")
                        try:
                            cur.execute(
                                """
                                INSERT INTO slots (
                                    doctor_id, service_id, starts_at, ends_at,
                                    duration_minutes, buffer_minutes
                                )
                                VALUES (%s, %s, %s, %s, %s, %s)
                                ON CONFLICT (doctor_id, service_id, starts_at)
                                DO NOTHING
                                """,
                                (
                                    doctor_id,
                                    service_id,
                                    start_at,
                                    start_at + slot_duration,
                                    duration_minutes,
                                    buffer_minutes,
                                ),
                            )
                            if cur.rowcount:
                                created += 1
                            else:
                                skipped += 1
                        except psycopg2.errors.ExclusionViolation:
                            cur.execute("ROLLBACK TO SAVEPOINT generate_slot")
                            skipped += 1
                        finally:
                            cur.execute("RELEASE SAVEPOINT generate_slot")
                        start_at += step_duration

            current_date += timedelta(days=1)
        record_audit_event(cur, "schedule.slots.generate", "doctor", doctor_id)

    conn.commit()
    cur.close()
    conn.close()
    return RedirectResponse(
        f"/admin/schedule?generated={created}&skipped={skipped}",
        status_code=303,
    )
