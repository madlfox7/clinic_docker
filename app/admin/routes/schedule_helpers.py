"""Shared helpers for the admin schedule pages (doctor selection, closing slots)."""

from datetime import date
from typing import List

import psycopg2

from db import parse_strict_int


def _selected_doctor_ids(raw_ids: List[str], single_id: str = None):
    raw = list(raw_ids or [])
    if single_id:
        raw.append(single_id)
    if not raw:
        return []
    doctor_ids = []
    for raw_id in raw:
        doctor_id = parse_strict_int(raw_id, min_value=1)
        if doctor_id is None:
            return None
        if doctor_id not in doctor_ids:
            doctor_ids.append(doctor_id)
    return doctor_ids


def _active_doctor_ids(cur, doctor_ids):
    cur.execute(
        """
        SELECT d.id
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE d.id = ANY(%s::int[])
          AND u.role = 'doctor'
          AND NOT u.blocked
        """,
        (doctor_ids,),
    )
    return {row[0] for row in cur.fetchall()}


def _purge_slots_without_scheduled(cur, where_sql, params):
    # Delete cancelled visits without medical history; a savepoint per row, skip ones still referenced.
    cur.execute(
        f"""
        SELECT a.id
        FROM appointments a
        WHERE a.status = 'cancelled'
          AND a.slot_id IN (
              SELECT s.id
              FROM slots s
              WHERE {where_sql}
                AND NOT EXISTS (
                    SELECT 1 FROM appointments live
                    WHERE live.slot_id = s.id AND live.status IN ('scheduled', 'completed')
                )
          )
        """,
        params,
    )
    cancelled_ids = [row[0] for row in cur.fetchall()]
    for appointment_id in cancelled_ids:
        cur.execute("SAVEPOINT purge_cancelled_appointment")
        try:
            cur.execute(
                """
                DELETE FROM appointments
                WHERE id = %s AND status = 'cancelled'
                """,
                (appointment_id,),
            )
            cur.execute("RELEASE SAVEPOINT purge_cancelled_appointment")
        except psycopg2.errors.ForeignKeyViolation:
            cur.execute("ROLLBACK TO SAVEPOINT purge_cancelled_appointment")
    cur.execute(
        f"""
        DELETE FROM slots s
        WHERE {where_sql}
          AND NOT EXISTS (
              SELECT 1 FROM appointments a
              WHERE a.slot_id = s.id
          )
        """,
        params,
    )
    return cur.rowcount


def _outside_hours_sql(alias="s"):
    # work_hours.weekday 
    return f"""
        NOT EXISTS (
            SELECT 1 FROM work_hours w
            WHERE w.doctor_id = {alias}.doctor_id
              AND w.weekday = ((EXTRACT(DOW FROM {alias}.starts_at)::int + 6) %% 7)
              AND {alias}.starts_at::date = {alias}.ends_at::date
              AND {alias}.starts_at::time >= w.start_time
              AND {alias}.ends_at::time <= w.end_time
        )
    """


def _scheduled_visit_rows(cur, where_sql, params):
    cur.execute(
        f"""
        SELECT a.id, u.email, d.full_name, svc.name, a.starts_at, a.ends_at, a.status,
               pp.full_name
        FROM appointments a
        JOIN users u ON u.id = a.patient_user_id
        LEFT JOIN patient_profiles pp ON pp.user_id = a.patient_user_id
        JOIN slots s ON s.id = a.slot_id
        JOIN doctors d ON d.id = s.doctor_id
        JOIN services svc ON svc.id = s.service_id
        WHERE a.status = 'scheduled'
          AND {where_sql}
        ORDER BY a.starts_at
        """,
        params,
    )
    return [
        {
            "appointment_id": row[0],
            "patient_email": row[1],
            "patient_name": row[7],
            "doctor_name": row[2],
            "service_name": row[3],
            "starts_at": row[4],
            "ends_at": row[5],
            "status": row[6],
        }
        for row in cur.fetchall()
    ]


def _close_slots_for_period(cur, starts_on: date, ends_on: date, doctor_id=None):
    if doctor_id is None:
        where_sql = "s.starts_at::date BETWEEN %s AND %s"
        params = (starts_on, ends_on)
    else:
        where_sql = "s.doctor_id=%s AND s.starts_at::date BETWEEN %s AND %s"
        params = (doctor_id, starts_on, ends_on)
    scheduled_visits = _scheduled_visit_rows(cur, where_sql, params)
    removed = _purge_slots_without_scheduled(cur, where_sql, params)
    return removed, scheduled_visits
