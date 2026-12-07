"""Doctor list and a doctor's free slots."""

from urllib.parse import urlencode
from datetime import date, timedelta

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_EMAIL_LENGTH,
    contains_nul,
    db,
    templates,
    within_length,
    db_as,
    parse_strict_int,
)
from date_filters import clean_search, escape_like, calendar_state, day_start, url_with
from routes.auth.access import _login_doctor_id, require_user, viewer
from routes.auth.credentials import _normalize_registration_email


router = APIRouter()


@router.get("/doctors")
def doctors_list(request: Request):
    user = viewer(request)
    selected_patient_email = ""
    if user and user["role"] == "registrar":
        candidate = request.query_params.get("patient_email", "").strip()
        if not contains_nul(candidate) and within_length(candidate, MAX_EMAIL_LENGTH):
            selected_patient_email = candidate
    filter_errors = []
    conn = db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT DISTINCT d.specialty
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE u.role = 'doctor' AND NOT u.blocked
        ORDER BY d.specialty
        """
    )
    specialties = [row[0] for row in cur.fetchall()]
    raw_specialty = request.query_params.get("specialty", "")
    selected_specialty = ""
    if raw_specialty:
        if raw_specialty in specialties:
            selected_specialty = raw_specialty
        else:
            filter_errors.append("invalid_filter")
    search, search_error = clean_search(request.query_params.get("q"))
    if search_error:
        filter_errors.append(search_error)
    cur.execute(
        """
        SELECT d.id, d.full_name, d.specialty, d.experience_years
        FROM doctors d
        JOIN users u ON u.id = d.user_id
        WHERE u.role = 'doctor' AND NOT u.blocked
          AND (%s = '' OR d.specialty = %s)
          AND (%s = '' OR d.full_name ILIKE %s ESCAPE '\\')
        ORDER BY d.id
        """,
        (
            selected_specialty,
            selected_specialty,
            search,
            f"%{escape_like(search)}%",
        ),
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    doctors = []
    for row in rows:
        slots_url = f"/doctors/{row[0]}/slots"
        if selected_patient_email:
            slots_url += f"?{urlencode({'patient_email': selected_patient_email})}"
        doctors.append(
            {
                "id": row[0],
                "full_name": row[1],
                "specialty": row[2],
                "experience_years": row[3],
                "slots_url": slots_url,
            }
        )
    return templates.TemplateResponse(
        request,
        "doctors.html",
        {
            "request": request,
            "doctors": doctors,
            "role": user["role"] if user else "guest",
            "selected_patient_email": selected_patient_email,
            "specialties": specialties,
            "selected_specialty": selected_specialty,
            "search": search,
            "filter_errors": filter_errors,
            "filtered": bool(selected_specialty or search),
        },
    )


def _slots_navigation(doctor_id, view, selected_day, extra):
    """Back/today/forward links for the slot list; keeps service, patient and filter."""
    step = timedelta(days=7 if view == "week" else 1)
    path = f"/doctors/{doctor_id}/slots"

    def link(day, link_view=view):
        return url_with(path, {**extra, "view": link_view, "day": day.isoformat()})

    return {
        "previous_url": link(selected_day - step),
        "today_url": link(date.today()),
        "next_url": link(selected_day + step),
        "day_view_url": link(selected_day, "day"),
        "week_view_url": link(selected_day, "week"),
    }


@router.get("/doctors/{doctor_id}/slots")
def doctor_slots(request: Request, doctor_id: str):
    user, denied = require_user(
        request, "patient", "registrar", "admin",
        login_doctor_id=_login_doctor_id([doctor_id]),
    )
    if denied:
        return denied
    role = user["role"]
    doctor_id = parse_strict_int(doctor_id, min_value=1)
    if doctor_id is None:
        return RedirectResponse("/doctors", status_code=303)
    selected_day, view, date_errors = calendar_state(request, default_view="week")
    window_days = 7 if view == "week" else 1
    window_start = day_start(selected_day)
    window_end = day_start(selected_day + timedelta(days=window_days))
    hide_taken = role == "registrar" and request.query_params.get("hide_taken") == "1"
    error = request.query_params.get("error")
    booked = request.query_params.get("booked")
    booking_confirmation = None
    cancelled = request.query_params.get("cancelled")
    cancel_error = request.query_params.get("cancel_error")
    conflict = None
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT svc.id, svc.name, svc.duration_minutes, svc.buffer_minutes
        FROM services svc
        JOIN doctor_services ds ON ds.service_id = svc.id
        WHERE svc.active AND ds.doctor_id = %s
        ORDER BY name, id
        """,
        (doctor_id,),
    )
    services = [
        {
            "id": row[0],
            "name": row[1],
            "duration_minutes": row[2],
            "buffer_minutes": row[3],
        }
        for row in cur.fetchall()
    ]
    raw_service_id = request.query_params.get("service_id")
    requested_service_id = (
        parse_strict_int(raw_service_id, min_value=1)
        if raw_service_id is not None
        else (services[0]["id"] if services else None)
    )
    selected_service = next(
        (item for item in services if item["id"] == requested_service_id),
        None,
    )
    service_error = raw_service_id is not None and selected_service is None
    cur.execute("SELECT id, full_name FROM doctors WHERE id=%s", (doctor_id,))
    doc = cur.fetchone()
    cur.execute("SELECT public.doctor_is_active(%s)", (doctor_id,))
    doctor_active = cur.fetchone()[0]
    selected_patient = None
    if role == "registrar":
        requested_patient_email = _normalize_registration_email(
            request.query_params.get("patient_email", "")
        )
        if requested_patient_email:
            cur.execute(
                """
                SELECT u.email, u.blocked, pp.full_name
                FROM users u
                LEFT JOIN patient_profiles pp ON pp.user_id = u.id
                WHERE lower(u.email) = %s AND u.role = 'patient'
                """,
                (requested_patient_email,),
            )
            patient_row = cur.fetchone()
            if patient_row:
                selected_patient = {
                    "email": patient_row[0],
                    "blocked": patient_row[1],
                    "full_name": patient_row[2],
                }
    if not doctor_active:
        cur.close()
        conn.close()
        return RedirectResponse("/doctors", status_code=303)
    conflict_candidates = []
    if error == "overlap" and role in ("patient", "registrar"):
        if role == "patient":
            conflict_patient_id = user["id"]
        elif selected_patient:
            cur.execute(
                "SELECT id FROM users WHERE email=%s AND role='patient'",
                (selected_patient["email"],),
            )
            found = cur.fetchone()
            conflict_patient_id = found[0] if found else None
        else:
            conflict_patient_id = None
        if conflict_patient_id is not None:
            cur.execute(
                """
                SELECT d.full_name, a.starts_at, a.ends_at
                FROM appointments a
                JOIN doctors d ON d.id = a.doctor_id
                WHERE a.patient_user_id=%s
                  AND a.status IN ('scheduled', 'completed')
                  AND a.ends_at > CURRENT_TIMESTAMP
                ORDER BY a.starts_at
                """,
                (conflict_patient_id,),
            )
            conflict_candidates = [
                {
                    "doctor_name": row[0],
                    "starts_at": row[1],
                    "ends_at": row[2],
                }
                for row in cur.fetchall()
            ]
    raw_confirmation_id = request.query_params.get("appointment_id")
    confirmation_id = (
        parse_strict_int(raw_confirmation_id, min_value=1)
        if raw_confirmation_id is not None
        else None
    )
    rescheduled = request.query_params.get("rescheduled")
    if (
        role == "registrar"
        and (booked == "1" or rescheduled == "1")
        and confirmation_id is not None
    ):
        cur.execute(
            """
            SELECT d.full_name, u.email, svc.name, s.duration_minutes,
                   s.buffer_minutes, a.starts_at, a.ends_at, pp.full_name
            FROM appointments a
            JOIN doctors d ON d.id = a.doctor_id
            JOIN users u ON u.id = a.patient_user_id
            LEFT JOIN patient_profiles pp ON pp.user_id = a.patient_user_id
            JOIN slots s ON s.id = a.slot_id
            JOIN services svc ON svc.id = s.service_id
            WHERE a.id = %s
              AND a.doctor_id = %s
              AND a.status = 'scheduled'
            """,
            (confirmation_id, doctor_id),
        )
        row = cur.fetchone()
        if row:
            booking_confirmation = {
                "doctor_name": row[0],
                "patient_email": row[1],
                "patient_name": row[7],
                "service_name": row[2],
                "duration_minutes": row[3],
                "buffer_minutes": row[4],
                "starts_at": row[5],
                "ends_at": row[6],
            }
    if selected_service is None:
        rows = []
    else:
        cur.execute(
            """
            SELECT s.id, s.starts_at,
                   s.starts_at + make_interval(mins => s.duration_minutes),
                   svc.name, s.duration_minutes, s.buffer_minutes,
                   public.scheduled_slot_is_taken(s.id) AS taken,
                   EXISTS (
                       SELECT 1
                       FROM appointments a
                       WHERE a.doctor_id = s.doctor_id
                         AND a.status IN ('scheduled', 'completed')
                         AND a.patient_user_id = %s
                         AND a.starts_at < s.starts_at
                               + make_interval(mins => s.duration_minutes)
                         AND a.ends_at > s.starts_at
                   ) AS mine,
                   (
                       SELECT a.id
                       FROM appointments a
                       WHERE a.doctor_id = s.doctor_id
                         AND a.status IN ('scheduled', 'completed')
                         AND a.starts_at < s.ends_at
                         AND a.reserved_ends_at > s.starts_at
                       ORDER BY a.starts_at
                       LIMIT 1
                   ) AS appointment_id,
                   (
                       EXISTS (
                           SELECT 1 FROM time_off t
                           WHERE t.doctor_id = s.doctor_id
                             AND s.starts_at::date BETWEEN t.starts_on AND t.ends_on
                       )
                       OR EXISTS (
                           SELECT 1 FROM holidays h WHERE h.day = s.starts_at::date
                       )
                   ) AS closed,
                   s.starts_at <= CURRENT_TIMESTAMP AS is_past
            FROM slots s
            JOIN services svc ON svc.id = s.service_id AND svc.active
            JOIN doctor_services ds
              ON ds.doctor_id = s.doctor_id AND ds.service_id = s.service_id
            WHERE s.doctor_id = %s
              AND s.service_id = %s
              AND s.starts_at >= %s
              AND s.starts_at < %s
            ORDER BY s.starts_at
            """,
            (user["id"], doctor_id, selected_service["id"], window_start, window_end),
        )
        rows = cur.fetchall()
        if role == "patient":
            rows = [row for row in rows if not row[9] and not row[10]]
        elif hide_taken:
            rows = [row for row in rows if not row[6]]
    cur.close()
    conn.close()
    if not doc:
        return RedirectResponse("/doctors", status_code=303)
    slots_by_day = {}
    for row in rows:
        slot = {
            "id": row[0],
            "starts_at": row[1],
            "ends_at": row[2],
            "service_name": row[3],
            "duration_minutes": row[4],
            "buffer_minutes": row[5],
            "taken": row[6],
            "mine": row[7],
            "appointment_id": row[8],
            "closed": row[9],
            "past": row[10],
        }
        slots_by_day.setdefault(row[1].date(), []).append(slot)
    days = [
        {
            "label": day.strftime("%A, %Y-%m-%d"),
            "slots": day_slots,
        }
        for day, day_slots in sorted(slots_by_day.items())
    ]
    if conflict_candidates:
        visible_slots = [
            slot
            for day_slots in slots_by_day.values()
            for slot in day_slots
        ]
        for candidate in conflict_candidates:
            if any(
                candidate["starts_at"] < slot["ends_at"]
                and candidate["ends_at"] > slot["starts_at"]
                for slot in visible_slots
            ):
                conflict = candidate
                break
        if conflict is None:
            conflict = conflict_candidates[0]
    return templates.TemplateResponse(
        request,
        "slots.html",
        {
            "request": request,
            "doctor": {"id": doc[0], "full_name": doc[1]},
            "days": days,
            "services": services,
            "selected_service": selected_service,
            "service_error": service_error,
            "error": error,
            "booked": booked,
            "rescheduled": rescheduled,
            "booking_confirmation": booking_confirmation,
            "cancelled": cancelled,
            "cancel_error": cancel_error,
            "conflict": conflict,
            "selected_patient": selected_patient,
            "role": role,
            "selected_day": selected_day,
            "view": view,
            "window_last_day": selected_day + timedelta(days=window_days - 1),
            "date_errors": date_errors,
            "hide_taken": hide_taken,
            "navigation": _slots_navigation(
                doctor_id,
                view,
                selected_day,
                {
                    "service_id": selected_service["id"] if selected_service else None,
                    "patient_email": (
                        selected_patient["email"]
                        if role == "registrar" and selected_patient
                        else None
                    ),
                    "hide_taken": "1" if hide_taken else None,
                },
            ),
        },
    )
