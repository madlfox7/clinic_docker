"""Registrar: patient list, search, profile and the start of a booking for a patient."""

from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_EMAIL_LENGTH,
    contains_nul,
    has_control_char,
    db_as,
    parse_strict_int,
    templates,
    within_length,
)
from routes.auth.credentials import normalize_email_query
from routes.auth.access import require_user
from routes.auth.profile import update_patient_profile


router = APIRouter()


def normalize_patient_query(value: str) -> str | None:
    """Directory search by email or name: strip, lowercase, collapse spaces.

    Control characters and anything over 254 bytes are rejected.
    """
    if not isinstance(value, str) or contains_nul(value) or has_control_char(value):
        return None
    normalized = " ".join(value.split()).lower()
    if not within_length(normalized, MAX_EMAIL_LENGTH):
        return None
    return normalized


@router.get("/registrar/patients")
def registrar_patients(request: Request):
    user, denied = require_user(request, "registrar")
    if denied:
        return denied
    raw_query = request.query_params.get("q", "")
    query = normalize_patient_query(raw_query)
    if query is None:
        return templates.TemplateResponse(
            request,
            "registrar_patients.html",
            {
                "request": request,
                "role": user["role"],
                "patients": [],
                "query": "",
                "error": "query_invalid",
            },
        )
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT u.id, u.email, u.blocked, count(s.id) AS future_count,
               pp.full_name, pp.phone
        FROM users u
        LEFT JOIN patient_profiles pp ON pp.user_id = u.id
        LEFT JOIN appointments a
          ON a.patient_user_id = u.id AND a.status = 'scheduled'
        LEFT JOIN slots s
          ON s.id = a.slot_id AND s.starts_at > CURRENT_TIMESTAMP
        WHERE u.role = 'patient'
          AND (%s = '' OR u.email ILIKE %s OR pp.full_name ILIKE %s)
        GROUP BY u.id, u.email, u.blocked, pp.full_name, pp.phone
        ORDER BY u.email
        LIMIT 100
        """,
        (query, f"%{query}%", f"%{query}%"),
    )
    patients = [
        {
            "id": row[0],
            "email": row[1],
            "blocked": row[2],
            "future_count": row[3],
            "full_name": row[4],
            "phone": row[5],
            "profile_url": f"/registrar/patients/{row[0]}/profile",
            "book_url": (
                f"/registrar/patients/{row[0]}/book"
                if not row[2]
                else None
            ),
        }
        for row in cur.fetchall()
    ]
    cur.close()
    conn.close()
    return templates.TemplateResponse(
        request,
        "registrar_patients.html",
        {
            "request": request,
            "role": user["role"],
            "patients": patients,
            "query": query,
            "error": request.query_params.get("error"),
        },
    )


def _registrar_profile_page(request, user, patient_id: int, error=None, saved=False, status_code=200):
    conn = db_as(user)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id, u.email, u.blocked, pp.full_name, pp.phone
                FROM users u
                JOIN patient_profiles pp ON pp.user_id = u.id
                WHERE u.id = %s AND u.role = 'patient'
                """,
                (patient_id,),
            )
            row = cur.fetchone()
    finally:
        conn.close()
    if row is None:
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    return templates.TemplateResponse(
        request,
        "registrar_patient_profile.html",
        {
            "request": request,
            "role": user["role"],
            "patient": {
                "id": row[0],
                "email": row[1],
                "blocked": row[2],
                "full_name": row[3],
                "phone": row[4],
            },
            "error": error,
            "saved": saved,
        },
        status_code=status_code,
    )


@router.get("/registrar/patients/{patient_id}/profile")
def registrar_patient_profile(request: Request, patient_id: str):
    user, denied = require_user(request, "registrar")
    if denied:
        return denied
    patient_id = parse_strict_int(patient_id, min_value=1)
    if patient_id is None:
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    return _registrar_profile_page(
        request, user, patient_id, saved=request.query_params.get("saved") == "1"
    )


@router.post("/registrar/patients/{patient_id}/profile")
def registrar_update_patient_profile(
    request: Request,
    patient_id: str,
    full_name: str = Form(""),
    phone: str = Form(""),
):
    user, denied = require_user(request, "registrar")
    if denied:
        return denied
    patient_id = parse_strict_int(patient_id, min_value=1)
    if patient_id is None:
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    conn = db_as(user)
    try:
        with conn.cursor() as cur:
            result = update_patient_profile(cur, patient_id, full_name, phone)
            if result != "saved":
                conn.rollback()
        if result == "saved":
            conn.commit()
    finally:
        conn.close()
    if result == "unavailable":
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    if result != "saved":
        return _registrar_profile_page(request, user, patient_id, error=result, status_code=400)
    return RedirectResponse(f"/registrar/patients/{patient_id}/profile?saved=1", status_code=303)


@router.get("/registrar/patients/search")
def registrar_patient_search(request: Request):
    user, denied = require_user(request, "registrar")
    if denied:
        return denied
    query = normalize_email_query(request.query_params.get("q", ""))
    if query is None:
        raise HTTPException(status_code=400, detail="Invalid search query.")
    if len(query) < 2:
        return []
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT email, blocked
        FROM users
        WHERE role = 'patient' AND email ILIKE %s
        ORDER BY email
        LIMIT 15
        """,
        (f"%{query}%",),
    )
    results = [
        {"email": row[0], "blocked": row[1]}
        for row in cur.fetchall()
    ]
    cur.close()
    conn.close()
    return results


@router.get("/registrar/patients/{patient_id}/book")
def registrar_start_booking(request: Request, patient_id: str):
    user, denied = require_user(request, "registrar")
    if denied:
        return denied
    patient_id = parse_strict_int(patient_id, min_value=1)
    if patient_id is None:
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    conn = db_as(user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT email, blocked
        FROM users
        WHERE id = %s AND role = 'patient'
        """,
        (patient_id,),
    )
    patient = cur.fetchone()
    cur.close()
    conn.close()
    if patient is None:
        return RedirectResponse("/registrar/patients?error=patient_not_found", status_code=303)
    if patient[1]:
        return RedirectResponse("/registrar/patients?error=patient_blocked", status_code=303)
    return RedirectResponse(
        f"/doctors?{urlencode({'patient_email': patient[0]})}",
        status_code=303,
    )
