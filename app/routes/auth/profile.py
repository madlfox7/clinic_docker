"""The user's own account: profile, notifications, e-mail, password, sign-out."""

import psycopg2.errors
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_PASSWORD_LENGTH,
    clean_person_name,
    clean_phone,
    contains_nul,
    db,
    db_as,
    log,
    patient_profile_needs_update,
    pwd,
    record_audit_event,
    templates,
    within_length,
)
from public_url import public_base_url
from mailer import send_account_message, smtp_ready
from routes.auth.credentials import (
    has_edge_space,
    is_weak_password,
    _normalize_registration_email,
    RESET_TOKEN_PATTERN,
    _notify_password_changed,
)
from routes.auth.access import viewer, require_user


router = APIRouter()


@router.get("/me")
def me(request: Request):
    user, denied = require_user(request)
    if denied:
        return denied
    upcoming_visits = []
    profile = None
    if user["role"] == "patient":
        conn = db_as(user)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT full_name, phone FROM patient_profiles WHERE user_id = %s",
                    (user["id"],),
                )
                row = cur.fetchone()
                profile = {
                    "full_name": row[0] if row else "",
                    "phone": row[1] if row else "",
                    "needs_update": patient_profile_needs_update(
                        user["id"], row[0] if row else None, row[1] if row else None
                    ),
                }
                cur.execute(
                    """
                    SELECT a.id, d.full_name, svc.name, a.starts_at, a.ends_at
                    FROM appointments a
                    JOIN slots s ON s.id = a.slot_id
                    JOIN doctors d ON d.id = a.doctor_id
                    JOIN services svc ON svc.id = s.service_id
                    WHERE a.patient_user_id = %s
                      AND a.status = 'scheduled'
                      AND a.starts_at > CURRENT_TIMESTAMP
                    ORDER BY a.starts_at
                    LIMIT 3
                    """,
                    (user["id"],),
                )
                upcoming_visits = [
                    {
                        "id": row[0],
                        "doctor_name": row[1],
                        "service_name": row[2],
                        "starts_at": row[3],
                        "ends_at": row[4],
                    }
                    for row in cur.fetchall()
                ]
        finally:
            conn.close()
    email_notifications = True
    conn = db_as(user)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT public.own_email_notifications()")
            row = cur.fetchone()
            email_notifications = bool(row and row[0])
    finally:
        conn.close()
    return templates.TemplateResponse(
        request,
        "me.html",
        {
            "request": request,
            "email": user["email"],
            "role": user["role"],
            "upcoming_visits": upcoming_visits,
            "profile": profile,
            "profile_saved": request.query_params.get("profile_saved"),
            "profile_error": request.query_params.get("profile_error"),
            "email_notifications": email_notifications,
            "notifications_saved": request.query_params.get("notifications_saved"),
            "notifications_error": request.query_params.get("notifications_error"),
            "password_changed": request.query_params.get("password_changed"),
            "password_error": request.query_params.get("password_error"),
            "email_change": request.query_params.get("email_change"),
            "email_error": request.query_params.get("email_error"),
        },
    )


def update_patient_profile(cur, patient_id: int, full_name, phone) -> str:
    """Validate and store a patient's name and phone under the caller's role.

    Returns "saved", "name", "phone" or "unavailable". The journal entry carries
    only ids, never the name or the phone.
    """
    clean_name = clean_person_name(full_name)
    if clean_name is None:
        return "name"
    cleaned_phone = clean_phone(phone)
    if cleaned_phone is None:
        return "phone"
    try:
        cur.execute(
            "UPDATE patient_profiles SET full_name = %s, phone = %s WHERE user_id = %s",
            (clean_name, cleaned_phone, patient_id),
        )
    except psycopg2.errors.CheckViolation:
        return "invalid"
    if cur.rowcount != 1:
        return "unavailable"
    record_audit_event(cur, "patient.profile.update", "patient", patient_id)
    return "saved"


@router.post("/me/profile")
def update_own_profile(
    request: Request,
    full_name: str = Form(""),
    phone: str = Form(""),
):
    user, denied = require_user(request, "patient")
    if denied:
        return denied
    conn = db_as(user)
    try:
        with conn.cursor() as cur:
            result = update_patient_profile(cur, user["id"], full_name, phone)
            if result != "saved":
                conn.rollback()
                return RedirectResponse(f"/me?profile_error={result}", status_code=303)
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/me?profile_saved=1", status_code=303)


@router.post("/me/notifications")
def update_email_notifications(
    request: Request,
    email_notifications: str = Form(None),
):
    user, denied = require_user(request)
    if denied:
        return denied
    enabled = email_notifications == "1"
    conn = db_as(user)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.set_own_email_notifications(%s)",
                (enabled,),
            )
            row = cur.fetchone()
            if not row or row[0] is None:
                conn.rollback()
                return RedirectResponse("/me?notifications_error=1", status_code=303)
            record_audit_event(cur, "user.email_notifications", "user", user["id"])
        conn.commit()
    finally:
        conn.close()
    return RedirectResponse("/me?notifications_saved=1", status_code=303)


def _send_email_change(old_email: str, new_email: str, old_token: str, new_token: str) -> None:
    base_url = public_base_url()
    send_account_message(
        old_email,
        "Confirm your clinic email change",
        "Confirm that you want to change this account's email.\n"
        "The link expires in 15 minutes and works once.\n\n"
        f"{base_url}/confirm-email?token={old_token}\n\n"
        "If you did not request this, you can ignore this message.\n",
    )
    if not new_token:
        return  # address already in use: no mail to its owner
    send_account_message(
        new_email,
        "Confirm your new clinic email",
        "Confirm this address for an existing clinic account.\n"
        "The link expires in 15 minutes and works once.\n\n"
        f"{base_url}/confirm-email?token={new_token}\n\n"
        "If you did not request this, you can ignore this message.\n",
    )


@router.post("/me/email")
def change_own_email(request: Request, new_email: str = Form(...)):
    user, denied = require_user(request)
    if denied:
        return denied
    if contains_nul(new_email) or any(char in new_email for char in "\r\n"):
        return RedirectResponse("/me?email_error=invalid", status_code=303)
    normalized = _normalize_registration_email(new_email)
    if normalized is None:
        return RedirectResponse("/me?email_error=invalid", status_code=303)
    if not smtp_ready():
        return RedirectResponse("/me?email_error=failed", status_code=303)
    conn = db_as(user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT status, old_email, new_email, old_token, new_token
                    FROM public.request_email_change(%s)
                    """,
                    (normalized,),
                )
                row = cur.fetchone()
    finally:
        conn.close()
    status = row[0] if row else "invalid"
    if status == "rate_limited":
        return RedirectResponse("/me?email_error=rate_limited", status_code=303)
    if status != "issued":
        return RedirectResponse(f"/me?email_error={status}", status_code=303)
    try:
        _send_email_change(row[1], row[2], row[3], row[4])
    except Exception:
        log.exception("could not send email-change confirmation")
        revoke = db()
        try:
            with revoke.cursor() as cur:
                cur.execute(
                    "SELECT public.revoke_email_change(%s, %s)",
                    (row[3], row[4]),
                )
            revoke.commit()
        finally:
            revoke.close()
        return RedirectResponse("/me?email_error=failed", status_code=303)
    return RedirectResponse("/me?email_change=sent", status_code=303)


@router.get("/confirm-email")
def confirm_email_form(request: Request, token: str = ""):
    if not RESET_TOKEN_PATTERN.fullmatch(token):
        return templates.TemplateResponse(
            request,
            "confirm_email.html",
            {"request": request, "role": "guest", "token": "", "error": "invalid"},
            status_code=400,
        )
    return templates.TemplateResponse(
        request,
        "confirm_email.html",
        {"request": request, "role": "guest", "token": token, "error": None},
    )


@router.post("/confirm-email")
def confirm_email(request: Request, token: str = Form(...)):
    if contains_nul(token) or not RESET_TOKEN_PATTERN.fullmatch(token):
        return templates.TemplateResponse(
            request,
            "confirm_email.html",
            {"request": request, "role": "guest", "token": "", "error": "invalid"},
            status_code=400,
        )
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT public.confirm_email_change(%s)", (token,))
            status = cur.fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    if status == "changed":
        request.session.clear()
        return RedirectResponse("/login?email_changed=1", status_code=303)
    if status in ("confirmed_old", "confirmed_new"):
        return templates.TemplateResponse(
            request,
            "confirm_email.html",
            {"request": request, "role": "guest", "token": "", "error": status},
        )
    return templates.TemplateResponse(
        request,
        "confirm_email.html",
        {"request": request, "role": "guest", "token": "", "error": "invalid"},
        status_code=400,
    )


@router.post("/me/password")
def change_own_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    user, denied = require_user(request)
    if denied:
        return denied
    if contains_nul(current_password, new_password, confirm_password):
        return RedirectResponse("/me?password_error=invalid", status_code=303)
    if has_edge_space(new_password) or has_edge_space(confirm_password):
        return RedirectResponse("/me?password_error=edge_space", status_code=303)
    if (
        not within_length(new_password, MAX_PASSWORD_LENGTH)
        or len(new_password) < 8
        or is_weak_password(new_password, user["email"])
    ):
        return RedirectResponse("/me?password_error=invalid", status_code=303)
    if new_password != confirm_password:
        return RedirectResponse("/me?password_error=mismatch", status_code=303)
    if not within_length(current_password, MAX_PASSWORD_LENGTH):
        return RedirectResponse("/me?password_error=current", status_code=303)

    conn = db_as(user)
    new_auth_version = None
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT result, resulting_auth_version
                    FROM public.change_own_patient_password(%s, %s, %s)
                    """,
                    (current_password, new_password, pwd.hash(new_password)),
                )
                row = cur.fetchone()
                if row is None or row[0] is None:
                    return RedirectResponse(
                        "/me?password_error=unavailable", status_code=303
                    )
                result, new_auth_version = row
                if result != "changed":
                    return RedirectResponse(
                        f"/me?password_error={result}", status_code=303
                    )
                record_audit_event(
                    cur, "user.password_change", user["role"], user["id"]
                )
    finally:
        conn.close()
    request.session["auth_version"] = new_auth_version
    _notify_password_changed(user["email"])
    return RedirectResponse("/me?password_changed=1", status_code=303)


# POST only: the global CSRF check runs first, so a cross-site request or a
# missing/wrong token cannot end the session. GET /logout answers 405.
@router.post("/logout")
def logout(request: Request):
    user = viewer(request)
    if user:
        conn = db_as(user)
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT public.revoke_own_sessions()")
        finally:
            conn.close()
    request.session.clear()
    return RedirectResponse("/", status_code=303)
