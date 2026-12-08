"""Admin user list: staff accounts, password reset links."""

from urllib.parse import urlencode

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_PASSWORD_LENGTH,
    contains_nul,
    db,
    db_as,
    parse_strict_int,
    record_audit_event,
    templates,
    within_length,
)
from mailer import smtp_ready
from routes.auth.credentials import _normalize_registration_email
from routes.auth.password_reset import deliver_password_reset
from routes.auth.access import require_user


router = APIRouter()


def _discard_invite(token: str) -> None:
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.discard_undelivered_invite(%s)",
                (token,),
            )
        conn.commit()
    finally:
        conn.close()


@router.get("/admin/users")
def admin_users(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT p.id, p.email, p.blocked, pp.full_name,
               (
                   SELECT count(*)
                   FROM appointments a
                   JOIN slots s ON s.id = a.slot_id
                   WHERE a.patient_user_id = p.id
                     AND a.status = 'scheduled'
                     AND s.starts_at > CURRENT_TIMESTAMP
               ) AS future_scheduled
        FROM users p
        LEFT JOIN patient_profiles pp ON pp.user_id = p.id
        WHERE p.role='patient'
        ORDER BY p.email
        """
    )
    users = [
        {
            "id": row[0],
            "email": row[1],
            "blocked": row[2],
            "full_name": row[3],
            "future_scheduled": row[4],
        }
        for row in cur.fetchall()
    ]
    cur.execute(
        """
        SELECT id, email, role, blocked
        FROM users
        WHERE role IN ('admin', 'registrar')
        ORDER BY role, email
        """
    )
    staff_users = [
        {"id": row[0], "email": row[1], "role": row[2], "blocked": row[3]}
        for row in cur.fetchall()
    ]
    cur.close()
    conn.close()
    return templates.TemplateResponse(
        request,
        "admin_users.html",
        {
            "request": request,
            "users": users,
            "staff_users": staff_users,
            "role": "admin",
            "current_admin_id": admin_user["id"],
            "future_cancelled": request.query_params.get("future_cancelled"),
            "error": request.query_params.get("error"),
            "staff_email": request.query_params.get("email", ""),
            "staff_role": request.query_params.get("role", ""),
            "created": request.query_params.get("created"),
            "password_reset": request.query_params.get("password_reset"),
            "password_link": request.query_params.get("password_link"),
        },
    )


@router.post("/admin/users")
def create_staff_user(
    request: Request,
    email: str = Form(...),
    role: str = Form(...),
    current_password: str = Form(""),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    normalized_email = _normalize_registration_email(email)
    role = role.strip().lower()
    def staff_error(code):
        params = {"error": code, "role": role}
        if normalized_email:
            params["email"] = normalized_email
        return RedirectResponse(
            "/admin/users?" + urlencode(params), status_code=303
        )

    if contains_nul(email, role, current_password):
        return staff_error("invalid_email")
    if normalized_email is None:
        return RedirectResponse("/admin/users?error=invalid_email", status_code=303)
    if role not in ("registrar", "admin"):
        return RedirectResponse("/admin/users?error=invalid_role", status_code=303)
    if role == "admin" and (
        current_password == ""
        or not within_length(current_password, MAX_PASSWORD_LENGTH)
    ):
        return staff_error("password_required")
    if not smtp_ready():
        return staff_error("password_link_failed")

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT status, invited_user_id, recipient, reset_token
                    FROM public.admin_invite_staff(%s, %s, %s)
                    """,
                    (
                        normalized_email,
                        role,
                        current_password if role == "admin" else None,
                    ),
                )
                row = cur.fetchone()
    except psycopg2.errors.UniqueViolation:
        return staff_error("email_exists")
    finally:
        conn.close()
    status, _user_id, recipient, token = row if row else ("invalid", None, None, None)
    if status != "issued" or not recipient or not token:
        error = {
            "rate_limited": "password_link_rate_limited",
            "password_required": "password_required",
            "password_denied": "password_denied",
        }.get(status, "invalid_email")
        return staff_error(error)
    if not deliver_password_reset(recipient, token, invite_role=role):
        _discard_invite(token)
        return staff_error("password_link_failed")
    return RedirectResponse("/admin/users?created=1", status_code=303)


def _admin_page(next_page: str) -> str:
    return "/admin/doctors" if next_page == "doctors" else "/admin/users"


@router.post("/admin/users/{user_id}/password")
def reset_user_password(request: Request, user_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    return RedirectResponse(
        "/admin/users?error=password_reset_not_allowed", status_code=303
    )


@router.post("/admin/users/{user_id}/reset-link")
def send_user_password_reset_link(
    request: Request,
    user_id: str,
    next_page: str = Form("users"),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    page = _admin_page(next_page)
    parsed_user_id = parse_strict_int(user_id, min_value=1)
    if parsed_user_id is None:
        return RedirectResponse(f"{page}?error=user_not_found", status_code=303)
    if not smtp_ready():
        return RedirectResponse(f"{page}?error=password_link_failed", status_code=303)

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT status, recipient, reset_token, target_role
                    FROM public.admin_request_password_reset(%s)
                    """,
                    (parsed_user_id,),
                )
                row = cur.fetchone()
    finally:
        conn.close()
    status, recipient, token, target_role = row if row else (
        "not_allowed",
        None,
        None,
        None,
    )
    if status == "self":
        return RedirectResponse(f"{page}?error=password_link_self", status_code=303)
    if status == "last_admin":
        return RedirectResponse(f"{page}?error=last_admin", status_code=303)
    if status == "rate_limited":
        return RedirectResponse(
            f"{page}?error=password_link_rate_limited", status_code=303
        )
    if status != "issued" or not recipient or not token:
        return RedirectResponse(
            f"{page}?error=password_link_not_allowed", status_code=303
        )
    if not deliver_password_reset(recipient, token):
        return RedirectResponse(f"{page}?error=password_link_failed", status_code=303)

    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                record_audit_event(
                    cur, "user.password_link", target_role or "user", parsed_user_id
                )
    finally:
        conn.close()
    return RedirectResponse(f"{page}?password_link=1", status_code=303)
