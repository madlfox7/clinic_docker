"""Forgotten password: reset link and the new password form."""

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_PASSWORD_LENGTH,
    contains_nul,
    db,
    load_session_user,
    log,
    pwd,
    templates,
    within_length,
)
from security.client_ip import client_ip
from mailer import send_password_reset, send_staff_invite, smtp_ready
from routes.auth.credentials import (
    SAME_PASSWORD_ERROR,
    EDGE_SPACE_ERROR,
    has_edge_space,
    is_weak_password,
    _normalize_registration_email,
    RESET_TOKEN_PATTERN,
    _notify_password_changed,
)
from routes.auth.access import _login_page


router = APIRouter()


def _forgot_password_page(
    request: Request,
    error: str | None = None,
    status_code: int = 200,
    sent: bool = False,
):
    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {
            "request": request,
            "role": "guest",
            "error": error,
            "sent": sent,
        },
        status_code=status_code,
    )


def deliver_password_reset(
    email: str, token: str, invite_role: str | None = None
) -> bool:
    try:
        if invite_role:
            send_staff_invite(email, token, invite_role)
        else:
            send_password_reset(email, token)
        return True
    except Exception:
        log.exception("could not send password reset email")
        try:
            _revoke_reset_token(token)
        except Exception:
            log.exception("could not revoke undelivered password reset token")
        return False


def _revoke_reset_token(token: str) -> None:
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.revoke_patient_password_reset(%s)",
                (token,),
            )
        conn.commit()
    finally:
        conn.close()


def _reset_password_page(
    request: Request,
    token: str,
    error: str | None = None,
    status_code: int = 200,
):
    return templates.TemplateResponse(
        request,
        "reset_password.html",
        {
            "request": request,
            "role": "guest",
            "token": token,
            "error": error,
        },
        status_code=status_code,
    )


@router.get("/forgot-password")
def forgot_password_form(request: Request):
    user, status = load_session_user(request)
    if status == "ok":
        return RedirectResponse("/me", status_code=303)
    if status == "blocked":
        return _login_page(request, "Account is blocked", 403)
    return _forgot_password_page(
        request,
        sent=request.query_params.get("sent") == "1",
    )


@router.post("/forgot-password")
def forgot_password(request: Request, email: str = Form(...)):
    user, status = load_session_user(request)
    if status == "ok":
        return RedirectResponse("/me", status_code=303)
    if status == "blocked":
        return _login_page(request, "Account is blocked", 403)
    if contains_nul(email) or any(char in email for char in "\r\n"):
        return _forgot_password_page(request, "NUL characters are not allowed.", 400)
    normalized_email = _normalize_registration_email(email)
    if normalized_email is None:
        return _forgot_password_page(request, "Enter a valid email address.", 400)
    if not smtp_ready():
        return _forgot_password_page(
            request,
            "The reset email could not be sent. Try again later.",
            503,
        )
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT reset_token, rate_limited, outcome
                FROM public.request_password_reset(%s, %s, FALSE)
                """,
                (normalized_email, client_ip(request)),
            )
            row = cur.fetchone()
        conn.commit()
    finally:
        conn.close()
    if row and row[1]:
        response = _forgot_password_page(
            request,
            "Too many password reset attempts. Try again later.",
            429,
        )
        response.headers["Retry-After"] = "900"
        return response
    token = row[0] if row else None
    if token and not deliver_password_reset(normalized_email, token):
        return _forgot_password_page(
            request,
            "The reset email could not be sent. Try again later.",
            503,
        )
    return RedirectResponse("/forgot-password?sent=1", status_code=303)


def _reset_account_email(token: str) -> str | None:
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.password_reset_account_email(%s)",
                (token,),
            )
            return cur.fetchone()[0]
    finally:
        conn.close()


def _reset_token_is_open(token: str) -> bool:
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.password_reset_token_status(%s)",
                (token,),
            )
            status = cur.fetchone()[0]
        return status == "valid"
    finally:
        conn.close()


@router.get("/reset-password")
def reset_password_form(request: Request, token: str = ""):
    if not RESET_TOKEN_PATTERN.fullmatch(token) or not _reset_token_is_open(token):
        return _reset_password_page(
            request, "", "This reset link is invalid or has expired.", 400
        )
    return _reset_password_page(request, token)


@router.post("/reset-password")
def reset_password(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    if contains_nul(token, new_password, confirm_password):
        return _reset_password_page(request, "", "NUL characters are not allowed.", 400)
    if not RESET_TOKEN_PATTERN.fullmatch(token):
        return _reset_password_page(
            request, "", "This reset link is invalid or has expired.", 400
        )
    if new_password != confirm_password:
        return _reset_password_page(request, token, "Passwords do not match.", 400)
    if has_edge_space(new_password):
        return _reset_password_page(request, token, EDGE_SPACE_ERROR, 400)
    account_email = _reset_account_email(token)
    if (
        not within_length(new_password, MAX_PASSWORD_LENGTH)
        or len(new_password) < 8
        or is_weak_password(new_password, account_email)
    ):
        return _reset_password_page(
            request, token, "Choose a non-default password.", 400
        )
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT result, resulting_auth_version
                FROM public.consume_password_reset(%s, %s, %s)
                """,
                (token, new_password, pwd.hash(new_password)),
            )
            row = cur.fetchone()
        conn.commit()
    finally:
        conn.close()
    if row and row[0] == "weak":
        return _reset_password_page(
            request, token, "Choose a non-default password.", 400
        )
    if row and row[0] == "edge_space":
        return _reset_password_page(request, token, EDGE_SPACE_ERROR, 400)
    if row and row[0] == "same":
        return _reset_password_page(request, token, SAME_PASSWORD_ERROR, 400)
    if row is None or row[0] != "changed":
        return _reset_password_page(
            request, "", "This reset link is invalid or has expired.", 400
        )
    request.session.clear()
    if account_email:
        _notify_password_changed(account_email)
    return RedirectResponse("/login?reset=1", status_code=303)
