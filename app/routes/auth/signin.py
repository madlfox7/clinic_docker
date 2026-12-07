"""Home page, sign-in, registration and e-mail verification."""

import time
from typing import List

import psycopg2.errors
from psycopg2.errors import UniqueViolation
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_PASSWORD_LENGTH,
    clean_person_name,
    clean_phone,
    contains_nul,
    db_as_guest,
    db,
    db_as,
    load_session_user,
    log,
    pwd,
    templates,
    within_length,
)
from security.client_ip import client_ip
from mailer import send_email_verification, send_existing_account_notice
from routes.auth.credentials import (
    EDGE_SPACE_ERROR,
    has_edge_space,
    is_weak_password,
    _normalize_registration_email,
    RESET_TOKEN_PATTERN,
)
from routes.auth.access import _login_page, _login_doctor_id, viewer


router = APIRouter()


# One answer for every failed sign-in, so the form doesn't reveal who is registered.
LOGIN_FAILED = "Invalid email or password. If you have just registered, confirm your email first."


def _patient_landing_page(user_id: int, doctor_id: int | None) -> str:
    """Where a patient lands after login: the chosen doctor's slots if that doctor is active."""
    if doctor_id is None:
        return "/me"
    try:
        conn = db_as({"id": user_id, "role": "patient"})
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT public.doctor_is_active(%s)", (doctor_id,))
                active = bool(cur.fetchone()[0])
            conn.commit()
        finally:
            conn.close()
    except Exception:
        log.exception("could not check the doctor chosen before login")
        return "/me"
    if not active:
        return "/me"
    return f"/doctors/{doctor_id}/slots"


def _register_page(
    request: Request,
    error: str | None = None,
    status_code: int = 200,
    email: str = "",
    full_name: str = "",
    phone: str = "",
):
    return templates.TemplateResponse(
        request,
        "register.html",
        {
            "request": request,
            "role": "guest",
            "error": error,
            "email": email,
            "full_name": full_name,
            "phone": phone,
        },
        status_code=status_code,
    )


@router.get("/")
def home(request: Request):
    user = viewer(request)
    conn = db_as_guest()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT address, phone FROM clinic_settings WHERE id = 1")
            settings = cur.fetchone()
    finally:
        conn.close()
    if settings is None:
        raise RuntimeError("Clinic settings row is missing")
    return templates.TemplateResponse(
        request,
        "home.html",
        {
            "request": request,
            "role": user["role"] if user else "guest",
            "clinic_address": settings[0],
            "clinic_phone": settings[1],
        },
    )


@router.get("/login")
def login_form(request: Request):
    user, status = load_session_user(request)
    if status == "blocked":
        return _login_page(request, "Account is blocked", 403)
    if status == "ok":
        return _login_page(request, None, role=user["role"], email=user["email"])
    notice = None
    if request.query_params.get("verified") == "1":
        notice = "verified"
    elif request.query_params.get("resent") == "1":
        notice = "resent"
    elif request.query_params.get("mail") == "failed":
        notice = "mail_failed"
    return _login_page(
        request,
        None,
        registered=request.query_params.get("registered") == "1",
        password_reset=request.query_params.get("reset") == "1",
        doctor_id=_login_doctor_id(request.query_params.getlist("doctor")),
        expired=request.query_params.get("expired") == "1",
        notice=notice,
    )


@router.get("/register")
def register_form(request: Request):
    user, status = load_session_user(request)
    if status == "blocked":
        return _register_page(request, "Account is blocked", 403)
    if status == "ok":
        return RedirectResponse("/me", status_code=303)
    return _register_page(request)


@router.post("/register")
def register(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    full_name: str = Form(""),
    phone: str = Form(""),
):
    user, status = load_session_user(request)
    if status == "blocked":
        return _register_page(request, "Account is blocked", 403)
    if status == "ok":
        return RedirectResponse("/me", status_code=303)

    if contains_nul(email, password, confirm_password, full_name, phone):
        return _register_page(request, "NUL characters are not allowed.", 400)
    normalized_email = _normalize_registration_email(email)
    if normalized_email is None:
        return _register_page(request, "Enter a valid email address.", 400, email)
    clean_name = clean_person_name(full_name)
    if clean_name is None:
        return _register_page(
            request, "Enter your full name (2–100 characters).", 400, normalized_email,
            phone=phone if clean_phone(phone) else "",
        )
    cleaned_phone = clean_phone(phone)
    if cleaned_phone is None:
        return _register_page(
            request,
            "Enter a valid phone number (digits, spaces, + ( ) -, at least 5 digits).",
            400,
            normalized_email,
            clean_name,
        )
    keep = {"full_name": clean_name, "phone": cleaned_phone}
    if has_edge_space(password) or has_edge_space(confirm_password):
        return _register_page(request, EDGE_SPACE_ERROR, 400, normalized_email, **keep)
    if not within_length(password, MAX_PASSWORD_LENGTH) or len(password) < 8:
        return _register_page(
            request,
            "Password must be 8–72 bytes and at least 8 characters.",
            400,
            normalized_email,
            **keep,
        )
    if is_weak_password(password, normalized_email):
        return _register_page(
            request,
            "Choose a non-default password.",
            400,
            normalized_email,
            **keep,
        )
    if password != confirm_password:
        return _register_page(
            request,
            "Passwords do not match.",
            400,
            normalized_email,
            **keep,
        )

    # Rate limit before bcrypt, same for new and existing emails; DB error -> 503.
    try:
        conn = db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.note_registration_attempt(%s, %s)",
                    (normalized_email, client_ip(request)),
                )
                limited = cur.fetchone()[0]
            conn.commit()
        finally:
            conn.close()
    except psycopg2.Error:
        log.exception("registration rate limit check failed")
        response = _register_page(
            request, "Registration is temporarily unavailable. Try again later.", 503
        )
        response.headers["Retry-After"] = "60"
        return response
    if limited:
        response = _register_page(
            request, "Too many registration attempts. Try again later.", 429
        )
        response.headers["Retry-After"] = "900"
        return response

    token = None
    conn = db_as_guest()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT status, verification_token
                FROM public.register_patient(%s, %s, %s, %s)
                """,
                (normalized_email, pwd.hash(password), clean_name, cleaned_phone),
            )
            outcome, token = cur.fetchone()
        conn.commit()
    except UniqueViolation:
        conn.rollback()
        outcome = "exists"
    finally:
        conn.close()
    if outcome not in ("created", "exists") or (outcome == "created" and not token):
        return _register_page(
            request, "Check the registration details.", 400, normalized_email, **keep
        )
    # Same answer for new and existing emails; an existing owner gets a notice instead of a link.
    try:
        if outcome == "created":
            send_email_verification(normalized_email, clean_name, token)
        else:
            send_existing_account_notice(normalized_email)
    except Exception as exc:
        # One line, no traceback: it would reveal the branch and the address.
        log.warning("could not send registration email (%s)", type(exc).__name__)
        return RedirectResponse("/login?registered=1&mail=failed", status_code=303)
    return RedirectResponse("/login?registered=1", status_code=303)


@router.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    doctor: List[str] = Form(default=[]),
):
    user, status = load_session_user(request)
    if status == "blocked":
        return _login_page(request, "Account is blocked", 403)
    if status == "ok":
        return _login_page(request, None, role=user["role"], email=user["email"])
    doctor_id = _login_doctor_id(doctor)
    if contains_nul(email, password):
        return _login_page(request, "NUL characters are not allowed.", 400, doctor_id=doctor_id)
    normalized_email = _normalize_registration_email(email)
    if (
        normalized_email is None
        or not within_length(password, MAX_PASSWORD_LENGTH)
    ):
        return _login_page(request, LOGIN_FAILED, 401, doctor_id=doctor_id)
    client_source = client_ip(request)
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, email, role, blocked, auth_version, rate_limited
                FROM public.authenticate_user(%s, %s, %s)
                """,
                (normalized_email, password, client_source),
            )
            row = cur.fetchone()
        conn.commit()
    finally:
        conn.close()
    if not row:
        return _login_page(request, LOGIN_FAILED, 401, doctor_id=doctor_id)
    if row[5]:
        response = _login_page(
            request,
            "Too many login attempts. Try again in 15 minutes.",
            429,
            doctor_id=doctor_id,
        )
        response.headers["Retry-After"] = "900"
        return response
    request.session.clear()
    signed_in_at = int(time.time())
    request.session["user_id"] = row[0]
    request.session["auth_version"] = row[4]
    request.session["iat"] = signed_in_at
    request.session["seen"] = signed_in_at
    target = "/me"
    if row[2] == "patient":
        target = _patient_landing_page(row[0], doctor_id)
    return RedirectResponse(target, status_code=303)


def _verify_email_page(request: Request, token: str, error: bool, status_code: int = 200):
    # The page never shows the email of the account behind the token.
    return templates.TemplateResponse(
        request,
        "verify_email.html",
        {"request": request, "role": "guest", "token": token, "error": error},
        status_code=status_code,
    )


def _verification_token_is_open(token: str) -> bool:
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT public.email_verification_token_status(%s)", (token,))
            return cur.fetchone()[0] == "valid"
    finally:
        conn.close()


@router.get("/verify-email")
def verify_email_form(request: Request, token: str = ""):
    # GET only shows a button: a mail client preview must not burn the token.
    if not RESET_TOKEN_PATTERN.fullmatch(token) or not _verification_token_is_open(token):
        return _verify_email_page(request, "", True, 400)
    return _verify_email_page(request, token, False)


@router.post("/verify-email")
def verify_email(request: Request, token: str = Form("")):
    if contains_nul(token) or not RESET_TOKEN_PATTERN.fullmatch(token):
        return _verify_email_page(request, "", True, 400)
    conn = db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT public.confirm_email_verification(%s)", (token,))
            status = cur.fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    if status != "verified":
        return _verify_email_page(request, "", True, 400)
    return RedirectResponse("/login?verified=1", status_code=303)


@router.post("/resend-verification")
def resend_verification(request: Request, email: str = Form("")):
    """Always the same answer: unknown, confirmed, blocked, rate-limited and
    SMTP failure all end at /login?resent=1. SMTP errors go only to the log."""
    user, status = load_session_user(request)
    if status == "ok":
        return RedirectResponse("/me", status_code=303)
    if status == "blocked":
        return _login_page(request, "Account is blocked", 403)
    if contains_nul(email) or any(char in email for char in "\r\n"):
        return _login_page(request, "Enter a valid email address.", 400)
    normalized_email = _normalize_registration_email(email)
    if normalized_email is None:
        return _login_page(request, "Enter a valid email address.", 400)
    row = None
    try:
        conn = db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT verification_token, recipient, recipient_name, rate_limited
                    FROM public.request_email_verification(%s, %s)
                    """,
                    (normalized_email, client_ip(request)),
                )
                row = cur.fetchone()
            conn.commit()
        finally:
            conn.close()
    except Exception:
        log.exception("could not issue an email confirmation link")
    if row and row[0]:
        try:
            send_email_verification(row[1], row[2], row[0])
        except Exception:
            log.exception("could not send email confirmation")
    return RedirectResponse("/login?resent=1", status_code=303)
