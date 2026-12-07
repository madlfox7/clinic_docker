"""Who is signed in: viewer(), require_user() (role check from the database), login page."""

from fastapi import Request
from fastapi.responses import RedirectResponse

from db import PG_INT_MAX, load_session_user, templates


def _login_page(
    request: Request,
    error: str | None,
    status_code: int = 200,
    role: str = "guest",
    email=None,
    registered: bool = False,
    password_reset: bool = False,
    doctor_id: int | None = None,
    expired: bool = False,
    notice: str | None = None,
):
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "request": request,
            "error": error,
            "expired": expired,
            "role": role,
            "email": email,
            "registered": registered,
            "password_reset": password_reset,
            "notice": notice,
            # Only a validated integer ever reaches the form, never the raw value.
            "doctor_id": doctor_id,
        },
        status_code=status_code,
    )


LOGIN_DOCTOR_MAX_DIGITS = 9


def _login_doctor_id(values) -> int | None:
    """Doctor id from the guest "Book" button (?doctor=<id>), or None.

    Exactly one value of 1-9 ASCII digits, positive and inside int4. Anything else,
    including duplicates, is ignored. There is no free-form return URL.
    """
    if len(values) != 1:
        return None
    raw = values[0]
    if (
        not isinstance(raw, str)
        or not 1 <= len(raw) <= LOGIN_DOCTOR_MAX_DIGITS
        or not (raw.isascii() and raw.isdigit())
    ):
        return None
    value = int(raw)
    if not 1 <= value <= PG_INT_MAX:
        return None
    return value


def viewer(request: Request):
    """Current user for pages that only display the role. Blocked sessions are logged out."""
    user, status = load_session_user(request)
    if status == "ok":
        return user
    return None


def require_user(request: Request, *roles, login_doctor_id: int | None = None):
    """Load id, role and blocked from users. Cookie role is ignored.

    An expired session goes to /login?expired=1; login_doctor_id (already
    validated) keeps the patient's way back to the selected doctor.
    """
    user, status = load_session_user(request)
    if status == "blocked":
        return None, _login_page(request, "Account is blocked", 403)
    if status == "expired":
        target = "/login?expired=1"
        if login_doctor_id is not None:
            target += f"&doctor={login_doctor_id}"
        return None, RedirectResponse(target, status_code=303)
    if status != "ok":
        return None, RedirectResponse("/login", status_code=303)
    if roles and user["role"] not in roles:
        return None, templates.TemplateResponse(
            request,
            "forbidden.html",
            {"request": request, "role": user["role"]},
            status_code=403,
        )
    return user, None
