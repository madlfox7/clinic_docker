import logging
import os
import smtplib
from email.message import EmailMessage

from public_url import public_base_url
from security.secret_files import read_secret

log = logging.getLogger("clinic.mail")


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def _connection():
    host = os.environ.get("SMTP_HOST", "").strip()
    if not host:
        raise RuntimeError("SMTP_HOST is not configured")
    port = int(os.environ.get("SMTP_PORT", "587"))
    timeout = float(os.environ.get("SMTP_TIMEOUT", "5"))
    if _flag("SMTP_SSL"):
        return smtplib.SMTP_SSL(host, port, timeout=timeout)
    return smtplib.SMTP(host, port, timeout=timeout)


def _login(smtp) -> None:
    smtp.ehlo()
    if not _flag("SMTP_SSL") and _flag("SMTP_STARTTLS"):
        smtp.starttls()
        smtp.ehlo()
    username = os.environ.get("SMTP_USERNAME", "").strip()
    if username:
        password = read_secret("smtp_password")
        smtp.login(username, password)


def smtp_ready() -> bool:
    if not os.environ.get("SMTP_HOST", "").strip():
        return False
    try:
        smtp = _connection()
        try:
            _login(smtp)
            smtp.noop()
        finally:
            smtp.quit()
    except Exception:
        log.exception("SMTP is unavailable")
        return False
    return True


def send_account_message(recipient: str, subject: str, body: str) -> None:
    if any(char in recipient for char in "\r\n") or any(char in subject for char in "\r\n"):
        raise ValueError("invalid mail header")
    if "\r" in body:
        raise ValueError("invalid mail body")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = os.environ.get("SMTP_FROM", "noreply@clinic.local").strip()
    message["To"] = recipient
    message.set_content(body)
    smtp = _connection()
    try:
        _login(smtp)
        smtp.send_message(message)
    finally:
        smtp.quit()


def send_password_changed(recipient: str) -> None:
    send_account_message(
        recipient,
        "Your clinic password was changed",
        "The password for this clinic account was just changed.\n"
        "If you did not do this, use Forgot password on the login page immediately.\n",
    )


_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


def _mail_line(value) -> str:
    text = "".join(
        char if char.isprintable() and char not in "\r\n" else " "
        for char in str(value or "")
    )
    return " ".join(text.split())


def format_visit_when(starts_at, ends_at) -> str:
    return (
        f"{starts_at.day} {_MONTHS[starts_at.month - 1]} {starts_at.year}, "
        f"{starts_at:%H:%M}\u2013{ends_at:%H:%M}"
    )


def send_appointment_notice(
    recipient: str, event: str, notice: dict, audience: str, previous: dict | None = None
) -> None:
    if event == "rescheduled":
        if not previous or not previous.get("starts_at") or not previous.get("ends_at"):
            raise ValueError("invalid appointment notice")
        intro = (
            "Your appointment was moved:"
            if audience == "patient"
            else "An appointment was moved:"
        )
        old_when = format_visit_when(previous["starts_at"], previous["ends_at"])
        new_when = format_visit_when(notice["starts_at"], notice["ends_at"])
        send_account_message(
            recipient,
            "Appointment rescheduled",
            f"{intro}\n"
            f"Doctor: {_mail_line(notice['doctor_name'])}\n"
            f"Service: {_mail_line(notice['service_name'])}\n"
            f"Previous date: {old_when}\n"
            f"New date: {new_when}\n\n"
            "If you did not expect this, contact the clinic.\n",
        )
        return
    if event == "confirmed":
        subject = "Appointment confirmed"
        intro = (
            "You have an appointment:"
            if audience == "patient"
            else "A patient booked an appointment:"
        )
        closing = "If you did not expect this, contact the clinic.\n"
    elif event == "cancelled":
        subject = "Appointment cancelled"
        intro = (
            "This appointment was cancelled:"
            if audience == "patient"
            else "An appointment was cancelled:"
        )
        closing = "If you did not expect this, contact the clinic.\n"
    else:
        raise ValueError("invalid appointment notice")
    when = format_visit_when(notice["starts_at"], notice["ends_at"])
    send_account_message(
        recipient,
        subject,
        f"{intro}\n"
        f"Doctor: {_mail_line(notice['doctor_name'])}\n"
        f"Service: {_mail_line(notice['service_name'])}\n"
        f"Date: {when}\n\n"
        f"{closing}",
    )


def deliver_appointment_emails(notice, event: str, previous=None) -> None:
    if not notice or not os.environ.get("SMTP_HOST", "").strip():
        return
    if not notice.get("starts_at") or not notice.get("ends_at"):
        return
    recipients = []
    if notice.get("patient_email") and notice.get("patient_notifications", True):
        recipients.append((notice["patient_email"], "patient"))
    if notice.get("doctor_email") and notice.get("doctor_notifications", True):
        recipients.append((notice["doctor_email"], "doctor"))
    for recipient, audience in recipients:
        try:
            send_appointment_notice(recipient, event, notice, audience, previous)
        except Exception:
            log.exception("could not send appointment email")


def send_password_reset(recipient: str, token: str) -> None:
    if any(char in token for char in "\r\n"):
        raise ValueError("invalid reset message")
    base_url = public_base_url()
    send_account_message(
        recipient,
        "Reset your clinic password",
        "A password reset was requested for this account.\n"
        "The link expires in 15 minutes and works once.\n\n"
        f"{base_url}/reset-password?token={token}\n\n"
        "If you did not request this, you can ignore this message.\n",
    )


_INVITE_ROLES = {"registrar": "registrar", "admin": "administrator", "doctor": "doctor"}


def send_staff_invite(recipient: str, token: str, role: str) -> None:
    """Welcome mail for a new staff account. Same link as a password reset."""
    if any(char in token for char in "\r\n") or role not in _INVITE_ROLES:
        raise ValueError("invalid invite message")
    base_url = public_base_url()
    send_account_message(
        recipient,
        "Welcome to the clinic: set your password",
        f"An administrator created a {_INVITE_ROLES[role]} account for this email address in the clinic system.\n"
        "Set your password to activate it. The link expires in 15 minutes and works once.\n\n"
        f"{base_url}/reset-password?token={token}\n\n"
        "If you were not expecting this, ignore this message: the account cannot be used without this link.\n"
        "If the link has expired, ask the clinic administrator to send a new one.\n",
    )


def send_existing_account_notice(recipient: str) -> None:
    """Registration with an address that already has an account. No token,
    no name: only links to the normal sign-in and reset pages."""
    base_url = public_base_url()
    send_account_message(
        recipient,
        "Your clinic account",
        "Someone tried to create a new clinic account with this email address.\n"
        "This address already has an account, so nothing was changed.\n\n"
        f"Sign in: {base_url}/login\n"
        f"Forgot your password? Request a reset link: {base_url}/forgot-password\n"
        "If you started registration earlier but did not confirm it, the reset link\n"
        "also confirms your email.\n\n"
        "If this was not you, ignore this message: your password has not changed.\n"
        "If you cannot sign in, contact the clinic.\n",
    )


def send_email_verification(recipient: str, full_name: str | None, token: str) -> None:
    """Confirmation link after registration. The name goes only into the body."""
    if any(char in token for char in "\r\n"):
        raise ValueError("invalid verification message")
    base_url = public_base_url()
    greeting = f"Hello, {_mail_line(full_name)}.\n\n" if full_name else ""
    send_account_message(
        recipient,
        "Confirm your clinic email",
        f"{greeting}"
        "Confirm the email address of your new clinic patient account.\n"
        "Sign-in becomes available after confirmation.\n"
        "The link expires in 24 hours and works once.\n\n"
        f"{base_url}/verify-email?token={token}\n",
    )
