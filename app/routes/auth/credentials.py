"""Password and e-mail rules, token format, password-changed notice."""

import re

from db import MAX_EMAIL_LENGTH, MAX_PASSWORD_LENGTH, contains_nul, log, within_length
from mailer import send_password_changed


EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


DEFAULT_REGISTRATION_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "12345678",
    "123456789",
    "qwerty",
    "qwertyui",
    "qwerty123",
    "admin",
    "admin123",
    "adminadmin",
    "letmein",
    "letmein1",
    "welcome1",
    "changeme",
    "passw0rd",
    "11111111",
    "aaaaaaaa",
}


SAME_PASSWORD_ERROR = "Choose a password different from your current one."


EDGE_SPACE_ERROR = "Password must not start or end with a space."


def has_edge_space(password: str) -> bool:
    """Reject accidental edge whitespace without changing the password."""
    return isinstance(password, str) and password != password.strip()


def is_weak_password(password: str, email: str | None = None) -> bool:
    """Reject blank, repeated, listed, and email-derived passwords before hashing."""
    if not isinstance(password, str) or contains_nul(password) or has_edge_space(password):
        return True
    if not within_length(password, MAX_PASSWORD_LENGTH) or len(password) < 8:
        return True
    folded = password.casefold()
    if folded in DEFAULT_REGISTRATION_PASSWORDS or len(set(folded)) < 4:
        return True
    if not any(char.isalpha() for char in password) or not any(char.isdigit() for char in password):
        return True
    if email:
        normalized = email.strip().casefold()
        local_part = normalized.split("@", 1)[0]
        if folded == normalized or (local_part and folded == local_part):
            return True
        if len(local_part) >= 3 and local_part in folded:
            return True
    return False


def normalize_email_query(value: str) -> str | None:
    """Strip and lowercase a search fragment. Internal spaces are rejected."""
    if not isinstance(value, str) or contains_nul(value):
        return None
    normalized = value.strip().lower()
    if " " in normalized or not within_length(normalized, MAX_EMAIL_LENGTH):
        return None
    return normalized


def _normalize_registration_email(email: str) -> str | None:
    if not isinstance(email, str) or contains_nul(email):
        return None
    normalized = email.strip().lower()
    if (
        not normalized
        or " " in normalized
        or not within_length(normalized, MAX_EMAIL_LENGTH)
        or not EMAIL_PATTERN.fullmatch(normalized)
    ):
        return None
    local, domain = normalized.rsplit("@", 1)
    if (
        len(local) > 64
        or len(domain) > 253
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        return None
    return normalized


RESET_TOKEN_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _notify_password_changed(email: str) -> None:
    try:
        send_password_changed(email)
    except Exception:
        log.exception("could not send password-changed notice")
