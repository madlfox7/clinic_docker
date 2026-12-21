import logging
import os
import time
import unicodedata
from datetime import date

import psycopg2
import psycopg2.errors
from fastapi.templating import Jinja2Templates
from passlib.context import CryptContext

from security.client_ip import client_ip
from security.csrf import csrf_token
from security.field_crypto import CURRENT_KEY_SECRET, Keyring
from security.secret_files import read_secret
from security.session_config import (
    ABSOLUTE_SECONDS,
    CLOCK_SKEW_SECONDS,
    IDLE_FALLBACK_MINUTES,
    IDLE_MAX,
    IDLE_MIN,
    SESSION_TOUCH_SECONDS,
)
from seed_data import (
    SEED_DOCTOR_SERVICES,
    SEED_DOCTORS,
    SEED_APPOINTMENTS,
    SEED_HOLIDAYS,
    SEED_MEDICAL_RECORDS,
    SEED_SERVICES,
    SEED_TIME_OFF_REQUESTS,
    SEED_WORK_HOURS,
)
from static_assets import static_url


pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
log = logging.getLogger("clinic")
templates = Jinja2Templates(directory=["templates", "admin/templates"])
templates.env.globals["csrf_token"] = csrf_token
templates.env.globals["static_url"] = static_url


def visit_when(starts_at, ends_at=None) -> str:
    """Readable visit time for the UI: "Thu, 12 Nov 2026 09:00–09:30"."""
    if starts_at is None:
        return ""
    text = starts_at.strftime("%a, %d %b %Y %H:%M")
    if ends_at is not None:
        text += "\u2013" + ends_at.strftime("%H:%M")
    return text


templates.env.filters["visit_when"] = visit_when

ROLE_BY_APP = {
    "guest": "app_guest",
    "patient": "app_patient",
    "doctor": "app_doctor",
    "registrar": "app_registrar",
    "admin": "app_admin",
}

PG_INT_MIN = -2_147_483_648
PG_INT_MAX = 2_147_483_647
MAX_SLOT_MINUTES = 24 * 60
MAX_EMAIL_LENGTH = 254
MAX_PASSWORD_LENGTH = 72
MAX_TEXT_LENGTH = 200
MAX_RECORD_BODY_LENGTH = 4000
NAME_MIN_LENGTH = 2
NAME_MAX_LENGTH = 100
ADDRESS_MAX_LENGTH = 300
PHONE_MAX_LENGTH = 40
EXPERIENCE_MAX_YEARS = 70
SERVICE_DURATION_MIN = 5
SERVICE_DURATION_MAX = 480
SERVICE_BUFFER_MAX = 120
SLOT_MINUTES_MIN = 5
SLOT_MINUTES_MAX = 240
MAX_CLOSURE_DAYS = 366
MAX_FUTURE_DAYS = 366 * 2


def within_length(raw, max_length: int) -> bool:
    """Reject non-str or input whose UTF-8 byte length exceeds max_length, so oversized
    payloads (10-50KB manual input) never reach bcrypt or the database unbounded."""
    return isinstance(raw, str) and len(raw.encode("utf-8")) <= max_length


def contains_nul(*values) -> bool:
    return any(isinstance(value, str) and "\x00" in value for value in values)


def has_control_char(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def clean_label(value, min_length=NAME_MIN_LENGTH, max_length=NAME_MAX_LENGTH):
    """Strip a required label. Reject empty, short, long, and control characters."""
    if not isinstance(value, str) or contains_nul(value) or has_control_char(value):
        return None
    cleaned = value.strip()
    if len(cleaned) < min_length or len(cleaned) > max_length:
        return None
    if not within_length(cleaned, max_length * 4):
        return None
    return cleaned


def clean_optional_text(value, max_length):
    """Strip optional text. An empty result is allowed; control characters are not."""
    if not isinstance(value, str) or contains_nul(value) or has_control_char(value):
        return None
    cleaned = value.strip()
    if len(cleaned) > max_length or not within_length(cleaned, max_length * 4):
        return None
    return cleaned


def clean_phone(value):
    """Strip a phone number and allow only digits, spaces, and +()-."""
    if not isinstance(value, str) or contains_nul(value) or has_control_char(value):
        return None
    cleaned = value.strip()
    digits = sum(char.isdigit() for char in cleaned)
    if (
        not cleaned
        or len(cleaned) > PHONE_MAX_LENGTH
        or digits < 5
        or any(char not in "0123456789+()- " for char in cleaned)
    ):
        return None
    return cleaned


PATIENT_PLACEHOLDER_PHONE = "+374 00 000000"


def clean_person_name(value):
    """Patient full name: clean_label (2-100) plus no C1 control characters,
    matching the CHECK (full_name !~ '[[:cntrl:]]') on patient_profiles."""
    cleaned = clean_label(value)
    if cleaned is None or any(unicodedata.category(ch) == "Cc" for ch in cleaned):
        return None
    return cleaned


def patient_profile_needs_update(user_id: int, full_name, phone) -> bool:
    """True for a missing profile or the backfill placeholder written by rls.sql."""
    return (
        not full_name
        or full_name == f"Patient {user_id}"
        or phone == PATIENT_PLACEHOLDER_PHONE
    )


def strip_control_chars(text: str) -> str:
    """Drop C0/C1 control characters from free text, keeping newlines and tabs."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        ch for ch in text
        if ch in "\n\t" or unicodedata.category(ch) != "Cc"
    )


def parse_strict_int(raw, min_value: int = PG_INT_MIN, max_value: int = PG_INT_MAX):
    """Strict int parsing (like ft_atoi with no leniency): rejects None, empty, signs without digits, and any non-digit characters instead of trusting str/int coercion."""
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if raw == "":
        return None
    body = raw
    negative = False
    if raw[0] in "+-":
        body = raw[1:]
        negative = raw[0] == "-"
    if body == "" or not (body.isascii() and body.isdigit()):
        return None
    value = -int(body) if negative else int(body)
    if not min_value <= value <= max_value:
        return None
    return value


SEED_USERS = [
    ("admin@clinic.local", "admin"),
    ("doc@clinic.local", "doctor"),
    ("doc2@clinic.local", "doctor"),
    ("pat@clinic.local", "patient"),
    ("pat2@clinic.local", "patient"),
    ("reg@clinic.local", "registrar"),
    ("doc3@clinic.local", "doctor"),
    ("doc4@clinic.local", "doctor"),
    ("doc5@clinic.local", "doctor"),
    ("doc6@clinic.local", "doctor"),
    ("doc7@clinic.local", "doctor"),
    ("doc8@clinic.local", "doctor"),
    ("reg2@clinic.local", "registrar"),
    ("pat3@clinic.local", "patient"),
    ("pat4@clinic.local", "patient"),
    ("pat5@clinic.local", "patient"),
]


def demo_password() -> str:
    value = read_secret("demo_password")
    if not value:
        raise RuntimeError(
            "Docker secret demo_password is empty; run scripts/init_secrets.sh"
        )
    return value


def db():
    return psycopg2.connect(
        host=os.environ["PGHOST"],
        dbname=os.environ["PGDATABASE"],
        user=os.environ["PGUSER"],
        password=read_secret("clinic_api_password"),
    )


def _set_db_context(conn, role, user_id):
    if role not in ROLE_BY_APP.values():
        raise ValueError("Unknown application database role")
    try:
        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL ROLE {role}")
            cur.execute(
                "SELECT set_config('app.user_id', %s, true)",
                (str(user_id),),
            )
    except psycopg2.Error:
        conn.close()
        raise


def load_appointment_notice(cur, appointment_id: int):
    cur.execute(
        """
        SELECT patient_email, doctor_email, doctor_name, service_name,
               starts_at, ends_at, patient_notifications, doctor_notifications
        FROM public.appointment_notice(%s)
        """,
        (appointment_id,),
    )
    row = cur.fetchone()
    if not row or not row[0]:
        return None
    return {
        "patient_email": row[0],
        "doctor_email": row[1],
        "doctor_name": row[2],
        "service_name": row[3],
        "starts_at": row[4],
        "ends_at": row[5],
        "patient_notifications": row[6],
        "doctor_notifications": row[7],
    }


def record_audit_event(cur, action: str, target_type: str, target_id: int | None = None):
    cur.execute(
        "SELECT public.record_audit_event(%s, %s, %s)",
        (action, target_type, target_id),
    )


def db_as(user):
    role = ROLE_BY_APP[user["role"]]
    conn = db()
    _set_db_context(conn, role, user["id"])
    return conn


def db_as_guest():
    conn = db()
    _set_db_context(conn, ROLE_BY_APP["guest"], 0)
    return conn


def _session_expired(request, user_id: int, role: str, reason: str) -> None:
    """Journal one auth.session_expired event; a journal error never blocks the request."""
    try:
        conn = db_as({"id": user_id, "role": role})
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.record_session_expired(%s, %s)",
                        (reason, client_ip(request)),
                    )
        finally:
            conn.close()
    except Exception:
        log.warning("session expiry audit failed")


def _session_user_row(user_id: int):
    """users row plus clinic_settings.session_idle_minutes in one query.

    If the idle column cannot be read (migration not applied, grant missing),
    fall back to the users-only query; the caller then uses the fallback idle.
    """
    conn = db()
    try:
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SELECT u.id, u.email, u.role, u.blocked, u.auth_version,
                       (SELECT cs.session_idle_minutes FROM clinic_settings cs WHERE cs.id = 1)
                FROM users u WHERE u.id = %s
                """,
                (user_id,),
            )
            row = cur.fetchone()
        except (psycopg2.errors.UndefinedColumn, psycopg2.errors.InsufficientPrivilege):
            conn.rollback()
            cur.execute(
                "SELECT id, email, role, blocked, auth_version, NULL FROM users WHERE id=%s",
                (user_id,),
            )
            row = cur.fetchone()
        cur.close()
    finally:
        conn.close()
    return row


def _idle_seconds(raw) -> int:
    if type(raw) is int and IDLE_MIN <= raw <= IDLE_MAX:
        return raw * 60
    log.warning("session idle setting unavailable, using %s", IDLE_FALLBACK_MINUTES)
    return IDLE_FALLBACK_MINUTES * 60


def load_session_user(request):
    """Re-read identity, role, blocked state and auth version from users.

    The signed cookie carries only a user id, a revocable auth version and two
    timestamps: iat (sign-in) and seen (last activity, refreshed at most once a
    minute). Returns (user, status): status is 'ok', 'anonymous', 'missing',
    'blocked' or 'expired'. A missing, stale, blocked or expired account clears
    the session. Idle and absolute timeouts write auth.session_expired; a legacy
    cookie without valid timestamps is cleared without an event.
    """
    raw_id = request.session.get("user_id")
    raw_auth_version = request.session.get("auth_version")
    has_auth_cookie = (
        raw_id is not None
        or raw_auth_version is not None
        or request.session.get("email")
        or request.session.get("role")
    )
    if type(raw_id) is not int or raw_id < 1:
        if has_auth_cookie:
            request.session.clear()
            return None, "missing"
        return None, "anonymous"
    if type(raw_auth_version) is not int or raw_auth_version < 0:
        request.session.clear()
        return None, "missing"
    now = int(time.time())
    iat = request.session.get("iat")
    seen = request.session.get("seen")
    if (
        type(iat) is not int
        or type(seen) is not int
        or iat > now + CLOCK_SKEW_SECONDS
        or seen > now + CLOCK_SKEW_SECONDS
    ):
        request.session.clear()
        return None, "expired"
    row = _session_user_row(raw_id)
    if not row:
        request.session.clear()
        return None, "missing"
    if row[4] != raw_auth_version:
        request.session.clear()
        return None, "missing"
    if row[3]:
        request.session.clear()
        return None, "blocked"
    reason = None
    if now - iat > ABSOLUTE_SECONDS:
        reason = "absolute_timeout"
    elif now - seen > _idle_seconds(row[5]):
        reason = "idle_timeout"
    if reason is not None:
        request.session.clear()
        _session_expired(request, row[0], row[2], reason)
        return None, "expired"
    request.session.pop("role", None)
    request.session.pop("email", None)
    if now - seen >= SESSION_TOUCH_SECONDS:
        request.session["seen"] = now
    return {
        "id": row[0],
        "email": row[1],
        "role": row[2],
        "blocked": False,
        "auth_version": row[4],
    }, "ok"


def seed_users():
    password_hash = pwd.hash(demo_password())
    conn = db()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM users WHERE email=%s AND role='admin'",
                    ("admin@clinic.local",),
                )
                row = cur.fetchone()
                if row is None:
                    admin_email = next(
                        email for email, role in SEED_USERS if role == "admin"
                    )
                    cur.execute(
                        "SELECT public.bootstrap_seed_admin(%s, %s)",
                        (admin_email, password_hash),
                    )

            for email, role in SEED_USERS:
                if role == "admin":
                    continue
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.bootstrap_seed_user(%s, %s, %s)",
                        (email, password_hash, role),
                    )
    finally:
        conn.close()


def _set_seed_admin_context(conn):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM users WHERE email=%s AND role='admin'",
            ("admin@clinic.local",),
        )
        row = cur.fetchone()
    if row is None:
        raise RuntimeError("Seed administrator is missing; seed_users() must run first")
    _set_db_context(conn, ROLE_BY_APP["admin"], row[0])


def seed_clinic():
    """Fill the clinic catalog only when there are no doctors yet, as before.

    Returns True when the catalog was empty. An existing stand keeps whatever
    the admin changed: nothing is put back on restart. Insert-only.
    """
    conn = db()
    try:
        with conn:
            _set_seed_admin_context(conn)
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM doctors")
                if cur.fetchone()[0] != 0:
                    return False
                for name, minutes, buffer in SEED_SERVICES:
                    cur.execute(
                        """
                        INSERT INTO services (name, duration_minutes, buffer_minutes)
                        VALUES (%s, %s, %s)
                        ON CONFLICT DO NOTHING
                        """,
                        (name, minutes, buffer),
                    )
                for email, (full_name, specialty, years) in SEED_DOCTORS.items():
                    cur.execute(
                        """
                        INSERT INTO doctors
                          (user_id, full_name, specialty, experience_years)
                        SELECT u.id, %s, %s, %s
                        FROM users u
                        WHERE u.email = %s AND u.role = 'doctor'
                          AND NOT EXISTS (
                              SELECT 1 FROM doctors d WHERE d.user_id = u.id
                          )
                        """,
                        (full_name, specialty, years, email),
                    )
                for email, services in SEED_DOCTOR_SERVICES.items():
                    for service in services:
                        cur.execute(
                            """
                            INSERT INTO doctor_services (doctor_id, service_id)
                            SELECT d.id, svc.id
                            FROM doctors d
                            JOIN users u ON u.id = d.user_id
                            JOIN services svc ON svc.name = %s
                            WHERE u.email = %s
                            ON CONFLICT DO NOTHING
                            """,
                            (service, email),
                        )
                return True
    finally:
        conn.close()


def seed_work_schedule(fill_catalog=True):
    conn = db()
    try:
        with conn:
            _set_seed_admin_context(conn)
            with conn.cursor() as cur:
                if fill_catalog:
                    for email, rows in SEED_WORK_HOURS.items():
                        for weekday, start, end, slot_minutes in rows:
                            cur.execute(
                                """
                                INSERT INTO work_hours
                                  (doctor_id, weekday, start_time, end_time, slot_minutes)
                                SELECT d.id, %s, %s, %s, %s
                                FROM doctors d
                                JOIN users u ON u.id = d.user_id
                                WHERE u.email = %s
                                ON CONFLICT (doctor_id, weekday) DO NOTHING
                                """,
                                (weekday, start, end, slot_minutes, email),
                            )

                    cur.execute(
                        """
                        INSERT INTO time_off (doctor_id, starts_on, ends_on)
                        SELECT d.id, %s, %s
                        FROM doctors d
                        JOIN users u ON u.id = d.user_id
                        WHERE u.email = %s
                          AND NOT EXISTS (
                              SELECT 1 FROM time_off t
                              WHERE t.doctor_id = d.id
                                AND t.starts_on = %s AND t.ends_on = %s
                          )
                        """,
                        (
                            date(2026, 10, 12), date(2026, 10, 18), "doc@clinic.local",
                            date(2026, 10, 12), date(2026, 10, 18),
                        ),
                    )
                    for day, name in SEED_HOLIDAYS:
                        cur.execute(
                            """
                            INSERT INTO holidays (day, name)
                            VALUES (%s, %s)
                            ON CONFLICT (day) DO NOTHING
                            """,
                            (day, name),
                        )
                seed_future_slots(cur)
    finally:
        conn.close()


def _seed_ids(emails):
    conn = db()
    try:
        with conn:
            _set_seed_admin_context(conn)
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT email, id FROM users WHERE email = ANY(%s)",
                    (list(emails),),
                )
                return dict(cur.fetchall())
    finally:
        conn.close()


def seed_demo_activity():
    """Future bookings, demo medical records, and one leave request."""
    emails = {"reg@clinic.local"}
    for patient, doctor, _service in SEED_APPOINTMENTS:
        emails.update((patient, doctor))
    for patient, doctor, _record_type, _body in SEED_MEDICAL_RECORDS:
        emails.update((patient, doctor))
    for doctor, *_rest in SEED_TIME_OFF_REQUESTS:
        emails.add(doctor)
    ids = _seed_ids(emails)

    for patient, doctor, service in SEED_APPOINTMENTS:
        if ids.keys() >= {"reg@clinic.local", patient, doctor}:
            _seed_booking(ids["reg@clinic.local"], ids[patient], ids[doctor], service)
    keyring = Keyring.from_texts(read_secret(CURRENT_KEY_SECRET))
    for patient, doctor, record_type, body in SEED_MEDICAL_RECORDS:
        if ids.keys() >= {patient, doctor}:
            _seed_medical_record(
                keyring, ids[patient], ids[doctor], record_type, body
            )
    for doctor, starts_on, ends_on, comment in SEED_TIME_OFF_REQUESTS:
        if doctor in ids:
            _seed_time_off_request(ids[doctor], starts_on, ends_on, comment)


def _seed_booking(registrar_id, patient_id, doctor_user_id, service):
    conn = db()
    try:
        with conn:
            _set_db_context(conn, ROLE_BY_APP["registrar"], registrar_id)
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM doctors WHERE user_id = %s", (doctor_user_id,)
                )
                doctor = cur.fetchone()
                if doctor is None:
                    return
                cur.execute(
                    """
                    SELECT 1 FROM appointments
                    WHERE patient_user_id = %s AND doctor_id = %s
                    """,
                    (patient_id, doctor[0]),
                )
                if cur.fetchone() is not None:
                    return
                cur.execute(
                    """
                    SELECT s.id, s.starts_at,
                           s.starts_at + make_interval(mins => s.duration_minutes),
                           s.ends_at
                    FROM slots s
                    JOIN services svc ON svc.id = s.service_id
                    WHERE s.doctor_id = %s
                      AND svc.name = %s
                      AND s.starts_at > CURRENT_TIMESTAMP
                      AND s.starts_at::date BETWEEN
                          (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Yerevan')::date + 2
                          AND (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Yerevan')::date + 5
                      AND NOT public.scheduled_slot_is_taken(s.id)
                      AND NOT EXISTS (
                          SELECT 1 FROM appointments a
                          WHERE a.patient_user_id = %s
                            AND a.status IN ('scheduled', 'completed')
                            AND a.starts_at < s.ends_at
                            AND a.ends_at > s.starts_at
                      )
                    ORDER BY s.starts_at
                    LIMIT 1
                    """,
                    (doctor[0], service, patient_id),
                )
                slot = cur.fetchone()
                if slot is None:
                    log.warning("seed: no free %s slot for a demo booking", service)
                    return
                cur.execute(
                    """
                    INSERT INTO appointments (
                        slot_id, patient_user_id, doctor_id, starts_at, ends_at,
                        reserved_ends_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (slot[0], patient_id, doctor[0], slot[1], slot[2], slot[3]),
                )
                appointment_id = cur.fetchone()[0]
                record_audit_event(cur, "appointment.book", "appointment", appointment_id)
    finally:
        conn.close()


def _seed_medical_record(keyring, patient_id, doctor_user_id, record_type, body):
    table = "visit_notes" if record_type == "note" else "prescriptions"
    action = "medical.note.save" if record_type == "note" else "medical.prescription.add"
    conn = db()
    try:
        with conn:
            _set_db_context(conn, ROLE_BY_APP["doctor"], doctor_user_id)
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.id, a.doctor_id
                    FROM appointments a
                    JOIN doctors d ON d.id = a.doctor_id
                    WHERE a.patient_user_id = %s
                      AND d.user_id = %s
                      AND a.status IN ('scheduled', 'completed')
                    ORDER BY a.starts_at
                    LIMIT 1
                    """,
                    (patient_id, doctor_user_id),
                )
                row = cur.fetchone()
                if row is None:
                    return
                appointment_id, doctor_id = row
                cur.execute(
                    f"SELECT 1 FROM {table} WHERE appointment_id = %s LIMIT 1",
                    (appointment_id,),
                )
                if cur.fetchone() is not None:
                    return
                cur.execute(
                    "SELECT nextval(%s::regclass)", (f"public.{table}_id_seq",)
                )
                record_id = cur.fetchone()[0]
                stored_body = keyring.encrypt(table, record_id, appointment_id, body)
                cur.execute(
                    f"""
                    INSERT INTO {table} (
                        id, appointment_id, doctor_id, patient_user_id, body
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (record_id, appointment_id, doctor_id, patient_id, stored_body),
                )
                record_audit_event(cur, action, "appointment", appointment_id)
    finally:
        conn.close()


def _seed_time_off_request(doctor_user_id, starts_on, ends_on, comment):
    conn = db()
    try:
        with conn:
            _set_db_context(conn, ROLE_BY_APP["doctor"], doctor_user_id)
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM doctors WHERE user_id = %s", (doctor_user_id,)
                )
                doctor = cur.fetchone()
                if doctor is None:
                    return
                cur.execute(
                    """
                    SELECT 1 FROM time_off_requests
                    WHERE doctor_id = %s AND starts_on = %s AND ends_on = %s
                    """,
                    (doctor[0], starts_on, ends_on),
                )
                if cur.fetchone() is not None:
                    return
                cur.execute(
                    """
                    INSERT INTO time_off_requests (doctor_id, starts_on, ends_on, comment)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id
                    """,
                    (doctor[0], starts_on, ends_on, comment),
                )
                request_id = cur.fetchone()[0]
                record_audit_event(
                    cur, "schedule.time_off_request.submit", "time_off_request",
                    request_id,
                )
    finally:
        conn.close()


def seed_future_slots(cur):
    cur.execute(
        """
        WITH clock AS (
            SELECT (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Yerevan') AS now_local
        ),
        horizon AS (
            SELECT ((SELECT now_local FROM clock)::date + n) AS day
            FROM generate_series(0, 13) AS n
        ),
        windows AS (
            SELECT d.id AS doctor_id,
                   svc.id AS service_id,
                   h.day,
                   (h.day + w.start_time) AS window_start,
                   (h.day + w.end_time) AS window_end,
                   svc.duration_minutes,
                   svc.buffer_minutes,
                   svc.duration_minutes + svc.buffer_minutes AS total_minutes,
                   GREATEST(
                       w.slot_minutes,
                       svc.duration_minutes + svc.buffer_minutes
                   ) AS step_minutes
            FROM doctors d
            JOIN users u ON u.id = d.user_id AND NOT u.blocked
            JOIN doctor_services ds ON ds.doctor_id = d.id
            JOIN services svc ON svc.id = ds.service_id
            JOIN horizon h ON true
            JOIN work_hours w
              ON w.doctor_id = d.id
             AND w.weekday = (EXTRACT(ISODOW FROM h.day)::int - 1)
            WHERE svc.active
              AND w.end_time > w.start_time
              AND NOT EXISTS (SELECT 1 FROM holidays hol WHERE hol.day = h.day)
              AND NOT EXISTS (
                  SELECT 1 FROM time_off t
                  WHERE t.doctor_id = d.id
                    AND h.day BETWEEN t.starts_on AND t.ends_on
              )
        ),
        grid AS (
            SELECT w.doctor_id,
                   w.service_id,
                   w.duration_minutes,
                   w.buffer_minutes,
                   gs AS starts_at,
                   gs + make_interval(mins => w.total_minutes) AS ends_at
            FROM windows w
            JOIN clock c ON true
            CROSS JOIN LATERAL generate_series(
                w.window_start,
                w.window_end - make_interval(mins => w.total_minutes),
                make_interval(mins => w.step_minutes)
            ) AS gs
            WHERE gs > c.now_local
        ),
        planned AS (
            SELECT doctor_id, service_id, duration_minutes, buffer_minutes,
                   starts_at, ends_at
            FROM grid
        )
        INSERT INTO slots (
            doctor_id, service_id, starts_at, ends_at,
            duration_minutes, buffer_minutes
        )
        SELECT p.doctor_id, p.service_id, p.starts_at, p.ends_at,
               p.duration_minutes, p.buffer_minutes
        FROM planned p
        ON CONFLICT (doctor_id, service_id, starts_at) DO NOTHING
        """
    )
