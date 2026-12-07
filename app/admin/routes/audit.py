"""Admin audit log page: fixed filters, paging, view recording, integrity banner."""

import time

import psycopg2
from fastapi import APIRouter, Request

from db import (
    MAX_EMAIL_LENGTH,
    contains_nul,
    has_control_char,
    db_as,
    log,
    parse_strict_int,
    templates,
    within_length,
)
from admin.audit_status import (
    FULL_EVERY_DEFAULT,
    FULL_EVERY_RANGE,
    INTERVAL_DEFAULT,
    INTERVAL_RANGE,
    STATUS_PATH,
    env_seconds,
    read_banner,
)
from date_filters import date_range, range_bounds, url_with
from routes.auth.credentials import _normalize_registration_email
from routes.auth.access import require_user


router = APIRouter()


# Audit filters: fixed lists in code, checked before the query (no SELECT DISTINCT).
AUDIT_PAGE_SIZE = 50


AUDIT_ACTIONS = (
    "admin.create_denied",
    "appointment.book", "appointment.cancel", "appointment.cancel_future",
    "appointment.complete", "appointment.reschedule",
    "audit.view",
    "auth.login.failure", "auth.login.success", "auth.logout",
    "auth.rate_limited", "auth.session_expired",
    "clinic.change_deadline.update", "clinic.session_idle.update",
    "clinic.settings.update",
    "doctor.activate", "doctor.deactivate", "doctor.invite", "doctor.update",
    "medical.note.save", "medical.patient_history.view",
    "medical.prescription.add", "medical.records.view",
    "patient.profile.update",
    "schedule.holiday.save", "schedule.slots.generate", "schedule.time_off.add",
    "schedule.time_off_request.approved", "schedule.time_off_request.rejected",
    "schedule.time_off_request.submit", "schedule.work_hours.apply",
    "schedule.work_hours.save",
    "service.activate", "service.create", "service.deactivate", "service.delete",
    "service.update",
    "user.block", "user.email_change", "user.email_notifications",
    "user.email_verified", "user.invite", "user.invite_discarded", "user.password_change",
    "user.password_link", "user.password_recovery", "user.unblock",
)


AUDIT_ACTION_PREFIXES = (
    "auth.", "appointment.", "medical.", "schedule.", "user.",
    "service.", "doctor.", "clinic.", "patient.", "audit.",
)


AUDIT_ACTOR_ROLES = ("admin", "doctor", "patient", "registrar", "anonymous")


AUDIT_TARGET_TYPES = (
    "admin", "appointment", "audit_log", "clinic", "doctor", "holiday", "patient",
    "registrar", "service", "time_off_request", "user",
)


AUDIT_ID_MAX = 9_223_372_036_854_775_807


# audit.view: target_id is the filter bit mask, never the values.
AUDIT_VIEW_FILTER_BITS = (
    ("action", 1), ("actor_role", 2), ("actor", 4), ("target_type", 8),
    ("target_id", 16), ("from", 32), ("to", 64),
)


AUDIT_VIEW_UNAVAILABLE = "The audit log is unavailable: the view could not be recorded."


# Integrity banner: intervals from the api's own env, never from the file.
AUDIT_ANCHOR_INTERVAL = env_seconds("CLINIC_AUDIT_ANCHOR_INTERVAL", INTERVAL_DEFAULT, INTERVAL_RANGE)


AUDIT_FULL_CHECK_EVERY = env_seconds("CLINIC_AUDIT_FULL_CHECK_EVERY", FULL_EVERY_DEFAULT, FULL_EVERY_RANGE)


def audit_view_mask(filters: dict) -> int:
    """Bit mask of the accepted filters (invalid ones are not in filters)."""
    return sum(bit for name, bit in AUDIT_VIEW_FILTER_BITS if name in filters)


def audit_view_filter_names(mask) -> list:
    """The filter names of an audit.view mask, for the journal page."""
    if not isinstance(mask, int):
        return []
    return [name for name, bit in AUDIT_VIEW_FILTER_BITS if mask & bit]


def _record_audit_view(admin_user, filters: dict) -> bool:
    try:
        conn = db_as(admin_user)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT public.record_audit_view(%s)", (audit_view_mask(filters),))
            conn.commit()
        finally:
            conn.close()
    except psycopg2.Error as exc:
        # only the type: never a filter value or a query
        log.warning("audit view not recorded: %s", type(exc).__name__)
        return False
    return True


@router.get("/admin/audit")
def admin_audit(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    params = request.query_params
    errors = []
    filters = {}
    # Fixed SQL fragments only; values always go in as parameters.
    where = []
    args = []

    action = params.get("action", "")
    if action:
        if action in AUDIT_ACTION_PREFIXES:
            where.append("starts_with(e.action, %s)")
            args.append(action)
            filters["action"] = action
        elif action in AUDIT_ACTIONS:
            where.append("e.action = %s")
            args.append(action)
            filters["action"] = action
        else:
            errors.append("invalid_filter")

    actor_role = params.get("actor_role", "")
    if actor_role:
        if actor_role in AUDIT_ACTOR_ROLES:
            where.append("e.actor_role = %s")
            args.append(actor_role)
            filters["actor_role"] = actor_role
        else:
            errors.append("invalid_filter")

    # actor: exact normalized email only; anything else matches nobody.
    raw_actor = params.get("actor", "")
    actor_email = None
    actor_missing = False
    if raw_actor:
        if not contains_nul(raw_actor) and not has_control_char(raw_actor) and within_length(
            raw_actor, MAX_EMAIL_LENGTH
        ):
            actor_email = _normalize_registration_email(raw_actor)
        if actor_email is None:
            errors.append("invalid_filter")
            actor_missing = True
        else:
            filters["actor"] = actor_email

    target_type = params.get("target_type", "")
    if target_type:
        if target_type in AUDIT_TARGET_TYPES:
            where.append("e.target_type = %s")
            args.append(target_type)
            filters["target_type"] = target_type
        else:
            errors.append("invalid_filter")

    raw_target_id = params.get("target_id", "")
    if raw_target_id:
        target_id = parse_strict_int(raw_target_id)
        if target_id is None:
            errors.append("invalid_filter")
        else:
            # A reschedule keeps the old visit id in old_value.
            where.append(
                "(e.target_id = %s OR (e.action = 'appointment.reschedule' AND e.old_value = %s))"
            )
            args.extend([target_id, target_id])
            filters["target_id"] = target_id

    from_day, to_day, range_errors = date_range(request)
    errors.extend(range_errors)
    range_from, range_to = range_bounds(from_day, to_day)
    if range_from is not None:
        where.append("e.created_at >= %s AND e.created_at < %s")
        args.extend([range_from, range_to])
        if params.get("from"):
            filters["from"] = from_day.isoformat()
        if params.get("to"):
            filters["to"] = to_day.isoformat()

    raw_before = params.get("before_id", "")
    before_id = None
    if raw_before:
        before_id = parse_strict_int(raw_before, min_value=1, max_value=AUDIT_ID_MAX)
        if before_id is None:
            errors.append("invalid_filter")

    # Journal the view first; if that fails, show nothing (503, fail closed).
    if not _record_audit_view(admin_user, filters):
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "request": request,
                "role": admin_user["role"],
                "title": "Audit log unavailable",
                "message": AUDIT_VIEW_UNAVAILABLE,
            },
            status_code=503,
            headers={"Cache-Control": "no-store"},
        )

    conn = db_as(admin_user)
    cur = conn.cursor()
    events = []
    has_next = False
    if actor_email is not None:
        cur.execute("SELECT id FROM users WHERE lower(email) = %s", (actor_email,))
        actor_row = cur.fetchone()
        if actor_row is None:
            actor_missing = True
        else:
            where.append("e.actor_user_id = %s")
            args.append(actor_row[0])
    if before_id is not None:
        where.append("e.id < %s")
        args.append(before_id)
    if not actor_missing:
        cur.execute(
            """
            SELECT e.id, e.created_at, u.email, e.actor_role, e.action,
                   e.target_type, e.target_id, e.reason, e.source,
                   e.old_value, e.new_value
            FROM audit_events e
            LEFT JOIN users u ON u.id = e.actor_user_id
            WHERE """
            + (" AND ".join(where) if where else "TRUE")
            + """
            ORDER BY e.id DESC
            LIMIT %s
            """,
            [*args, AUDIT_PAGE_SIZE + 1],
        )
        rows = cur.fetchall()
        has_next = len(rows) > AUDIT_PAGE_SIZE
        events = [
            {
                "id": row[0],
                "created_at": row[1],
                "actor_email": row[2],
                "actor_role": row[3],
                "action": row[4],
                "target_type": row[5],
                "target_id": row[6],
                "reason": row[7],
                "source": row[8],
                "old_value": row[9],
                "new_value": row[10],
                "view_filters": (
                    audit_view_filter_names(row[6]) if row[4] == "audit.view" else None
                ),
            }
            for row in rows[:AUDIT_PAGE_SIZE]
        ]
    cur.close()
    conn.close()
    # only for an admin (require_user above); the file is read-only for the api
    integrity = read_banner(STATUS_PATH, time.time(), AUDIT_ANCHOR_INTERVAL, AUDIT_FULL_CHECK_EVERY)
    return templates.TemplateResponse(
        request,
        "admin_audit.html",
        {
            "request": request,
            "role": admin_user["role"],
            "integrity": integrity,
            "events": events,
            "errors": errors,
            "filters": filters,
            "actions": AUDIT_ACTIONS,
            "action_prefixes": AUDIT_ACTION_PREFIXES,
            "actor_roles": AUDIT_ACTOR_ROLES,
            "target_types": AUDIT_TARGET_TYPES,
            "older_page": before_id is not None,
            "newest_url": url_with("/admin/audit", filters),
            "next_url": (
                url_with("/admin/audit", {**filters, "before_id": events[-1]["id"]})
                if has_next
                else None
            ),
        },
        headers={"Cache-Control": "no-store"},
    )
