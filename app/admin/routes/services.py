"""Admin services: create, edit, (de)activate, delete; service doctors."""

from typing import List

import psycopg2
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from db import (
    MAX_SLOT_MINUTES,
    NAME_MAX_LENGTH,
    SERVICE_BUFFER_MAX,
    SERVICE_DURATION_MAX,
    SERVICE_DURATION_MIN,
    clean_label,
    db_as,
    parse_strict_int,
    record_audit_event,
    templates,
)
from routes.auth.access import require_user


router = APIRouter()


@router.get("/admin/services")
def admin_services(request: Request):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    conn = db_as(admin_user)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT svc.id, svc.name, svc.duration_minutes, svc.buffer_minutes,
               svc.active, count(s.id)
        FROM services svc
        LEFT JOIN slots s ON s.service_id = svc.id
        GROUP BY svc.id
        ORDER BY svc.name, svc.id
        """
    )
    services = [
        {
            "id": row[0],
            "name": row[1],
            "duration_minutes": row[2],
            "buffer_minutes": row[3],
            "active": row[4],
            "slot_count": row[5],
        }
        for row in cur.fetchall()
    ]
    cur.execute(
        """
        SELECT d.id, d.full_name
        FROM doctors d
        ORDER BY d.full_name, d.id
        """
    )
    doctors = [{"id": row[0], "full_name": row[1]} for row in cur.fetchall()]
    cur.execute("SELECT doctor_id, service_id FROM doctor_services")
    assigned_doctors = {}
    for doctor_id, service_id in cur.fetchall():
        assigned_doctors.setdefault(service_id, []).append(doctor_id)
    for service in services:
        service["doctor_ids"] = assigned_doctors.get(service["id"], [])
    cur.close()
    conn.close()
    return templates.TemplateResponse(
        request,
        "admin_services.html",
        {
            "request": request,
            "role": admin_user["role"],
            "services": services,
            "doctors": doctors,
            "created": request.query_params.get("created"),
            "updated": request.query_params.get("updated"),
            "activation": request.query_params.get("activation"),
            "deleted": request.query_params.get("deleted"),
            "error": request.query_params.get("error"),
        },
    )


def _validate_service_details(name: str, duration: str, buffer: str):
    cleaned_name = clean_label(name, max_length=NAME_MAX_LENGTH)
    duration_minutes = parse_strict_int(
        duration, min_value=SERVICE_DURATION_MIN, max_value=SERVICE_DURATION_MAX
    )
    buffer_minutes = parse_strict_int(
        buffer, min_value=0, max_value=SERVICE_BUFFER_MAX
    )
    if (
        cleaned_name is None
        or duration_minutes is None
        or buffer_minutes is None
        or duration_minutes + buffer_minutes > MAX_SLOT_MINUTES
    ):
        return None
    return cleaned_name, duration_minutes, buffer_minutes


def _parse_doctor_ids(raw_ids: List[str]):
    doctor_ids = []
    for raw_id in raw_ids:
        doctor_id = parse_strict_int(raw_id, min_value=1)
        if doctor_id is None or doctor_id in doctor_ids:
            return None
        doctor_ids.append(doctor_id)
    return doctor_ids


def _valid_service_doctors(cur, doctor_ids):
    if not doctor_ids:
        return True
    cur.execute(
        "SELECT count(*) FROM doctors WHERE id = ANY(%s)",
        (doctor_ids,),
    )
    return cur.fetchone()[0] == len(doctor_ids)


def _replace_service_doctors(cur, service_id, doctor_ids):
    cur.execute("DELETE FROM doctor_services WHERE service_id = %s", (service_id,))
    for doctor_id in doctor_ids:
        cur.execute(
            """
            INSERT INTO doctor_services (doctor_id, service_id)
            VALUES (%s, %s)
            """,
            (doctor_id, service_id),
        )


def _future_appointments_for_removed_service_doctors(cur, service_id, doctor_ids):
    cur.execute(
        """
        SELECT d.full_name, count(a.id)
        FROM doctor_services ds
        JOIN doctors d ON d.id = ds.doctor_id
        JOIN slots s
          ON s.doctor_id = ds.doctor_id AND s.service_id = ds.service_id
        JOIN appointments a
          ON a.slot_id = s.id
         AND a.status = 'scheduled'
         AND a.starts_at > CURRENT_TIMESTAMP
        WHERE ds.service_id = %s
          AND NOT (ds.doctor_id = ANY(%s::int[]))
        GROUP BY d.id, d.full_name
        ORDER BY d.full_name
        """,
        (service_id, doctor_ids),
    )
    return cur.fetchall()


@router.post("/admin/services")
def create_service(
    request: Request,
    name: str = Form(...),
    duration_minutes: str = Form(...),
    buffer_minutes: str = Form("0"),
    doctor_ids: List[str] = Form([]),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    service = _validate_service_details(name, duration_minutes, buffer_minutes)
    parsed_doctor_ids = _parse_doctor_ids(doctor_ids)
    if service is None or parsed_doctor_ids is None:
        return RedirectResponse("/admin/services?error=invalid_service", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                if not _valid_service_doctors(cur, parsed_doctor_ids):
                    return RedirectResponse(
                        "/admin/services?error=invalid_doctor", status_code=303
                    )
                cur.execute(
                    """
                    INSERT INTO services (name, duration_minutes, buffer_minutes)
                    VALUES (%s, %s, %s)
                    RETURNING id
                    """,
                    service,
                )
                service_id = cur.fetchone()[0]
                _replace_service_doctors(cur, service_id, parsed_doctor_ids)
                record_audit_event(cur, "service.create", "service", service_id)
    except psycopg2.errors.UniqueViolation:
        return RedirectResponse("/admin/services?error=name_exists", status_code=303)
    except psycopg2.errors.CheckViolation:
        return RedirectResponse("/admin/services?error=invalid_service", status_code=303)
    finally:
        conn.close()
    return RedirectResponse("/admin/services?created=1", status_code=303)


@router.post("/admin/services/{service_id}")
def update_service(
    request: Request,
    service_id: str,
    name: str = Form(...),
    duration_minutes: str = Form(...),
    buffer_minutes: str = Form("0"),
    doctor_ids: List[str] = Form([]),
):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_service_id = parse_strict_int(service_id, min_value=1)
    service = _validate_service_details(name, duration_minutes, buffer_minutes)
    parsed_doctor_ids = _parse_doctor_ids(doctor_ids)
    if parsed_service_id is None:
        return RedirectResponse("/admin/services?error=service_not_found", status_code=303)
    if service is None or parsed_doctor_ids is None:
        return RedirectResponse("/admin/services?error=invalid_service", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                if not _valid_service_doctors(cur, parsed_doctor_ids):
                    return RedirectResponse(
                        "/admin/services?error=invalid_doctor", status_code=303
                    )
                cur.execute(
                    "SELECT id FROM services WHERE id = %s",
                    (parsed_service_id,),
                )
                if cur.fetchone() is None:
                    return RedirectResponse(
                        "/admin/services?error=service_not_found", status_code=303
                    )
                affected_appointments = _future_appointments_for_removed_service_doctors(
                    cur, parsed_service_id, parsed_doctor_ids
                )
                if affected_appointments:
                    count = sum(row[1] for row in affected_appointments)
                    return RedirectResponse(
                        f"/admin/services?error=future_appointments&count={count}",
                        status_code=303,
                    )
                cur.execute(
                    """
                    UPDATE services
                    SET name = %s, duration_minutes = %s, buffer_minutes = %s
                    WHERE id = %s
                    """,
                    (*service, parsed_service_id),
                )
                if cur.rowcount == 0:
                    return RedirectResponse(
                        "/admin/services?error=service_not_found", status_code=303
                    )
                _replace_service_doctors(cur, parsed_service_id, parsed_doctor_ids)
                record_audit_event(
                    cur, "service.update", "service", parsed_service_id
                )
    except psycopg2.errors.UniqueViolation:
        return RedirectResponse("/admin/services?error=name_exists", status_code=303)
    except psycopg2.errors.CheckViolation:
        return RedirectResponse("/admin/services?error=invalid_service", status_code=303)
    finally:
        conn.close()
    return RedirectResponse("/admin/services?updated=1", status_code=303)


def _set_service_active(request: Request, service_id: str, active: bool):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_service_id = parse_strict_int(service_id, min_value=1)
    if parsed_service_id is None:
        return RedirectResponse("/admin/services?error=service_not_found", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE services SET active = %s WHERE id = %s",
                    (active, parsed_service_id),
                )
                if cur.rowcount == 0:
                    return RedirectResponse(
                        "/admin/services?error=service_not_found", status_code=303
                    )
                record_audit_event(
                    cur,
                    "service.activate" if active else "service.deactivate",
                    "service",
                    parsed_service_id,
                )
    finally:
        conn.close()
    return RedirectResponse(
        f"/admin/services?activation={'activated' if active else 'deactivated'}",
        status_code=303,
    )


@router.post("/admin/services/{service_id}/deactivate")
def deactivate_service(request: Request, service_id: str):
    return _set_service_active(request, service_id, False)


@router.post("/admin/services/{service_id}/activate")
def activate_service(request: Request, service_id: str):
    return _set_service_active(request, service_id, True)


@router.post("/admin/services/{service_id}/delete")
def delete_service(request: Request, service_id: str):
    admin_user, denied = require_user(request, "admin")
    if denied:
        return denied
    parsed_service_id = parse_strict_int(service_id, min_value=1)
    if parsed_service_id is None:
        return RedirectResponse("/admin/services?error=service_not_found", status_code=303)
    conn = db_as(admin_user)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM services svc
                    WHERE svc.id = %s
                      AND NOT EXISTS (
                          SELECT 1 FROM slots s WHERE s.service_id = svc.id
                      )
                    """,
                    (parsed_service_id,),
                )
                if cur.rowcount == 0:
                    return RedirectResponse(
                        "/admin/services?error=service_in_use", status_code=303
                    )
                record_audit_event(
                    cur, "service.delete", "service", parsed_service_id
                )
    finally:
        conn.close()
    return RedirectResponse("/admin/services?deleted=1", status_code=303)
