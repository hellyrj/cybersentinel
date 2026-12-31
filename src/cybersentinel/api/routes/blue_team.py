"""Read-only Blue Team event and alert endpoints."""

import json
import sqlite3
from pathlib import Path
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query


from cybersentinel.api import config


router = APIRouter(prefix="/api", tags=["Blue Team"])


def validate_time_range(
    start: datetime | None,
    end: datetime | None,
) -> None:
    """Validate timezone-aware timestamps and chronological order."""

    for name, value in (("start", start), ("end", end)):
        if value is not None and value.utcoffset() is None:
            raise HTTPException(
                status_code=422,
                detail=f"{name} timestamp must include a timezone.",
            )

    if start is not None and end is not None and start > end:
        raise HTTPException(
            status_code=422,
            detail="Start timestamp must not be later than end timestamp.",
        )


def open_readonly_database(path: Path) -> sqlite3.Connection:
    """Open an existing SQLite database without modifying it."""

    if not path.is_file():
        raise HTTPException(
            status_code=503,
            detail=f"Data source unavailable: {path.name}",
        )

    try:
        connection = sqlite3.connect(
            f"{path.as_uri()}?mode=ro",
            uri=True,
            timeout=5,
        )
        connection.row_factory = sqlite3.Row
        return connection

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Unable to open the configured database.",
        ) from exc


@router.get("/events")
def list_events(
    capture_session_id: UUID | None = None,
    transport_protocol: Literal["TCP", "UDP", "ICMP", "OTHER"] | None = None,
    event_type: Literal["tcp_packet", "udp_packet", "dns_query", "http_request", "other"] | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Retrieve network events with filtering and pagination."""

    validate_time_range(start_time, end_time)
    connection = open_readonly_database(config.EVENTS_DB)

    try:
        conditions = []
        parameters: list[Any] = []

        filters = {
            "capture_session_id": str(capture_session_id) if capture_session_id else None,
            "transport_protocol": transport_protocol,
            "event_type": event_type,
        }

        for column, value in filters.items():
            if value is not None:
                conditions.append(f"{column} = ?")
                parameters.append(value)

        if start_time is not None:
            conditions.append("julianday(observed_at) >= julianday(?)")
            parameters.append(start_time.isoformat())

        if end_time is not None:
            conditions.append("julianday(observed_at) <= julianday(?)")
            parameters.append(end_time.isoformat())

        where = (
            " WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        total = connection.execute(
            f"SELECT COUNT(*) FROM network_events{where}",
            parameters,
        ).fetchone()[0]

        rows = connection.execute(
            f"""
            SELECT event_json
            FROM network_events
            {where}
            ORDER BY observed_at DESC, event_id ASC
            LIMIT ? OFFSET ?
            """,
            [*parameters, limit, offset],
        ).fetchall()


        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "events": [
                json.loads(row["event_json"])
                for row in rows
            ],
        }

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Unable to query the network events database.",
        ) from exc

    finally:
        connection.close()


@router.get("/alerts")
def list_alerts(
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    status: Literal["new", "investigating", "resolved", "false_positive"] | None = None,
    rule_id: str | None = None,
    detected_after: datetime | None = None,
    detected_before: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Retrieve security alerts with investigation metadata."""

    validate_time_range(detected_after, detected_before)
    connection = open_readonly_database(config.ALERTS_DB)

    try:
        conditions = []
        parameters: list[Any] = []

        filters = {
            "severity": severity,
            "status": status,
            "rule_id": rule_id,
        }

        for column, value in filters.items():
            if value is not None:
                conditions.append(f"{column} = ?")
                parameters.append(value)

        if detected_after is not None:
            conditions.append("julianday(detected_at) >= julianday(?)")
            parameters.append(detected_after.isoformat())

        if detected_before is not None:
            conditions.append("julianday(detected_at) <= julianday(?)")
            parameters.append(detected_before.isoformat())

        where = (
            " WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        total = connection.execute(
            f"SELECT COUNT(*) FROM security_alerts{where}",
            parameters,
        ).fetchone()[0]

        rows = connection.execute(
            f"""
            SELECT
                alert_json,
                status,
                assigned_to,
                created_at,
                updated_at
            FROM security_alerts
            {where}
            ORDER BY detected_at DESC, alert_id ASC
            LIMIT ? OFFSET ?
            """,
            [*parameters, limit, offset],
        ).fetchall()


        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "alerts": [
                {
                    "alert": json.loads(row["alert_json"]),
                    "status": row["status"],
                    "assigned_to": row["assigned_to"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                }
                for row in rows
            ],
        }

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Unable to query the security alerts database.",
        ) from exc

    finally:
        connection.close()
