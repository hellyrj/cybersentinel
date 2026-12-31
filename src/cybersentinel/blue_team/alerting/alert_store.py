
"""Persistent SQLite storage for security alerts and investigations."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cybersentinel.shared.validation import validate_record


class SQLiteAlertStore:
    """Persist alerts and their investigation records using SQLite."""

    VALID_STATUSES = {
        "new",
        "investigating",
        "resolved",
        "false_positive",
    }

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)

        if self.database_path != ":memory:":
            path = Path(self.database_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            self.database_path = str(path)

        self._connection = sqlite3.connect(self.database_path)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")

        self._create_tables()

    def _create_tables(self) -> None:
        """Create tables and migrate existing databases."""

        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id TEXT PRIMARY KEY,
                    severity TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new'
                        CHECK (
                            status IN (
                                'new',
                                'investigating',
                                'resolved',
                                'false_positive'
                            )
                        ),
                    assigned_to TEXT,
                    created_at TEXT NOT NULL DEFAULT (
                        strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    ),
                    updated_at TEXT NOT NULL DEFAULT (
                        strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    ),
                    alert_json TEXT NOT NULL,
                    deduplication_key TEXT
                )
                """
            )

            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_notes (
                    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (
                        strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    ),
                    FOREIGN KEY (alert_id)
                        REFERENCES security_alerts(alert_id)
                        ON DELETE CASCADE
                )
                """
            )

            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_status_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    previous_status TEXT,
                    new_status TEXT NOT NULL,
                    changed_by TEXT NOT NULL,
                    changed_at TEXT NOT NULL DEFAULT (
                        strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    ),
                    FOREIGN KEY (alert_id)
                        REFERENCES security_alerts(alert_id)
                        ON DELETE CASCADE
                )
                """
            )

            # Migrate databases created before deduplication was introduced.
            columns = {
                row["name"]
                for row in self._connection.execute(
                    "PRAGMA table_info(security_alerts)"
                ).fetchall()
            }

            if "deduplication_key" not in columns:
                self._connection.execute(
                    """
                    ALTER TABLE security_alerts
                    ADD COLUMN deduplication_key TEXT
                    """
                )

            # Enforce uniqueness only for non-null keys.
            self._connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS
                idx_alerts_deduplication_key
                ON security_alerts(deduplication_key)
                WHERE deduplication_key IS NOT NULL
                """
            )

            # Performance indexes.
            indexes = [
                (
                    "idx_alerts_severity",
                    "security_alerts(severity)",
                ),
                (
                    "idx_alerts_status",
                    "security_alerts(status)",
                ),
                (
                    "idx_alerts_rule_id",
                    "security_alerts(rule_id)",
                ),
                (
                    "idx_alerts_detected_at",
                    "security_alerts(detected_at)",
                ),
                (
                    "idx_notes_alert_id",
                    "alert_notes(alert_id)",
                ),
                (
                    "idx_history_alert_id",
                    "alert_status_history(alert_id)",
                ),
            ]

            for index_name, columns_sql in indexes:
                self._connection.execute(
                    f"CREATE INDEX IF NOT EXISTS {index_name} "
                    f"ON {columns_sql}"
                )

    def store_alert(
        self,
        alert: dict[str, Any],
        deduplication_key: str | None = None,
    ) -> bool:
        """
        Store one schema-valid alert.

        Returns True if inserted, False if the alert ID or
        deduplication key already exists.
        """

        validate_record("alert", alert)

        if deduplication_key is not None:
            if not isinstance(deduplication_key, str):
                raise TypeError(
                    "deduplication_key must be a string or None."
                )

            if not deduplication_key.strip():
                raise ValueError(
                    "deduplication_key cannot be empty."
                )

        record = (
            alert["alert_id"],
            alert["severity"],
            alert["rule_id"],
            alert["detected_at"],
            deduplication_key,
            json.dumps(alert, separators=(",", ":")),
        )

        with self._connection:
            cursor = self._connection.execute(
                """
                INSERT OR IGNORE INTO security_alerts (
                    alert_id,
                    severity,
                    rule_id,
                    detected_at,
                    deduplication_key,
                    alert_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                record,
            )

            inserted = cursor.rowcount == 1

            if inserted:
                self._connection.execute(
                    """
                    INSERT INTO alert_status_history (
                        alert_id,
                        previous_status,
                        new_status,
                        changed_by
                    )
                    VALUES (?, NULL, 'new', 'system')
                    """,
                    (alert["alert_id"],),
                )

        return inserted

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        """Retrieve an alert and its workflow metadata."""

        row = self._connection.execute(
            """
            SELECT
                alert_json,
                status,
                assigned_to,
                created_at,
                updated_at
            FROM security_alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        ).fetchone()

        if row is None:
            return None

        return {
            "alert": json.loads(row["alert_json"]),
            "status": row["status"],
            "assigned_to": row["assigned_to"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def update_status(
        self,
        alert_id: str,
        new_status: str,
        changed_by: str,
    ) -> bool:
        """
        Update an alert's investigation status.

        Returns False if the status is unchanged.
        Raises ValueError for invalid status or identity.
        Raises LookupError if the alert does not exist.
        """

        if not isinstance(new_status, str) or new_status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid alert status: {new_status}")

        if not isinstance(changed_by, str) or not changed_by.strip():
            raise ValueError("changed_by must be a non-empty string.")

        with self._connection:
            row = self._connection.execute(
                """
                SELECT status
                FROM security_alerts
                WHERE alert_id = ?
                """,
                (alert_id,),
            ).fetchone()

            if row is None:
                raise LookupError(f"Alert not found: {alert_id}")

            previous_status = row["status"]

            if previous_status == new_status:
                return False

            self._connection.execute(
                """
                UPDATE security_alerts
                SET status = ?,
                    updated_at = strftime(
                        '%Y-%m-%dT%H:%M:%fZ',
                        'now'
                    )
                WHERE alert_id = ?
                """,
                (new_status, alert_id),
            )

            self._connection.execute(
                """
                INSERT INTO alert_status_history (
                    alert_id,
                    previous_status,
                    new_status,
                    changed_by
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    alert_id,
                    previous_status,
                    new_status,
                    changed_by.strip(),
                ),
            )

        return True

    def get_status_history(
        self,
        alert_id: str,
    ) -> list[dict[str, Any]]:
        """Return the chronological status history of an alert."""

        rows = self._connection.execute(
            """
            SELECT
                previous_status,
                new_status,
                changed_by,
                changed_at
            FROM alert_status_history
            WHERE alert_id = ?
            ORDER BY history_id ASC
            """,
            (alert_id,),
        ).fetchall()

        return [
            {
                "previous_status": row["previous_status"],
                "new_status": row["new_status"],
                "changed_by": row["changed_by"],
                "changed_at": row["changed_at"],
            }
            for row in rows
        ]

    def assign_alert(
        self,
        alert_id: str,
        assigned_to: str | None,
    ) -> bool:
        """Assign an alert to an analyst or remove its assignment."""

        if assigned_to is not None:
            if not isinstance(assigned_to, str) or not assigned_to.strip():
                raise ValueError(
                    "assigned_to must be a non-empty string or None."
                )
            assigned_to = assigned_to.strip()

        with self._connection:
            cursor = self._connection.execute(
                """
                UPDATE security_alerts
                SET assigned_to = ?,
                    updated_at = strftime(
                        '%Y-%m-%dT%H:%M:%fZ',
                        'now'
                    )
                WHERE alert_id = ?
                """,
                (assigned_to, alert_id),
            )

            if cursor.rowcount == 0:
                raise LookupError(f"Alert not found: {alert_id}")

        return True

    def add_note(
        self,
        alert_id: str,
        author: str,
        content: str,
    ) -> int:
        """Add an investigation note to an existing alert."""

        if not isinstance(author, str) or not author.strip():
            raise ValueError("Note author must be a non-empty string.")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Note content must be a non-empty string.")

        with self._connection:
            cursor = self._connection.execute(
                """
                INSERT INTO alert_notes (
                    alert_id,
                    author,
                    content
                )
                SELECT ?, ?, ?
                WHERE EXISTS (
                    SELECT 1
                    FROM security_alerts
                    WHERE alert_id = ?
                )
                """,
                (
                    alert_id,
                    author.strip(),
                    content.strip(),
                    alert_id,
                ),
            )

            if cursor.rowcount == 0:
                raise LookupError(f"Alert not found: {alert_id}")

            return cursor.lastrowid

    def get_notes(
        self,
        alert_id: str,
    ) -> list[dict[str, Any]]:
        """Retrieve investigation notes for an alert."""

        rows = self._connection.execute(
            """
            SELECT note_id, author, content, created_at
            FROM alert_notes
            WHERE alert_id = ?
            ORDER BY note_id ASC
            """,
            (alert_id,),
        ).fetchall()

        return [
            {
                "note_id": row["note_id"],
                "author": row["author"],
                "content": row["content"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    @staticmethod
    def _normalize_filter_timestamp(value: str, field: str) -> str:
        """Validate and normalize a timezone-aware timestamp."""

        if not isinstance(value, str):
            raise ValueError(f"{field} must be a timestamp string.")

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError(f"Invalid {field} timestamp.") from exc

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{field} must include a timezone.")

        return (
            parsed.astimezone(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

    def query_alerts(
        self,
        severity: str | None = None,
        status: str | None = None,
        rule_id: str | None = None,
        detected_after: str | None = None,
        detected_before: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Retrieve alerts using optional filters and pagination."""

        valid_severities = {"low", "medium", "high", "critical"}

        if severity is not None:
            if not isinstance(severity, str) or severity not in valid_severities:
                raise ValueError(f"Invalid severity: {severity}")

        if status is not None:
            if not isinstance(status, str) or status not in self.VALID_STATUSES:
                raise ValueError(f"Invalid status: {status}")

        if rule_id is not None:
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError("rule_id must be a non-empty string.")

        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")

        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")

        conditions = []
        parameters = []

        if severity is not None:
            conditions.append("severity = ?")
            parameters.append(severity)

        if status is not None:
            conditions.append("status = ?")
            parameters.append(status)

        if rule_id is not None:
            conditions.append("rule_id = ?")
            parameters.append(rule_id.strip())

        if detected_after is not None:
            detected_after = self._normalize_filter_timestamp(
                detected_after,
                "detected_after",
            )
            conditions.append(
                "julianday(detected_at) >= julianday(?)"
            )
            parameters.append(detected_after)

        if detected_before is not None:
            detected_before = self._normalize_filter_timestamp(
                detected_before,
                "detected_before",
            )
            conditions.append(
                "julianday(detected_at) <= julianday(?)"
            )
            parameters.append(detected_before)

        if detected_after is not None and detected_before is not None:
            if detected_after > detected_before:
                raise ValueError(
                    "detected_after cannot be later than detected_before."
                )

        query = """
            SELECT
                alert_json,
                status,
                assigned_to,
                created_at,
                updated_at
            FROM security_alerts
        """

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += """
            ORDER BY detected_at DESC, alert_id ASC
            LIMIT ? OFFSET ?
        """

        parameters.extend([limit, offset])

        rows = self._connection.execute(
            query,
            parameters,
        ).fetchall()

        return [
            {
                "alert": json.loads(row["alert_json"]),
                "status": row["status"],
                "assigned_to": row["assigned_to"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    def count_alerts(self) -> int:
        """Return the total number of stored alerts."""

        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM security_alerts"
        ).fetchone()

        return row["total"]

    def close(self) -> None:
        """Close the database connection."""

        self._connection.close()

    def __enter__(self) -> "SQLiteAlertStore":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
