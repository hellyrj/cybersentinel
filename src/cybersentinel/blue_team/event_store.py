
"""SQLite storage for schema-validated network events."""

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable

from cybersentinel.shared.validation import validate_record


class SQLiteEventStore:
    """Persist and query network events using SQLite."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)

        if self.database_path != ":memory:":
            path = Path(self.database_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            self.database_path = str(path)

        self._connection = sqlite3.connect(self.database_path)
        self._connection.row_factory = sqlite3.Row

        self._create_tables()

    def _create_tables(self) -> None:
        """Create the event table and its indexes."""

        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS network_events (
                    event_id TEXT PRIMARY KEY,
                    capture_session_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    transport_protocol TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_json TEXT NOT NULL
                )
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_events_capture_session
                ON network_events(capture_session_id)
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_events_observed_at
                ON network_events(observed_at)
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_events_protocol
                ON network_events(transport_protocol)
                """
            )

            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_events_type
                ON network_events(event_type)
                """
            )

    def store_event(self, event: dict[str, Any]) -> bool:
        """
        Store one event.

        Returns True if inserted, False if its event_id already exists.
        """

        return self.store_events([event]) == 1

    def store_events(
        self,
        events: Iterable[dict[str, Any]],
    ) -> int:
        """
        Store multiple events in one transaction.

        Returns the number of newly inserted events.
        """

        records = []

        # Validate and serialize everything before opening the transaction.
        for event in events:
            validate_record("network_event", event)

            records.append(
                (
                    event["event_id"],
                    event["capture_session_id"],
                    event["observed_at"],
                    event["transport_protocol"],
                    event["event_type"],
                    json.dumps(event, separators=(",", ":")),
                )
            )

        if not records:
            return 0

        inserted_count = 0

        with self._connection:
            for record in records:
                cursor = self._connection.execute(
                    """
                    INSERT OR IGNORE INTO network_events (
                        event_id,
                        capture_session_id,
                        observed_at,
                        transport_protocol,
                        event_type,
                        event_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    record,
                )

                inserted_count += cursor.rowcount

        return inserted_count

    def query_events(
        self,
        *,
        capture_session_id: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        transport_protocol: str | None = None,
        event_type: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve events matching the supplied filters."""

        conditions = []
        parameters: list[Any] = []

        if capture_session_id is not None:
            conditions.append("capture_session_id = ?")
            parameters.append(capture_session_id)

        if start_time is not None:
            conditions.append("observed_at >= ?")
            parameters.append(start_time)

        if end_time is not None:
            conditions.append("observed_at <= ?")
            parameters.append(end_time)

        if transport_protocol is not None:
            conditions.append("transport_protocol = ?")
            parameters.append(transport_protocol)

        if event_type is not None:
            conditions.append("event_type = ?")
            parameters.append(event_type)

        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise ValueError("limit must be a positive integer")

        query = "SELECT event_json FROM network_events"

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY observed_at ASC, event_id ASC"

        if limit is not None:
            query += " LIMIT ?"
            parameters.append(limit)

        rows = self._connection.execute(
            query,
            parameters,
        ).fetchall()

        return [json.loads(row["event_json"]) for row in rows]

    def count_events(self) -> int:
        """Return the total number of stored events."""

        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM network_events"
        ).fetchone()

        return row["total"]

    def close(self) -> None:
        """Close the database connection."""

        self._connection.close()

    def __enter__(self) -> "SQLiteEventStore":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
