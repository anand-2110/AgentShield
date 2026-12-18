# SQL and database storage.
import json
import sqlite3
from datetime import datetime

try:
    from .action import AgentAction
except ImportError:
    from action import AgentAction


VALID_INCIDENT_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "RESOLVED",
    "FALSE_POSITIVE",
}


class EventStorage:
    def __init__(self, database_file="agentshield.db"):
        self.database_file = database_file
        self._initialize_database()

    def _initialize_database(self):
        connection = sqlite3.connect(self.database_file)

        try:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    result TEXT NOT NULL
                )
            """)

            # Upgrade existing databases without deleting stored events.
            columns = {
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(events)"
                ).fetchall()
            }

            if "incident_id" not in columns:
                connection.execute(
                    "ALTER TABLE events ADD COLUMN incident_id TEXT"
                )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    run_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    denied_count INTEGER NOT NULL,
                    incident_risk INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    description TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    risk_factors_json TEXT NOT NULL,
                    correlations_json TEXT NOT NULL,
                    PRIMARY KEY (run_id, incident_id)
                )
            """)

            connection.commit()
        finally:
            connection.close()

    def _deserialize_incident_row(self, row):
        item = dict(row)
        item["findings"] = json.loads(item.pop("findings_json"))
        item["risk_factors"] = json.loads(item.pop("risk_factors_json"))
        item["correlations"] = json.loads(item.pop("correlations_json"))
        return item

    def save_event(self, run_id, action, incident_id=None):
        connection = sqlite3.connect(self.database_file)

        try:
            connection.execute("""
                INSERT INTO events (
                    run_id,
                    agent_name,
                    action_type,
                    resource,
                    timestamp,
                    result,
                    incident_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                run_id,
                action.agent_name,
                action.action_type,
                action.resource,
                action.timestamp.isoformat(),
                action.result,
                incident_id,
            ))

            connection.commit()
        finally:
            connection.close()

    def save_incident(
        self,
        run_id,
        incident,
        summary=None,
        correlations=None,
    ):
        """Save or update an evaluated incident and its findings."""
        if not run_id:
            raise ValueError("run_id is required.")

        if incident.status not in VALID_INCIDENT_STATUSES:
            raise ValueError(
                f"Invalid incident status: {incident.status}"
            )

        event_count = len(incident.events)
        denied_count = sum(
            event.result == "DENIED"
            for event in incident.events
        )
        description = (
            summary.get("description", "")
            if isinstance(summary, dict)
            else ""
        )

        connection = sqlite3.connect(self.database_file)

        try:
            connection.execute("""
                INSERT INTO incidents (
                    run_id,
                    incident_id,
                    agent_name,
                    start_time,
                    end_time,
                    event_count,
                    denied_count,
                    incident_risk,
                    severity,
                    status,
                    description,
                    findings_json,
                    risk_factors_json,
                    correlations_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, incident_id) DO UPDATE SET
                    agent_name = excluded.agent_name,
                    start_time = excluded.start_time,
                    end_time = excluded.end_time,
                    event_count = excluded.event_count,
                    denied_count = excluded.denied_count,
                    incident_risk = excluded.incident_risk,
                    severity = excluded.severity,
                    status = excluded.status,
                    description = excluded.description,
                    findings_json = excluded.findings_json,
                    risk_factors_json = excluded.risk_factors_json,
                    correlations_json = excluded.correlations_json
            """, (
                run_id,
                incident.incident_id,
                incident.agent_name,
                incident.start_time.isoformat(),
                incident.end_time.isoformat(),
                event_count,
                denied_count,
                incident.incident_risk,
                incident.severity,
                incident.status,
                description,
                json.dumps(incident.findings),
                json.dumps(incident.risk_factors),
                json.dumps(correlations or []),
            ))

            connection.commit()
        finally:
            connection.close()

    def get_incident(self, incident_id, run_id):
        """Return one stored incident record, or None if not persisted."""
        if not incident_id or not run_id:
            raise ValueError("Both incident_id and run_id are required.")

        connection = sqlite3.connect(self.database_file)
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute("""
                SELECT *
                FROM incidents
                WHERE incident_id = ?
                  AND run_id = ?
            """, (incident_id, run_id))

            row = cursor.fetchone()
            return self._deserialize_incident_row(row) if row else None
        finally:
            connection.close()

    def get_stored_incidents(
        self,
        agent_name=None,
        run_id=None,
        status=None,
        severity=None,
        denied_only=False,
    ):
        """Return persisted incidents with optional filters."""
        if status is not None and status not in VALID_INCIDENT_STATUSES:
            raise ValueError(f"Invalid incident status: {status}")

        connection = sqlite3.connect(self.database_file)
        connection.row_factory = sqlite3.Row

        try:
            query = """
                SELECT *
                FROM incidents
                WHERE 1 = 1
            """
            parameters = []

            if agent_name:
                query += " AND agent_name = ?"
                parameters.append(agent_name)

            if run_id:
                query += " AND run_id = ?"
                parameters.append(run_id)

            if status:
                query += " AND status = ?"
                parameters.append(status)

            if severity:
                query += " AND severity = ?"
                parameters.append(severity)

            if denied_only:
                query += " AND denied_count > 0"

            query += " ORDER BY end_time DESC, run_id, incident_id"

            cursor = connection.execute(query, parameters)
            return [
                self._deserialize_incident_row(row)
                for row in cursor.fetchall()
            ]
        finally:
            connection.close()

    def update_incident_status(self, incident_id, run_id, new_status):
        """Update triage status for a persisted incident; returns True if found."""
        if not incident_id or not run_id:
            raise ValueError("Both incident_id and run_id are required.")

        if new_status not in VALID_INCIDENT_STATUSES:
            raise ValueError(f"Invalid incident status: {new_status}")

        connection = sqlite3.connect(self.database_file)

        try:
            cursor = connection.execute("""
                UPDATE incidents
                SET status = ?
                WHERE incident_id = ?
                  AND run_id = ?
            """, (new_status, incident_id, run_id))

            connection.commit()
            return cursor.rowcount > 0
        finally:
            connection.close()

    def get_events(
        self,
        agent_name=None,
        run_id=None,
        exclude_run_id=None,
        since=None,
    ):
        connection = sqlite3.connect(self.database_file)

        try:
            if agent_name and run_id:
                cursor = connection.execute("""
                    SELECT agent_name, action_type, resource, timestamp, result
                    FROM events
                    WHERE agent_name = ?
                      AND run_id = ?
                    ORDER BY id
                """, (agent_name, run_id))

            elif agent_name and exclude_run_id:
                cursor = connection.execute("""
                    SELECT agent_name, action_type, resource, timestamp, result
                    FROM events
                    WHERE agent_name = ?
                      AND run_id != ?
                    ORDER BY id
                """, (agent_name, exclude_run_id))

            elif agent_name:
                cursor = connection.execute("""
                    SELECT agent_name, action_type, resource, timestamp, result
                    FROM events
                    WHERE agent_name = ?
                    ORDER BY id
                """, (agent_name,))

            elif run_id:
                cursor = connection.execute("""
                    SELECT agent_name, action_type, resource, timestamp, result
                    FROM events
                    WHERE run_id = ?
                    ORDER BY id
                """, (run_id,))

            else:
                cursor = connection.execute("""
                    SELECT agent_name, action_type, resource, timestamp, result
                    FROM events
                    ORDER BY id
                """)

            rows = cursor.fetchall()
        finally:
            connection.close()

        events = [
            AgentAction(
                agent_name=row[0],
                action_type=row[1],
                resource=row[2],
                timestamp=datetime.fromisoformat(row[3]),
                result=row[4],
            )
            for row in rows
        ]

        if since is not None:
            events = [
                event
                for event in events
                if event.timestamp >= since
            ]

        return events

    def get_event_runs(
        self,
        agent_name=None,
        exclude_run_id=None,
        since=None,
    ):
        connection = sqlite3.connect(self.database_file)

        try:
            query = """
                SELECT run_id, agent_name, action_type, resource, timestamp, result
                FROM events
                WHERE 1 = 1
            """
            parameters = []

            if agent_name:
                query += " AND agent_name = ?"
                parameters.append(agent_name)

            if exclude_run_id:
                query += " AND run_id != ?"
                parameters.append(exclude_run_id)

            query += " ORDER BY run_id, id"

            cursor = connection.execute(query, parameters)
            rows = cursor.fetchall()
        finally:
            connection.close()

        runs = {}

        for row in rows:
            run_id = row[0]

            event = AgentAction(
                agent_name=row[1],
                action_type=row[2],
                resource=row[3],
                timestamp=datetime.fromisoformat(row[4]),
                result=row[5],
            )

            if since is not None and event.timestamp < since:
                continue

            if run_id not in runs:
                runs[run_id] = []

            runs[run_id].append(event)

        return list(runs.values())

    def get_event_records(self, run_id=None):
        connection = sqlite3.connect(self.database_file)
        connection.row_factory = sqlite3.Row

        try:
            if run_id is not None:
                cursor = connection.execute("""
                    SELECT *
                    FROM events
                    WHERE run_id = ?
                    ORDER BY id
                """, (run_id,))
            else:
                cursor = connection.execute("""
                    SELECT *
                    FROM events
                    ORDER BY id
                """)

            return [dict(row) for row in cursor.fetchall()]
        finally:
            connection.close()

    def get_incident_summaries(
        self,
        agent_name=None,
        run_id=None,
        denied_only=False,
    ):
        """Return historical incident summaries with optional filters."""
        connection = sqlite3.connect(self.database_file)
        connection.row_factory = sqlite3.Row

        try:
            query = """
                SELECT
                    run_id,
                    incident_id,
                    agent_name,
                    MIN(timestamp) AS start_time,
                    MAX(timestamp) AS end_time,
                    COUNT(*) AS event_count,
                    SUM(
                        CASE WHEN result = 'DENIED'
                        THEN 1 ELSE 0 END
                    ) AS denied_count
                FROM events
                WHERE incident_id IS NOT NULL
            """

            parameters = []

            if agent_name:
                query += " AND agent_name = ?"
                parameters.append(agent_name)

            if run_id:
                query += " AND run_id = ?"
                parameters.append(run_id)

            query += """
                GROUP BY run_id, incident_id, agent_name
            """

            if denied_only:
                query += """
                    HAVING SUM(
                        CASE WHEN result = 'DENIED'
                        THEN 1 ELSE 0 END
                    ) > 0
                """

            query += " ORDER BY MAX(timestamp) DESC, run_id"

            cursor = connection.execute(query, parameters)
            return [dict(row) for row in cursor.fetchall()]
        finally:
            connection.close()

    def get_incident_records(self, incident_id, run_id):
        """Return the timeline for one incident in one run."""
        if not incident_id or not run_id:
            raise ValueError("Both incident_id and run_id are required.")

        connection = sqlite3.connect(self.database_file)
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute("""
                SELECT *
                FROM events
                WHERE incident_id = ?
                  AND run_id = ?
                ORDER BY timestamp, id
            """, (incident_id, run_id))

            return [dict(row) for row in cursor.fetchall()]
        finally:
            connection.close()