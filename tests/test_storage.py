
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from src.action import AgentAction
from src.storage import EventStorage
from src.incident import Incident


@pytest.fixture
def storage(tmp_path):
    """Use an isolated database for every test."""
    database_file = tmp_path / "test_agentshield.db"
    return EventStorage(database_file=str(database_file))


def make_action(
    agent_name="Test-Agent",
    action_type="FILE_READ",
    resource="/tmp/test.txt",
    result="ALLOWED",
):
    return AgentAction(
        agent_name=agent_name,
        action_type=action_type,
        resource=resource,
        timestamp=datetime(2026, 10, 25, 12, 0, 0),
        result=result,
    )


def test_save_event_with_incident_id(storage):
    action = make_action()

    storage.save_event(
        "run-test-001",
        action,
        incident_id="INC-0001",
    )

    records = storage.get_event_records("run-test-001")

    assert len(records) == 1
    assert records[0]["agent_name"] == "Test-Agent"
    assert records[0]["incident_id"] == "INC-0001"


def test_save_event_without_incident_id(storage):
    """Older calls without incident_id should remain supported."""
    action = make_action()

    storage.save_event("run-test-002", action)

    records = storage.get_event_records("run-test-002")

    assert len(records) == 1
    assert records[0]["incident_id"] is None


def test_events_are_separated_by_run_id(storage):
    storage.save_event(
        "run-A",
        make_action(agent_name="Agent-A"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-B",
        make_action(agent_name="Agent-B"),
        incident_id="INC-0002",
    )

    run_a = storage.get_event_records("run-A")
    run_b = storage.get_event_records("run-B")

    assert len(run_a) == 1
    assert len(run_b) == 1
    assert run_a[0]["agent_name"] == "Agent-A"
    assert run_b[0]["agent_name"] == "Agent-B"


def test_get_events_still_returns_agent_actions(storage):
    action = make_action()
    storage.save_event("run-test-003", action, incident_id="INC-0003")

    events = storage.get_events(run_id="run-test-003")

    assert len(events) == 1
    assert isinstance(events[0], AgentAction)
    assert events[0].agent_name == "Test-Agent"


def test_existing_database_gets_incident_id_column(tmp_path):
    """Adding the column must preserve existing event records."""
    database_file = tmp_path / "legacy_agentshield.db"

    # Simulate a database created before incident_id was added.
    with sqlite3.connect(database_file) as connection:
        connection.execute("""
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                action_type TEXT NOT NULL,
                resource TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                result TEXT NOT NULL
            )
        """)
        connection.execute("""
            INSERT INTO events (
                run_id, agent_name, action_type,
                resource, timestamp, result
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            "legacy-run",
            "Legacy-Agent",
            "FILE_READ",
            "/tmp/legacy.txt",
            "2026-10-24T10:00:00",
            "ALLOWED",
        ))

    # Initialization should migrate the existing database.
    storage = EventStorage(database_file=str(database_file))
    records = storage.get_event_records("legacy-run")

    assert len(records) == 1
    assert records[0]["agent_name"] == "Legacy-Agent"
    assert records[0]["incident_id"] is None


def test_get_incident_summaries_groups_by_run_and_incident(storage):
    """The same incident ID in separate runs must remain separate."""
    storage.save_event(
        "run-A",
        make_action(agent_name="Agent-A", result="DENIED"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-A",
        make_action(agent_name="Agent-A", result="ALLOWED"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-B",
        make_action(agent_name="Agent-B", result="DENIED"),
        incident_id="INC-0001",
    )

    summaries = storage.get_incident_summaries()

    assert len(summaries) == 2

    by_run = {item["run_id"]: item for item in summaries}

    assert by_run["run-A"]["incident_id"] == "INC-0001"
    assert by_run["run-A"]["agent_name"] == "Agent-A"
    assert by_run["run-A"]["event_count"] == 2
    assert by_run["run-A"]["denied_count"] == 1

    assert by_run["run-B"]["incident_id"] == "INC-0001"
    assert by_run["run-B"]["agent_name"] == "Agent-B"
    assert by_run["run-B"]["event_count"] == 1
    assert by_run["run-B"]["denied_count"] == 1


def test_get_incident_records_returns_only_matching_incident(storage):
    storage.save_event(
        "run-A",
        make_action(action_type="READ_DATABASE"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-A",
        make_action(action_type="READ_FILE", result="DENIED"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-A",
        make_action(action_type="NETWORK_CONNECT"),
        incident_id="INC-0002",
    )
    storage.save_event(
        "run-B",
        make_action(action_type="READ_FILE"),
        incident_id="INC-0001",
    )

    records = storage.get_incident_records("INC-0001", "run-A")

    assert len(records) == 2
    assert [r["action_type"] for r in records] == [
        "READ_DATABASE",
        "READ_FILE",
    ]
    assert all(r["incident_id"] == "INC-0001" for r in records)
    assert all(r["run_id"] == "run-A" for r in records)


def test_get_incident_records_returns_empty_for_unknown_incident(storage):
    records = storage.get_incident_records("INC-9999", "run-missing")

    assert records == []


@pytest.mark.parametrize(
    ("incident_id", "run_id"),
    [
        ("", "run-A"),
        ("INC-0001", ""),
        (None, "run-A"),
        ("INC-0001", None),
    ],
)
def test_get_incident_records_requires_both_ids(
    storage, incident_id, run_id
):
    with pytest.raises(ValueError):
        storage.get_incident_records(incident_id, run_id)



def test_get_incident_summaries_filters_by_agent(storage):
    storage.save_event(
        "run-A",
        make_action(agent_name="Database-Agent", result="DENIED"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-A",
        make_action(agent_name="Code-Agent", result="ALLOWED"),
        incident_id="INC-0002",
    )

    summaries = storage.get_incident_summaries(
        agent_name="Database-Agent"
    )

    assert len(summaries) == 1
    assert summaries[0]["agent_name"] == "Database-Agent"


def test_get_incident_summaries_filters_denied_only(storage):
    storage.save_event(
        "run-A",
        make_action(agent_name="Database-Agent", result="DENIED"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-A",
        make_action(agent_name="Code-Agent", result="ALLOWED"),
        incident_id="INC-0002",
    )

    summaries = storage.get_incident_summaries(denied_only=True)

    assert len(summaries) == 1
    assert summaries[0]["incident_id"] == "INC-0001"
    assert summaries[0]["denied_count"] > 0


def test_get_incident_summaries_filters_by_run(storage):
    storage.save_event(
        "run-A",
        make_action(agent_name="Agent-A"),
        incident_id="INC-0001",
    )
    storage.save_event(
        "run-B",
        make_action(agent_name="Agent-B"),
        incident_id="INC-0002",
    )

    summaries = storage.get_incident_summaries(run_id="run-A")

    assert len(summaries) == 1
    assert summaries[0]["run_id"] == "run-A"

def make_incident(
    incident_id="INC-0001",
    agent_name="Database-Agent",
    events=None,
    incident_risk=70,
    severity="HIGH",
    status="NEW",
    findings=None,
    risk_factors=None,
    start_time=datetime(2026, 10, 25, 12, 0, 0),
    end_time=datetime(2026, 10, 25, 12, 0, 10),
):
    return Incident(
        incident_id=incident_id,
        agent_name=agent_name,
        start_time=start_time,
        end_time=end_time,
        events=(
            events
            if events is not None
            else [make_action(agent_name=agent_name)]
        ),
        risk_factors=risk_factors if risk_factors is not None else [],
        findings=findings if findings is not None else [],
        incident_risk=incident_risk,
        severity=severity,
        status=status,
    )


def test_save_and_get_incident(storage):
    events = [
        make_action(
            agent_name="HR-Agent",
            action_type="READ_FILE",
            resource="payroll.csv",
            result="DENIED",
        ),
        make_action(
            agent_name="HR-Agent",
            action_type="READ_FILE",
            resource="candidate.pdf",
            result="ALLOWED",
        ),
    ]
    findings = [
        {
            "type": "SUSPICIOUS_DATA_FLOW",
            "severity": "HIGH",
            "confidence": 0.95,
        }
    ]
    risk_factors = [{"type": "POLICY_VIOLATION", "risk": 30}]
    correlations = [
        {
            "type": "CORRELATED_SUSPICIOUS_ACTIVITY",
            "rule": "policy_to_privilege",
            "risk_bonus": 20,
        }
    ]
    incident = make_incident(
        incident_id="INC-0001",
        agent_name="HR-Agent",
        events=events,
        incident_risk=85,
        severity="HIGH",
        findings=findings,
        risk_factors=risk_factors,
    )

    storage.save_incident(
        "run-inc-001",
        incident,
        summary={"description": "Sensitive file access followed by network activity."},
        correlations=correlations,
    )

    saved = storage.get_incident("INC-0001", "run-inc-001")

    assert saved is not None
    assert saved["run_id"] == "run-inc-001"
    assert saved["incident_id"] == "INC-0001"
    assert saved["agent_name"] == "HR-Agent"
    assert saved["start_time"] == "2026-10-25T12:00:00"
    assert saved["end_time"] == "2026-10-25T12:00:10"
    assert saved["event_count"] == 2
    assert saved["denied_count"] == 1
    assert saved["incident_risk"] == 85
    assert saved["severity"] == "HIGH"
    assert saved["status"] == "NEW"
    assert saved["description"] == (
        "Sensitive file access followed by network activity."
    )
    assert saved["findings"] == findings
    assert saved["risk_factors"] == risk_factors
    assert saved["correlations"] == correlations


def test_save_incident_requires_run_id(storage):
    with pytest.raises(ValueError):
        storage.save_incident("", make_incident())


def test_save_incident_rejects_invalid_status(storage):
    incident = make_incident(status="CLOSED")

    with pytest.raises(ValueError):
        storage.save_incident("run-inc-002", incident)


def test_save_incident_upserts_existing_record(storage):
    incident = make_incident(incident_risk=40, severity="MEDIUM", status="NEW")
    storage.save_incident("run-upsert", incident, summary={"description": "First"})

    incident.incident_risk = 90
    incident.severity = "CRITICAL"
    incident.update_status("INVESTIGATING")
    storage.save_incident("run-upsert", incident, summary={"description": "Updated"})

    all_rows = storage.get_stored_incidents(run_id="run-upsert")
    assert len(all_rows) == 1
    assert all_rows[0]["incident_risk"] == 90
    assert all_rows[0]["severity"] == "CRITICAL"
    assert all_rows[0]["status"] == "INVESTIGATING"
    assert all_rows[0]["description"] == "Updated"


def test_get_incident_returns_none_when_missing(storage):
    assert storage.get_incident("INC-9999", "run-missing") is None


@pytest.mark.parametrize(
    ("incident_id", "run_id"),
    [
        ("", "run-A"),
        ("INC-0001", ""),
        (None, "run-A"),
        ("INC-0001", None),
    ],
)
def test_get_incident_requires_both_ids(storage, incident_id, run_id):
    with pytest.raises(ValueError):
        storage.get_incident(incident_id, run_id)


def test_get_stored_incidents_filters(storage):
    storage.save_incident(
        "run-A",
        make_incident(
            incident_id="INC-0001",
            agent_name="Database-Agent",
            events=[make_action(agent_name="Database-Agent", result="DENIED")],
            incident_risk=90,
            severity="CRITICAL",
            status="NEW",
            end_time=datetime(2026, 10, 25, 12, 1, 0),
        ),
    )
    storage.save_incident(
        "run-A",
        make_incident(
            incident_id="INC-0002",
            agent_name="HR-Agent",
            events=[make_action(agent_name="HR-Agent", result="ALLOWED")],
            incident_risk=10,
            severity="LOW",
            status="RESOLVED",
            end_time=datetime(2026, 10, 25, 12, 2, 0),
        ),
    )
    storage.save_incident(
        "run-B",
        make_incident(
            incident_id="INC-0001",
            agent_name="Database-Agent",
            events=[make_action(agent_name="Database-Agent", result="DENIED")],
            incident_risk=65,
            severity="HIGH",
            status="INVESTIGATING",
            end_time=datetime(2026, 10, 25, 12, 3, 0),
        ),
    )

    assert len(storage.get_stored_incidents(agent_name="Database-Agent")) == 2
    assert len(storage.get_stored_incidents(run_id="run-A")) == 2
    assert len(storage.get_stored_incidents(status="INVESTIGATING")) == 1
    assert len(storage.get_stored_incidents(severity="CRITICAL")) == 1
    assert len(storage.get_stored_incidents(denied_only=True)) == 2
    assert (
        storage.get_stored_incidents(
            agent_name="Database-Agent",
            run_id="run-B",
            status="INVESTIGATING",
            severity="HIGH",
            denied_only=True,
        )[0]["incident_id"]
        == "INC-0001"
    )


def test_get_stored_incidents_rejects_invalid_status(storage):
    with pytest.raises(ValueError):
        storage.get_stored_incidents(status="UNKNOWN")


def test_update_incident_status(storage):
    storage.save_incident("run-status", make_incident(status="NEW"))

    updated = storage.update_incident_status(
        "INC-0001",
        "run-status",
        "INVESTIGATING",
    )

    assert updated is True
    assert storage.get_incident("INC-0001", "run-status")["status"] == "INVESTIGATING"


def test_update_incident_status_returns_false_when_missing(storage):
    assert (
        storage.update_incident_status("INC-9999", "run-missing", "RESOLVED")
        is False
    )


def test_update_incident_status_rejects_invalid_status(storage):
    with pytest.raises(ValueError):
        storage.update_incident_status("INC-0001", "run-status", "INVALID")


def test_legacy_database_gains_incidents_table(tmp_path):
    database_file = tmp_path / "legacy_events_only.db"

    with sqlite3.connect(database_file) as connection:
        connection.execute("""
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                action_type TEXT NOT NULL,
                resource TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                result TEXT NOT NULL,
                incident_id TEXT
            )
        """)
        connection.execute(
            """
            INSERT INTO events (
                run_id, agent_name, action_type,
                resource, timestamp, result, incident_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-run",
                "Legacy-Agent",
                "READ_FILE",
                "notes.txt",
                "2026-10-24T10:00:00",
                "ALLOWED",
                "INC-0001",
            ),
        )

    storage = EventStorage(database_file=str(database_file))

    assert len(storage.get_event_records("legacy-run")) == 1
    assert storage.get_stored_incidents() == []
