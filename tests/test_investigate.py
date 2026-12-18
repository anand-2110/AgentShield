
from datetime import datetime

import pytest

from src.action import AgentAction
from src.incident import Incident
from src.investigate import (
    _format_entry,
    display_stored_assessment,
    prompt_status_update,
)
from src.storage import EventStorage
from src.investigate import build_action, list_incidents


class FakeStorage:
    def get_incident_summaries(self):
        return [
            {
                "run_id": "run-A",
                "incident_id": "INC-0001",
                "agent_name": "Test-Agent",
                "start_time": "2026-10-25T12:00:00",
                "end_time": "2026-10-25T12:00:02",
                "event_count": 2,
                "denied_count": 1,
            }
        ]


def test_build_action_converts_stored_record():
    record = {
        "timestamp": "2026-10-25T12:00:00",
        "agent_name": "Test-Agent",
        "action_type": "READ_FILE",
        "resource": "credentials.txt",
        "result": "DENIED",
    }

    action = build_action(record)

    assert isinstance(action, AgentAction)
    assert action.agent_name == "Test-Agent"
    assert action.action_type == "READ_FILE"
    assert action.result == "DENIED"
    assert action.timestamp == datetime(2026, 10, 25, 12, 0, 0)


def test_list_incidents_displays_summary(capsys):
    summaries = list_incidents(FakeStorage())

    output = capsys.readouterr().out

    assert len(summaries) == 1
    assert "INC-0001" in output
    assert "Test-Agent" in output
    assert "Total incident records: 1" in output


def test_list_incidents_handles_empty_history(capsys):
    class EmptyStorage:
        def get_incident_summaries(self):
            return []

    summaries = list_incidents(EmptyStorage())

    output = capsys.readouterr().out

    assert summaries == []
    assert "No historical incidents found." in output

def _make_persisted_incident(tmp_path, status="NEW"):
    storage = EventStorage(database_file=str(tmp_path / "investigate.db"))
    incident = Incident(
        incident_id="INC-0001",
        agent_name="Database-Agent",
        start_time=datetime(2026, 12, 18, 10, 0, 0),
        end_time=datetime(2026, 12, 18, 10, 0, 5),
        events=[
            AgentAction(
                agent_name="Database-Agent",
                action_type="READ_FILE",
                resource="secrets.env",
                timestamp=datetime(2026, 12, 18, 10, 0, 0),
                result="DENIED",
            )
        ],
        risk_factors=[{"type": "POLICY_VIOLATION", "risk": 30}],
        findings=[{"type": "REPEATED_DENIALS", "count": 2}],
        incident_risk=75,
        severity="HIGH",
        status=status,
    )
    storage.save_incident(
        "run-1234",
        incident,
        summary={"description": "Repeated denied access to sensitive resource."},
        correlations=[{"rule": "denied_burst", "risk_bonus": 15}],
    )
    return storage, storage.get_incident("INC-0001", "run-1234")


def test_format_entry_handles_dict_and_plain_value():
    assert (
        _format_entry({"type": "REPEATED_DENIALS", "count": 2})
        == "REPEATED_DENIALS (count=2)"
    )
    assert (
        _format_entry({"rule": "denied_burst", "risk_bonus": 15})
        == "denied_burst (rule=denied_burst, risk_bonus=15)"
    )
    assert _format_entry({"type": "ONLY_TYPE"}) == "ONLY_TYPE"
    assert _format_entry("plain text") == "plain text"


def test_display_stored_assessment_prints_fields_and_entries(tmp_path, capsys):
    _, stored = _make_persisted_incident(tmp_path)

    display_stored_assessment(stored)
    output = capsys.readouterr().out

    assert "Stored Incident Assessment:" in output
    assert "Status:        NEW" in output
    assert "Severity:      HIGH" in output
    assert "Incident Risk: 75" in output
    assert "Repeated denied access to sensitive resource." in output
    assert "Findings (1):" in output
    assert "REPEATED_DENIALS (count=2)" in output
    assert "Risk Factors (1):" in output
    assert "POLICY_VIOLATION (risk=30)" in output
    assert "Correlations (1):" in output
    assert "denied_burst (rule=denied_burst, risk_bonus=15)" in output


def test_display_stored_assessment_handles_empty_lists(capsys):
    display_stored_assessment({
        "status": "NEW",
        "severity": "LOW",
        "incident_risk": 5,
        "description": "",
        "findings": [],
        "risk_factors": [],
        "correlations": [],
    })
    output = capsys.readouterr().out

    assert "Description:" not in output
    assert "Findings: none" in output
    assert "Risk Factors: none" in output
    assert "Correlations: none" in output


def test_prompt_status_update_persists_new_status(tmp_path, monkeypatch):
    storage, stored = _make_persisted_incident(tmp_path, status="NEW")
    monkeypatch.setattr("builtins.input", lambda _: "2")

    result = prompt_status_update(stored, storage)

    assert result == "INVESTIGATING"
    assert stored["status"] == "INVESTIGATING"
    assert (
        storage.get_incident("INC-0001", "run-1234")["status"]
        == "INVESTIGATING"
    )


def test_prompt_status_update_cancels_on_blank_input(
    tmp_path,
    monkeypatch,
    capsys,
):
    storage, stored = _make_persisted_incident(tmp_path, status="NEW")
    monkeypatch.setattr("builtins.input", lambda _: "")

    result = prompt_status_update(stored, storage)

    assert result is None
    assert "Status update cancelled." in capsys.readouterr().out
    assert storage.get_incident("INC-0001", "run-1234")["status"] == "NEW"


@pytest.mark.parametrize(
    ("user_input", "expected_message"),
    [
        ("abc", "Invalid selection."),
        ("0", "Status number out of range."),
        ("9", "Status number out of range."),
    ],
)
def test_prompt_status_update_rejects_invalid_choice(
    tmp_path,
    monkeypatch,
    capsys,
    user_input,
    expected_message,
):
    storage, stored = _make_persisted_incident(tmp_path, status="NEW")
    monkeypatch.setattr("builtins.input", lambda _: user_input)

    result = prompt_status_update(stored, storage)

    assert result is None
    assert expected_message in capsys.readouterr().out
    assert storage.get_incident("INC-0001", "run-1234")["status"] == "NEW"


def test_prompt_status_update_handles_missing_record(
    tmp_path,
    monkeypatch,
    capsys,
):
    storage = EventStorage(database_file=str(tmp_path / "empty.db"))
    stored = {
        "incident_id": "INC-9999",
        "run_id": "run-missing",
        "status": "NEW",
    }
    monkeypatch.setattr("builtins.input", lambda _: "3")

    result = prompt_status_update(stored, storage)

    assert result is None
    assert "Incident record not found" in capsys.readouterr().out
