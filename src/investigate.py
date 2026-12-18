
"""Read-only CLI for investigating historical AgentShield incidents."""

from pathlib import Path
from datetime import datetime

from src.action import AgentAction
from src.risk import RiskEngine
from src.storage import EventStorage
from src.export import (
    export_incident_summaries,
    export_incident_timeline,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_FILE = PROJECT_ROOT / "agentshield.db"
RISK_RULES_FILE = PROJECT_ROOT / "configs" / "risk_rules.json"
EXPORTS_DIR = PROJECT_ROOT / "exports"
STATUS_CHOICES = (
    "NEW",
    "INVESTIGATING",
    "RESOLVED",
    "FALSE_POSITIVE",
)

def build_action(record):
    """Convert a stored event record into an AgentAction."""
    return AgentAction(
        agent_name=record["agent_name"],
        action_type=record["action_type"],
        resource=record["resource"],
        timestamp=datetime.fromisoformat(record["timestamp"]),
        result=record["result"],
    )

def resolve_export_path(default_filename):
    """Prompt for a CSV destination path and ensure its parent folder exists."""
    default_path = EXPORTS_DIR / default_filename
    entered = input(
        f"Export path (Enter for {default_path}): "
    ).strip()

    destination = Path(entered) if entered else default_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination

def _format_entry(entry):
    """Format a finding, risk factor, or correlation dict cleanly."""
    if not isinstance(entry, dict):
        return str(entry)

    label = entry.get("type") or entry.get("rule") or "ENTRY"
    details = [
        f"{key}={value}"
        for key, value in entry.items()
        if key != "type"
    ]
    return f"{label} ({', '.join(details)})" if details else str(label)


def display_stored_assessment(stored_incident):
    """Print the persisted incident risk assessment, status, and findings."""
    print("\nStored Incident Assessment:")
    print(f"  Status:        {stored_incident['status']}")
    print(f"  Severity:      {stored_incident['severity']}")
    print(f"  Incident Risk: {stored_incident['incident_risk']}")

    description = stored_incident.get("description", "")
    if description:
        print(f"  Description:   {description}")

    for title, key in (
        ("Findings", "findings"),
        ("Risk Factors", "risk_factors"),
        ("Correlations", "correlations"),
    ):
        items = stored_incident.get(key) or []
        if not items:
            print(f"  {title}: none")
            continue

        print(f"  {title} ({len(items)}):")
        for item in items:
            print(f"    - {_format_entry(item)}")


def prompt_status_update(stored_incident, storage):
    """Prompt for a new triage status and persist it to SQLite."""
    print(f"\nCurrent status: {stored_incident['status']}")
    for index, status in enumerate(STATUS_CHOICES, start=1):
        print(f"  {index} - {status}")

    selection = input(
        "Select new status number (Enter to cancel): "
    ).strip()

    if not selection:
        print("Status update cancelled.")
        return None

    try:
        choice_index = int(selection) - 1
    except ValueError:
        print("Invalid selection.")
        return None

    if choice_index < 0 or choice_index >= len(STATUS_CHOICES):
        print("Status number out of range.")
        return None

    new_status = STATUS_CHOICES[choice_index]
    updated = storage.update_incident_status(
        stored_incident["incident_id"],
        stored_incident["run_id"],
        new_status,
    )

    if updated:
        stored_incident["status"] = new_status
        print(f"Updated status to {new_status}.")
        return new_status

    print("Incident record not found; status was not updated.")
    return None

def list_incidents(
    storage,
    agent_name=None,
    run_id=None,
    denied_only=False,
):
    """Display historical incidents using optional filters."""

    if agent_name is None and run_id is None and not denied_only:
        # Preserve compatibility with existing callers and tests.
        summaries = storage.get_incident_summaries()
    else:
        summaries = storage.get_incident_summaries(
            agent_name=agent_name,
            run_id=run_id,
            denied_only=denied_only,
        )

    print("\n=== AgentShield Historical Investigations ===")

    active_filters = []
    if agent_name:
        active_filters.append(f"Agent: {agent_name}")
    if run_id:
        active_filters.append(f"Run: {run_id}")
    if denied_only:
        active_filters.append("Denied actions only")

    if active_filters:
        print("Active filters: " + " | ".join(active_filters))

    if not summaries:
        print("No historical incidents found.")
        return summaries

    # Fixed-width columns keep the table aligned.
    columns = (
        f"{'No.':<5} "
        f"{'Incident':<13} "
        f"{'Agent':<22} "
        f"{'Events':>7} "
        f"{'Denied':>7} "
        f"{'Run ID':<22} "
        f"Start time"
    )

    print()
    print(columns)
    print("-" * len(columns))

    for index, item in enumerate(summaries, start=1):
        incident_id = str(item["incident_id"])[:13]
        agent_name = str(item["agent_name"])[:22]
        run_id_value = str(item["run_id"])[:22]
        start_time = str(item["start_time"])

        print(
            f"{index:<5} "
            f"{incident_id:<13} "
            f"{agent_name:<22} "
            f"{item['event_count']:>7} "
            f"{item['denied_count']:>7} "
            f"{run_id_value:<22} "
            f"{start_time}"
        )

    print()
    print(f"Total incident records: {len(summaries)}")
    return summaries



def investigate_incident(summary, storage, risk_engine):
    """Display the stored timeline and current action-risk assessment."""
    records = storage.get_incident_records(
        incident_id=summary["incident_id"],
        run_id=summary["run_id"],
    )

    if not records:
        print("No matching event records found.")
        return

    actions = [build_action(record) for record in records]
    denied_count = sum(
        action.result == "DENIED" for action in actions
    )

    print("\n=== Incident Details ===")
    print(f"Incident ID: {summary['incident_id']}")
    print(f"Agent:       {summary['agent_name']}")
    print(f"Run ID:      {summary['run_id']}")
    print(f"Start:       {summary['start_time']}")
    print(f"End:         {summary['end_time']}")
    print(f"Events:      {len(actions)}")

    stored_incident = storage.get_incident(
        summary["incident_id"],
        summary["run_id"],
    )
    if stored_incident is not None:
        display_stored_assessment(stored_incident)

    print("\n=== Event Timeline ===")

    for action in sorted(actions, key=lambda item: item.timestamp):
        action_risk = risk_engine.assess(action)
        risk_level = risk_engine.severity(action_risk)

        print(f"\nTime:     {action.timestamp.isoformat()}")
        print(f"Action:   {action.action_type}")
        print(f"Resource: {action.resource}")
        print(f"Result:   {action.result}")
        print(f"Risk:     {action_risk} ({risk_level})")

        factors = risk_engine.explain(action)

        if factors:
            print("Risk factors:")
            for factor in factors:
                print(f"  - {factor['type']}: +{factor['risk']}")

    highest_action_risk = max(
        (risk_engine.assess(action) for action in actions),
        default=0,
    )

    incident_factors = risk_engine.explain_incident(actions)

    print("\n=== Investigation Summary ===")
    print(f"Total events:        {len(actions)}")
    print(f"Allowed actions:     {len(actions) - denied_count}")
    print(f"Denied actions:      {denied_count}")
    print(
        f"Denied percentage:   "
        f"{denied_count / len(actions) * 100:.1f}%"
    )
    print(
        f"Highest action risk: {highest_action_risk} "
        f"({risk_engine.severity(highest_action_risk)})"
    )

    print("\nDistinct action risk factors:")
    if incident_factors:
        for factor in incident_factors:
            print(f"  - {factor['type']}: +{factor['risk']}")
    else:
        print("  None identified by the configured action rules.")

    if stored_incident is None:
        print(
            "\nNote: Action risk scores are calculated from current rules, "
            "not the original incident risk score. Historical "
            "behavioral findings were not persisted with these events."
        )
    return records


def main():
    """Run the read-only historical investigation menu."""
    storage = EventStorage(database_file=str(DATABASE_FILE))
    risk_engine = RiskEngine(str(RISK_RULES_FILE))

    agent_filter = None
    run_filter = None
    denied_only = False

    while True:
        summaries = list_incidents(
            storage,
            agent_name=agent_filter,
            run_id=run_filter,
            denied_only=denied_only,
        )

        print("\n=== Investigation Menu ===")
        print("Enter an incident number to investigate")
        print("A - Filter by agent name")
        print("D - Toggle denied-action-only filter")
        print("I - Filter by run ID")
        print("C - Clear all filters")
        print("R - Refresh incident list")
        print("Q - Quit")
        print("E - Export current incident list to CSV")

        choice = input("\nYour choice: ").strip()

        if choice.lower() == "q":
            print("Investigation session ended.")
            return

        if choice.lower() == "r":
            continue

        if choice.lower() == "a":
            value = input(
                "Enter exact agent name (blank to clear): "
            ).strip()
            agent_filter = value or None
            continue

        if choice.lower() == "d":
            denied_only = not denied_only
            state = "ON" if denied_only else "OFF"
            print(f"Denied-action-only filter: {state}")
            continue

        if choice.lower() == "i":
            value = input(
                "Enter exact run ID (blank to clear): "
            ).strip()
            run_filter = value or None
            continue

        if choice.lower() == "c":
            agent_filter = None
            run_filter = None
            denied_only = False
            print("All filters cleared.")
            continue

        if choice.lower() == "e":
            if not summaries:
                print("No incidents to export.")
                continue

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            try:
                destination = resolve_export_path(
                    f"incident_summaries_{timestamp}.csv"
                )
                saved_path = export_incident_summaries(
                    summaries,
                    destination,
                )
                print(
                    f"Exported {len(summaries)} incident(s) to {saved_path}"
                )
            except OSError as error:
                print(f"Export failed: {error}")
            continue

        try:
            selection = int(choice)
        except ValueError:
            print("Invalid input. Choose a menu option or incident number.")
            continue

        if not 1 <= selection <= len(summaries):
            print("Incident number out of range.")
            continue

        selected = summaries[selection - 1]
        records = investigate_incident(
            selected,
            storage,
            risk_engine,
        )
        stored_incident = storage.get_incident(
            selected["incident_id"],
            selected["run_id"],
        )

        while True:
            if stored_incident is not None:
                prompt = (
                    "\nPress S to update status, E to export this timeline "
                    "to CSV, or Enter to return: "
                )
            else:
                prompt = (
                    "\nPress E to export this timeline to CSV, "
                    "or Enter to return: "
                )

            post_choice = input(prompt).strip().lower()

            if not post_choice:
                break

            if post_choice == "s":
                if stored_incident is None:
                    print(
                        "Status cannot be updated: this legacy incident "
                        "has no saved row in the incidents table."
                    )
                    continue
                prompt_status_update(stored_incident, storage)
                continue

            if post_choice == "e":
                if not records:
                    print("No events to export.")
                    continue

                run_short = str(selected["run_id"])[:8]
                default_name = (
                    f"{selected['incident_id']}_{run_short}_timeline.csv"
                )
                try:
                    destination = resolve_export_path(default_name)
                    saved_path = export_incident_timeline(
                        records,
                        destination,
                        risk_engine,
                    )
                    print(
                        f"Exported {len(records)} event(s) to {saved_path}"
                    )
                except OSError as error:
                    print(f"Export failed: {error}")
                continue

            print("Unrecognized option.")



if __name__ == "__main__":
    main()
