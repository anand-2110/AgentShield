# AgentShield

AI security monitoring layer that simulates AI agent activity, enforces access policies, scores risk, detects behavioral anomalies and suspicious sequences, correlates incidents, and supports historical investigation with CSV exports.

## Features
- **Policy enforcement:** Allow/deny checks per agent from `configs/policies.json`.
- **Risk scoring & severity:** Action, incident, and agent-level risk scoring (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) configured in `configs/risk_rules.json`.
- **Behavioral analysis:** Repeated denials, mass data access, timed action sequences, and confidence scoring.
- **Baselines & correlation:** Per-agent behavioral baselines (unusual actions, unusual resources, excessive activity) and cross-finding correlation bonuses.
- **Persistence & investigation:** SQLite storage (`agentshield.db`) with an interactive CLI for filtering incidents by agent, run ID, or denied status.
- **CSV export:** Export filtered incident summaries or individual incident timelines with spreadsheet formula-injection protection.

## Project Structure
- `configs/` — Agent scenarios (`agents.json`), permissions (`policies.json`), and risk/behavior rules (`risk_rules.json`).
- `src/` — Core engine modules, simulation runner (`main.py`), historical CLI (`investigate.py`), and CSV export helpers (`export.py`).
- `tests/` — Pytest suite covering baselines, detectors, correlation, risk scoring, logging, storage, investigation CLI, and CSV exports.

## Quick Start
Run the agent simulation:
```bash
python src/main.py
```

Open the historical investigation CLI:
```bash
python -m src.investigate
```

Run tests:
```bash
python -m pytest -v
```