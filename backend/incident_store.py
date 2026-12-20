import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_FILE = BASE_DIR / "reports" / "security_report.json"
STORE_FILE = BASE_DIR / "reports" / "incident_cases.json"


VALID_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "RESOLVED",
}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _load_json(path, default):
    if not path.exists():
        return default

    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return default


def _save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_file = path.with_suffix(".tmp")

    with open(
        temporary_file,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False,
        )

    temporary_file.replace(path)


def load_report_incidents():
    report = _load_json(
        REPORT_FILE,
        {},
    )

    incidents = report.get(
        "incidents",
        [],
    )

    if not isinstance(incidents, list):
        return []

    return incidents


def load_cases():
    return _load_json(
        STORE_FILE,
        {},
    )


def save_cases(cases):
    _save_json(
        STORE_FILE,
        cases,
    )


def sync_incidents():
    """
    Makes sure every incident from the latest
    security report exists in the persistent case store.
    """

    incidents = load_report_incidents()
    cases = load_cases()

    changed = False

    for incident in incidents:

        incident_id = incident.get(
            "incident_id"
        )

        if not incident_id:
            continue

        if incident_id not in cases:

            cases[incident_id] = {
                "incident_id": incident_id,
                "status": incident.get(
                    "status",
                    "NEW",
                ),
                "notes": [],
                "timeline": [
                    {
                        "timestamp": _now(),
                        "action": "INCIDENT_CREATED",
                        "description": (
                            "Incident created by "
                            "security correlation engine."
                        ),
                    }
                ],
            }

            changed = True

    if changed:
        save_cases(cases)

    return cases


def get_all_incidents():

    incidents = load_report_incidents()
    cases = sync_incidents()

    result = []

    for incident in incidents:

        incident_id = incident.get(
            "incident_id"
        )

        case = cases.get(
            incident_id,
            {},
        )

        merged = dict(incident)

        merged["status"] = case.get(
            "status",
            incident.get(
                "status",
                "NEW",
            ),
        )

        merged["notes"] = case.get(
            "notes",
            [],
        )

        merged["timeline"] = case.get(
            "timeline",
            [],
        )

        result.append(merged)

    return result


def get_incident(incident_id):

    incidents = get_all_incidents()

    for incident in incidents:

        if incident.get(
            "incident_id"
        ) == incident_id:

            return incident

    return None


def update_status(
    incident_id,
    status,
    username,
):

    if status not in VALID_STATUSES:
        raise ValueError(
            "Invalid incident status."
        )

    cases = sync_incidents()

    if incident_id not in cases:
        return None

    case = cases[incident_id]

    old_status = case.get(
        "status",
        "NEW",
    )

    case["status"] = status

    case.setdefault(
        "timeline",
        [],
    )

    case["timeline"].append(
        {
            "timestamp": _now(),
            "action": "STATUS_CHANGED",
            "description": (
                f"Incident status changed "
                f"from {old_status} to {status}."
            ),
            "username": username,
        }
    )

    save_cases(cases)

    return get_incident(
        incident_id
    )


def add_note(
    incident_id,
    note,
    username,
):

    note = note.strip()

    if not note:
        raise ValueError(
            "Note cannot be empty."
        )

    cases = sync_incidents()

    if incident_id not in cases:
        return None

    case = cases[incident_id]

    note_object = {
        "timestamp": _now(),
        "username": username,
        "text": note,
    }

    case.setdefault(
        "notes",
        [],
    )

    case["notes"].append(
        note_object
    )

    case.setdefault(
        "timeline",
        [],
    )

    case["timeline"].append(
        {
            "timestamp": _now(),
            "action": "NOTE_ADDED",
            "description": (
                "Analyst added an investigation note."
            ),
            "username": username,
        }
    )

    save_cases(cases)

    return get_incident(
        incident_id
    )