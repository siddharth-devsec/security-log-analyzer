"""
IOC Extraction Engine

Extracts Indicators of Compromise (IOCs) from:
- Security alerts
- Security events
- Security incidents

Current IOC support:
- IPv4 addresses

The module is intentionally independent from the database and
threat-intelligence provider layer so it can be reused by the
FastAPI backend, CLI analyzer, and future enrichment services.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any


# ============================================================
# CONSTANTS
# ============================================================

IOC_TYPE_IP = "IP"

IOC_SOURCE_ALERT = "ALERT"
IOC_SOURCE_EVENT = "EVENT"
IOC_SOURCE_INCIDENT = "INCIDENT"


# ============================================================
# REGEX
# ============================================================

IPV4_PATTERN = re.compile(
    r"(?<!\d)"
    r"(?:"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"\."
    r"){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"(?!\d)"
)


# ============================================================
# IP VALIDATION
# ============================================================

def is_valid_ipv4(value: Any) -> bool:
    """
    Return True if value is a valid IPv4 address.
    """
    if value is None:
        return False

    value = str(value).strip()

    if not value:
        return False

    try:
        address = ipaddress.ip_address(value)
        return address.version == 4
    except ValueError:
        return False


def normalize_ip(value: Any) -> str | None:
    """
    Normalize an IPv4 address.

    Returns:
        Normalized IPv4 string or None.
    """
    if value is None:
        return None

    value = str(value).strip()

    if not value:
        return None

    try:
        address = ipaddress.ip_address(value)

        if address.version != 4:
            return None

        return str(address)

    except ValueError:
        return None


def is_private_ip(value: Any) -> bool:
    """
    Determine whether an IPv4 address is private/reserved.

    This is useful later when deciding whether an IOC should
    be sent to an external threat-intelligence provider.
    """
    normalized = normalize_ip(value)

    if normalized is None:
        return False

    try:
        return ipaddress.ip_address(normalized).is_private
    except ValueError:
        return False


# ============================================================
# IP EXTRACTION
# ============================================================

def extract_ipv4_addresses(text: Any) -> list[str]:
    """
    Extract unique IPv4 addresses from arbitrary text.

    Example:
        Attack from 185.220.101.45 and 45.155.205.12

    Returns:
        [
            "185.220.101.45",
            "45.155.205.12"
        ]
    """
    if text is None:
        return []

    text = str(text)

    matches = IPV4_PATTERN.findall(text)

    addresses: list[str] = []

    for value in matches:
        normalized = normalize_ip(value)

        if normalized and normalized not in addresses:
            addresses.append(normalized)

    return addresses


# ============================================================
# IOC OBJECT BUILDERS
# ============================================================

def build_ip_ioc(
    ip: Any,
    source: str,
    source_id: Any = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """
    Build a normalized IOC dictionary for an IPv4 address.
    """
    normalized = normalize_ip(ip)

    if normalized is None:
        return None

    return {
        "ioc": normalized,
        "ioc_type": IOC_TYPE_IP,
        "source": source,
        "source_id": source_id,
        "is_private": is_private_ip(normalized),
        "context": context or {},
    }


# ============================================================
# ALERT IOC EXTRACTION
# ============================================================

def extract_iocs_from_alert(
    alert: dict[str, Any],
    source_id: Any = None,
) -> list[dict[str, Any]]:
    """
    Extract IOCs from a security alert.
    """
    if not isinstance(alert, dict):
        return []

    iocs: list[dict[str, Any]] = []

    alert_id = (
        source_id
        if source_id is not None
        else alert.get("id")
    )

    source_ip = alert.get("source_ip")

    if source_ip:
        ioc = build_ip_ioc(
            source_ip,
            IOC_SOURCE_ALERT,
            alert_id,
            {
                "attack_type": alert.get("attack_type"),
                "severity": alert.get("severity"),
                "risk_score": alert.get("risk_score"),
                "target": alert.get("target"),
            },
        )

        if ioc:
            iocs.append(ioc)

    # Extract additional IPs from text fields.
    text_fields = [
        alert.get("description"),
        alert.get("target"),
        alert.get("matched_pattern"),
        alert.get("raw_data"),
    ]

    for text in text_fields:
        for ip in extract_ipv4_addresses(text):
            ioc = build_ip_ioc(
                ip,
                IOC_SOURCE_ALERT,
                alert_id,
                {
                    "attack_type": alert.get("attack_type"),
                    "severity": alert.get("severity"),
                    "risk_score": alert.get("risk_score"),
                },
            )

            if ioc:
                iocs.append(ioc)

    return iocs


# ============================================================
# EVENT IOC EXTRACTION
# ============================================================

def extract_iocs_from_event(
    event: dict[str, Any],
    source_id: Any = None,
) -> list[dict[str, Any]]:
    """
    Extract IOCs from a security event.
    """
    if not isinstance(event, dict):
        return []

    iocs: list[dict[str, Any]] = []

    event_id = (
        source_id
        if source_id is not None
        else event.get("id")
    )

    candidate_ips = [
        event.get("source_ip"),
        event.get("destination_ip"),
    ]

    for ip in candidate_ips:
        ioc = build_ip_ioc(
            ip,
            IOC_SOURCE_EVENT,
            event_id,
            {
                "event_type": event.get("event_type"),
                "username": event.get("username"),
                "method": event.get("method"),
                "path": event.get("path"),
                "status_code": event.get("status_code"),
            },
        )

        if ioc:
            iocs.append(ioc)

    # Search additional text fields for IPv4 addresses.
    text_fields = [
        event.get("raw_data"),
        event.get("path"),
        event.get("destination_ip"),
    ]

    for text in text_fields:
        for ip in extract_ipv4_addresses(text):
            ioc = build_ip_ioc(
                ip,
                IOC_SOURCE_EVENT,
                event_id,
                {
                    "event_type": event.get("event_type"),
                    "username": event.get("username"),
                    "path": event.get("path"),
                },
            )

            if ioc:
                iocs.append(ioc)

    return iocs


# ============================================================
# INCIDENT IOC EXTRACTION
# ============================================================

def extract_iocs_from_incident(
    incident: dict[str, Any],
    source_id: Any = None,
) -> list[dict[str, Any]]:
    """
    Extract IOCs from a security incident.
    """
    if not isinstance(incident, dict):
        return []

    iocs: list[dict[str, Any]] = []

    incident_source_id = (
        source_id
        if source_id is not None
        else incident.get("id")
        or incident.get("incident_id")
    )

    source_ip = incident.get("source_ip")

    if source_ip:
        ioc = build_ip_ioc(
            source_ip,
            IOC_SOURCE_INCIDENT,
            incident_source_id,
            {
                "incident_id": incident.get("incident_id"),
                "severity": incident.get("severity"),
                "risk_score": incident.get("risk_score"),
                "status": incident.get("status"),
                "detections": incident.get("detections"),
            },
        )

        if ioc:
            iocs.append(ioc)

    # Search incident text fields.
    text_fields = [
        incident.get("detections"),
        incident.get("recommended_action"),
        incident.get("description"),
    ]

    for text in text_fields:
        for ip in extract_ipv4_addresses(text):
            ioc = build_ip_ioc(
                ip,
                IOC_SOURCE_INCIDENT,
                incident_source_id,
                {
                    "incident_id": incident.get("incident_id"),
                    "severity": incident.get("severity"),
                    "risk_score": incident.get("risk_score"),
                },
            )

            if ioc:
                iocs.append(ioc)

    return iocs


# ============================================================
# DEDUPLICATION
# ============================================================

def deduplicate_iocs(
    iocs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Remove duplicate IOC records.

    IOC uniqueness is based on:
        IOC type + IOC value
    """
    unique: dict[tuple[str, str], dict[str, Any]] = {}

    for item in iocs:
        if not isinstance(item, dict):
            continue

        ioc = item.get("ioc")
        ioc_type = item.get("ioc_type")

        if not ioc or not ioc_type:
            continue

        key = (
            str(ioc_type),
            str(ioc),
        )

        if key not in unique:
            unique[key] = item

    return list(unique.values())


# ============================================================
# GENERAL IOC EXTRACTION
# ============================================================

def extract_iocs(
    alerts: list[dict[str, Any]] | None = None,
    events: list[dict[str, Any]] | None = None,
    incidents: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Extract and deduplicate IOCs from alerts, events, and incidents.
    """
    all_iocs: list[dict[str, Any]] = []

    alerts = alerts or []
    events = events or []
    incidents = incidents or []

    for index, alert in enumerate(alerts):
        all_iocs.extend(
            extract_iocs_from_alert(
                alert,
                source_id=alert.get("id", index),
            )
        )

    for index, event in enumerate(events):
        all_iocs.extend(
            extract_iocs_from_event(
                event,
                source_id=event.get("id", index),
            )
        )

    for index, incident in enumerate(incidents):
        all_iocs.extend(
            extract_iocs_from_incident(
                incident,
                source_id=(
                    incident.get("id")
                    or incident.get("incident_id")
                    or index
                ),
            )
        )

    return deduplicate_iocs(all_iocs)


# ============================================================
# IOC SUMMARY
# ============================================================

def summarize_iocs(
    iocs: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Produce a summary of extracted IOCs.
    """
    unique_iocs = deduplicate_iocs(iocs)

    private_count = sum(
        1
        for item in unique_iocs
        if item.get("is_private") is True
    )

    public_count = len(unique_iocs) - private_count

    type_counts: dict[str, int] = {}

    for item in unique_iocs:
        ioc_type = item.get("ioc_type", "UNKNOWN")

        type_counts[ioc_type] = (
            type_counts.get(ioc_type, 0) + 1
        )

    return {
        "total_iocs": len(unique_iocs),
        "public_iocs": public_count,
        "private_iocs": private_count,
        "types": type_counts,
        "iocs": unique_iocs,
    }


# ============================================================
# IP-ONLY HELPER
# ============================================================

def extract_ip_iocs(
    alerts: list[dict[str, Any]] | None = None,
    events: list[dict[str, Any]] | None = None,
    incidents: list[dict[str, Any]] | None = None,
) -> list[str]:
    """
    Return only unique IPv4 IOC values.

    This helper is useful for the threat-intelligence provider
    layer where we only need the IP addresses to enrich.
    """
    iocs = extract_iocs(
        alerts=alerts,
        events=events,
        incidents=incidents,
    )

    ips: list[str] = []

    for item in iocs:
        if item.get("ioc_type") != IOC_TYPE_IP:
            continue

        value = item.get("ioc")

        if value and value not in ips:
            ips.append(value)

    return ips