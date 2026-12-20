from collections import Counter


def calculate_alert_statistics(
    alerts
):

    severity_counts = Counter()
    attack_counts = Counter()
    source_counts = Counter()

    for alert in alerts:

        severity = alert.get(
            "severity",
            "UNKNOWN",
        )

        attack_type = alert.get(
            "attack_type",
            "UNKNOWN",
        )

        source_ip = alert.get(
            "source_ip",
            "UNKNOWN",
        )

        severity_counts[
            severity
        ] += 1

        attack_counts[
            attack_type
        ] += 1

        source_counts[
            source_ip
        ] += 1

    return {
        "total_alerts": len(alerts),

        "severity_distribution": dict(
            severity_counts
        ),

        "attack_distribution": dict(
            attack_counts
        ),

        "source_distribution": dict(
            source_counts
        ),
    }


def calculate_incident_statistics(
    incidents
):

    severity_counts = Counter()
    status_counts = Counter()

    for incident in incidents:

        severity_counts[
            incident.get(
                "severity",
                "UNKNOWN",
            )
        ] += 1

        status_counts[
            incident.get(
                "status",
                "NEW",
            )
        ] += 1

    return {
        "total_incidents": len(
            incidents
        ),

        "severity_distribution": dict(
            severity_counts
        ),

        "status_distribution": dict(
            status_counts
        ),
    }


def calculate_soc_metrics(
    alerts,
    incidents
):

    critical_alerts = sum(
        1
        for alert in alerts
        if alert.get("severity")
        == "CRITICAL"
    )

    high_alerts = sum(
        1
        for alert in alerts
        if alert.get("severity")
        == "HIGH"
    )

    resolved_incidents = sum(
        1
        for incident in incidents
        if incident.get("status")
        == "RESOLVED"
    )

    investigating_incidents = sum(
        1
        for incident in incidents
        if incident.get("status")
        == "INVESTIGATING"
    )

    new_incidents = sum(
        1
        for incident in incidents
        if incident.get("status")
        == "NEW"
    )

    return {
        "total_alerts": len(alerts),
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "total_incidents": len(incidents),
        "new_incidents": new_incidents,
        "investigating_incidents": (
            investigating_incidents
        ),
        "resolved_incidents": (
            resolved_incidents
        ),
    }