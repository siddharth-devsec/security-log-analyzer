from collections import defaultdict

from app.scoring import get_severity


def calculate_incident_risk(
    alerts
):
    """
    Calculate a combined incident risk score.

    Multiple different detections from the same
    source increase the overall incident risk.
    """

    if not alerts:
        return 0

    maximum_risk = max(
        alert.get(
            "risk_score",
            0
        )
        for alert in alerts
    )

    unique_attack_types = set(
        alert.get(
            "attack_type",
            "UNKNOWN"
        )
        for alert in alerts
    )

    attack_count = len(
        unique_attack_types
    )

    bonus = 0

    if attack_count >= 2:
        bonus += 10

    if attack_count >= 3:
        bonus += 15

    if attack_count >= 4:
        bonus += 20

    risk = maximum_risk + bonus

    return min(
        risk,
        100
    )


def get_recommended_action(
    attack_types
):
    """
    Generate a SOC investigation recommendation.
    """

    attack_types = set(
        attack_types
    )

    if (
        "SUSPICIOUS_WEB_REQUEST"
        in attack_types
    ):

        return (
            "Investigate the suspicious "
            "web request, review web-server "
            "logs, and examine related "
            "activity from the source IP."
        )

    if (
        "PASSWORD_SPRAYING"
        in attack_types
        or "SSH_BRUTE_FORCE"
        in attack_types
    ):

        return (
            "Review SSH authentication "
            "activity, targeted accounts, "
            "and related authentication events."
        )

    if (
        "HTTP_404_ENUMERATION"
        in attack_types
    ):

        return (
            "Review web access logs for "
            "enumeration activity and "
            "repeated requests."
        )

    if (
        "SENSITIVE_ENDPOINT_ACCESS"
        in attack_types
    ):

        return (
            "Review access to administrative "
            "and sensitive web endpoints."
        )

    return (
        "Review the related security "
        "alerts and source IP activity."
    )


def correlate_alerts(
    alerts
):
    """
    Group alerts by source IP and create
    security incidents.
    """

    grouped_alerts = defaultdict(
        list
    )

    for alert in alerts:

        source_ip = alert.get(
            "source_ip",
            "UNKNOWN"
        )

        grouped_alerts[
            source_ip
        ].append(alert)

    incidents = []

    sorted_sources = sorted(
        grouped_alerts.keys()
    )

    for index, source_ip in enumerate(
        sorted_sources,
        start=1
    ):

        related_alerts = (
            grouped_alerts[
                source_ip
            ]
        )

        attack_types = sorted(
            set(
                alert.get(
                    "attack_type",
                    "UNKNOWN"
                )
                for alert in related_alerts
            )
        )

        risk_score = (
            calculate_incident_risk(
                related_alerts
            )
        )

        severity = get_severity(
            risk_score
        )

        incident = {
            "incident_id": (
                f"INC-{index:04d}"
            ),

            "source_ip": source_ip,

            "detections": attack_types,

            "related_alerts": len(
                related_alerts
            ),

            "risk_score": risk_score,

            "severity": severity,

            "status": "NEW",

            "timeline": [
                {
                    "event":
                        "INCIDENT_CREATED",

                    "note": (
                        "Incident created "
                        "by correlation engine."
                    )
                }
            ],

            "notes": [],

            "recommended_action":
                get_recommended_action(
                    attack_types
                ),
        }

        incidents.append(
            incident
        )

    return incidents