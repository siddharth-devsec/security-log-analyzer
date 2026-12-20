from collections import Counter, defaultdict
import re

from app.scoring import calculate_risk_score, get_severity


def detect_brute_force(events, threshold=3):
    """
    Detect multiple failed SSH authentication attempts
    from the same source IP.
    """

    failed_events = [
        event
        for event in events
        if event["event_type"] == "SSH_LOGIN_FAILED"
    ]

    ip_counts = Counter(
        event["source_ip"]
        for event in failed_events
    )

    alerts = []

    for ip, count in ip_counts.items():

        if count >= threshold:

            risk_score = calculate_risk_score(count)
            severity = get_severity(risk_score)

            alerts.append({
                "source_ip": ip,
                "attack_type": "SSH_BRUTE_FORCE",
                "failed_attempts": count,
                "risk_score": risk_score,
                "severity": severity
            })

    return alerts


def detect_password_spraying(events, username_threshold=3):
    """
    Detect one source IP attempting authentication
    against multiple usernames.
    """

    failed_events = [
        event
        for event in events
        if event["event_type"] == "SSH_LOGIN_FAILED"
    ]

    ip_users = defaultdict(set)

    for event in failed_events:
        ip_users[event["source_ip"]].add(
            event["username"]
        )

    alerts = []

    for ip, usernames in ip_users.items():

        if len(usernames) >= username_threshold:

            risk_score = 70
            severity = get_severity(risk_score)

            alerts.append({
                "source_ip": ip,
                "attack_type": "PASSWORD_SPRAYING",
                "targeted_users": sorted(usernames),
                "unique_usernames": len(usernames),
                "risk_score": risk_score,
                "severity": severity
            })

    return alerts


def detect_sensitive_endpoints(events):
    """
    Detect suspicious access to administrative
    and sensitive web endpoints.

    Normal /login requests are ignored.
    """

    sensitive_paths = {
        "/admin",
        "/wp-admin",
        "/administrator",
        "/backup"
    }

    alerts = []

    for event in events:

        if event["event_type"] != "HTTP_REQUEST":
            continue

        path = event["path"].lower()
        status = event["status_code"]

        # Normal login page access is legitimate
        if path == "/login" and status < 400:
            continue

        if path in sensitive_paths or (
            path == "/login" and status >= 400
        ):

            alerts.append({
                "source_ip": event["source_ip"],
                "attack_type": "SENSITIVE_ENDPOINT_ACCESS",
                "target": event["path"],
                "http_status": status,
                "risk_score": 50,
                "severity": "MEDIUM"
            })

    return alerts


def detect_404_enumeration(events, threshold=3):
    """
    Detect repeated HTTP 404 responses
    from the same source IP.
    """

    not_found_counts = Counter(
        event["source_ip"]
        for event in events
        if (
            event["event_type"] == "HTTP_REQUEST"
            and event["status_code"] == 404
        )
    )

    alerts = []

    for ip, count in not_found_counts.items():

        if count >= threshold:

            alerts.append({
                "source_ip": ip,
                "attack_type": "HTTP_404_ENUMERATION",
                "failed_requests": count,
                "risk_score": 60,
                "severity": "HIGH"
            })

    return alerts


def detect_web_attack_patterns(events):
    """
    Detect common web attack indicators
    in lab-generated HTTP logs.
    """

    suspicious_patterns = [
        r"union\s+select",
        r"or\s+['\"]?1['\"]?\s*=\s*['\"]?1",
        r"\.\./",
        r"/etc/passwd"
    ]

    alerts = []

    for event in events:

        if event["event_type"] != "HTTP_REQUEST":
            continue

        path = event["path"].lower()

        for pattern in suspicious_patterns:

            if re.search(pattern, path):

                alerts.append({
                    "source_ip": event["source_ip"],
                    "attack_type": "SUSPICIOUS_WEB_REQUEST",
                    "target": event["path"],
                    "matched_pattern": pattern,
                    "risk_score": 80,
                    "severity": "CRITICAL"
                })

                break

    return alerts


def detect_threats(events):
    """
    Main detection engine.

    Runs all available detection rules
    and returns a combined alert list.
    """

    alerts = []

    # ------------------------------------------
    # SSH detections
    # ------------------------------------------

    alerts.extend(
        detect_brute_force(events)
    )

    alerts.extend(
        detect_password_spraying(events)
    )

    # ------------------------------------------
    # Web detections
    # ------------------------------------------

    alerts.extend(
        detect_sensitive_endpoints(events)
    )

    alerts.extend(
        detect_404_enumeration(events)
    )

    alerts.extend(
        detect_web_attack_patterns(events)
    )

    return alerts