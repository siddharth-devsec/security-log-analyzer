import json
from datetime import datetime

from app.parser import parse_log_file, parse_apache_file
from app.detector import detect_threats
from app.correlator import correlate_alerts


SSH_LOG_FILE = "logs/auth.log"
APACHE_LOG_FILE = "logs/access.log"

REPORT_FILE = "reports/security_report.json"


def save_report(events, alerts, incidents):
    report = {
        "generated_at": datetime.now().isoformat(),

        "summary": {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "total_incidents": len(incidents),

            "high_severity": sum(
                1 for alert in alerts
                if alert["severity"] == "HIGH"
            ),

            "medium_severity": sum(
                1 for alert in alerts
                if alert["severity"] == "MEDIUM"
            ),

            "critical_severity": sum(
                1 for alert in alerts
                if alert["severity"] == "CRITICAL"
            ),

            "low_severity": sum(
                1 for alert in alerts
                if alert["severity"] == "LOW"
            )
        },

        "alerts": alerts,

        "incidents": incidents
    }

    with open(REPORT_FILE, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=4)


def print_alert(alert):

    print(f"\n[{alert['severity']} SEVERITY]")
    print(f"Source IP  : {alert['source_ip']}")
    print(f"Attack     : {alert['attack_type']}")

    # SSH Brute Force
    if alert["attack_type"] == "SSH_BRUTE_FORCE":
        print(
            f"Failed Attempts: "
            f"{alert['failed_attempts']}"
        )

    # Password Spraying
    elif alert["attack_type"] == "PASSWORD_SPRAYING":
        print(
            f"Targeted Users : "
            f"{', '.join(alert['targeted_users'])}"
        )

        print(
            f"Unique Users   : "
            f"{alert['unique_usernames']}"
        )

    # Sensitive Web Endpoint
    elif alert["attack_type"] == "SENSITIVE_ENDPOINT_ACCESS":
        print(
            f"Target         : "
            f"{alert['target']}"
        )

        print(
            f"HTTP Status    : "
            f"{alert['http_status']}"
        )

    # 404 Enumeration
    elif alert["attack_type"] == "HTTP_404_ENUMERATION":
        print(
            f"Failed Requests: "
            f"{alert['failed_requests']}"
        )

    # Suspicious Web Request
    elif alert["attack_type"] == "SUSPICIOUS_WEB_REQUEST":
        print(
            f"Target         : "
            f"{alert['target']}"
        )

        print(
            f"Matched Pattern: "
            f"{alert['matched_pattern']}"
        )

    print(f"Risk Score     : {alert['risk_score']}")
    print(f"Severity       : {alert['severity']}")


def print_incident(incident):

    print("\n" + "-" * 60)

    print(
        f"Incident ID        : "
        f"{incident['incident_id']}"
    )

    print(
        f"Source IP          : "
        f"{incident['source_ip']}"
    )

    print(
        f"Detections         : "
        f"{', '.join(incident['detections'])}"
    )

    print(
        f"Related Alerts     : "
        f"{incident['alert_count']}"
    )

    print(
        f"Risk Score         : "
        f"{incident['risk_score']}"
    )

    print(
        f"Severity           : "
        f"{incident['severity']}"
    )

    print(
        f"Status             : "
        f"{incident['status']}"
    )

    print(
        f"Recommended Action : "
        f"{incident['recommended_action']}"
    )


def main():

    print("=" * 60)
    print("       AUTOMATED SECURITY LOG ANALYZER")
    print("=" * 60)

    # --------------------------------------------------
    # 1. Parse SSH authentication logs
    # --------------------------------------------------

    print("\n[+] Reading SSH authentication logs...")

    ssh_events = parse_log_file(SSH_LOG_FILE)

    print(
        f"[+] SSH events parsed: "
        f"{len(ssh_events)}"
    )

    # --------------------------------------------------
    # 2. Parse Apache web-server logs
    # --------------------------------------------------

    print("\n[+] Reading Apache access logs...")

    web_events = parse_apache_file(APACHE_LOG_FILE)

    print(
        f"[+] Web events parsed: "
        f"{len(web_events)}"
    )

    # --------------------------------------------------
    # 3. Combine all events
    # --------------------------------------------------

    events = ssh_events + web_events

    print(
        f"\n[+] Total events analyzed: "
        f"{len(events)}"
    )

    # --------------------------------------------------
    # 4. Run detection engine
    # --------------------------------------------------

    print("\n[+] Running threat detection engine...")

    alerts = detect_threats(events)

    # --------------------------------------------------
    # 5. Display alerts
    # --------------------------------------------------

    print("\n--- SECURITY ALERTS ---")

    if not alerts:

        print("No suspicious activity detected.")

    else:

        print(
            f"\nDetected {len(alerts)} "
            f"security alert(s)."
        )

        for alert in alerts:
            print_alert(alert)

    # --------------------------------------------------
    # 6. Correlate alerts into incidents
    # --------------------------------------------------

    print("\n[+] Correlating security alerts...")

    incidents = correlate_alerts(alerts)

    # --------------------------------------------------
    # 7. Display correlated incidents
    # --------------------------------------------------

    print("\n--- CORRELATED SECURITY INCIDENTS ---")

    if not incidents:

        print("No security incidents created.")

    else:

        print(
            f"\nCreated {len(incidents)} "
            f"security incident(s)."
        )

        for incident in incidents:
            print_incident(incident)

    # --------------------------------------------------
    # 8. Save JSON report
    # --------------------------------------------------

    save_report(
        events,
        alerts,
        incidents
    )

    print("\n" + "=" * 60)

    print(
        f"Report saved to: "
        f"{REPORT_FILE}"
    )

    print("=" * 60)


if __name__ == "__main__":
    main()