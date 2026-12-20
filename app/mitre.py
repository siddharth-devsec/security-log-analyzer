# ============================================================
# DETECTION -> ATT&CK-STYLE MAPPING
# ============================================================

MITRE_MAPPING = {

    "SSH_BRUTE_FORCE": {
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated authentication attempts "
            "against an SSH service."
        ),
    },

    "PASSWORD_SPRAYING": {
        "technique_id": "T1110.003",
        "technique": "Password Spraying",
        "tactic": "Credential Access",
        "description": (
            "Authentication attempts using a "
            "common password across multiple accounts."
        ),
    },

    "SENSITIVE_ENDPOINT_ACCESS": {
        "technique_id": "T1595",
        "technique": "Active Scanning",
        "tactic": "Reconnaissance",
        "description": (
            "Requests targeting administrative "
            "or sensitive web endpoints."
        ),
    },

    "HTTP_404_ENUMERATION": {
        "technique_id": "T1595",
        "technique": "Active Scanning",
        "tactic": "Reconnaissance",
        "description": (
            "Repeated requests for unavailable "
            "resources may indicate web enumeration."
        ),
    },

    "SUSPICIOUS_WEB_REQUEST": {
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": (
            "Suspicious requests targeting a "
            "public-facing web application."
        ),
    },
}


def get_mitre_mapping(
    attack_type
):
    return MITRE_MAPPING.get(
        attack_type,
        {
            "technique_id": "UNKNOWN",
            "technique": "Unknown",
            "tactic": "Unknown",
            "description": (
                "No ATT&CK-style mapping available."
            ),
        },
    )


def enrich_alert(
    alert
):

    enriched = dict(alert)

    mapping = get_mitre_mapping(
        alert.get(
            "attack_type",
            "",
        )
    )

    enriched["mitre"] = mapping

    return enriched


def enrich_alerts(
    alerts
):

    return [
        enrich_alert(alert)
        for alert in alerts
    ]