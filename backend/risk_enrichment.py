from typing import Any


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def enrich_risk_with_threat_intelligence(
    base_risk: int,
    threat_intel: dict[str, Any] | None,
) -> dict[str, Any]:
    """Add a bounded VirusTotal reputation adjustment to behavioural risk."""

    base = max(0, min(_safe_int(base_risk), 100))
    adjustment = 0
    reputation = "UNKNOWN"
    reason = "Threat intelligence unavailable; base risk preserved."

    if threat_intel:
        provider = str(threat_intel.get("provider") or "").lower()
        status = str(threat_intel.get("status") or "UNKNOWN").upper()
        reputation = str(
            threat_intel.get("reputation") or "UNKNOWN"
        ).upper()

        malicious = max(
            0, _safe_int(threat_intel.get("malicious_count"))
        )
        suspicious = max(
            0, _safe_int(threat_intel.get("suspicious_count"))
        )

        unusable_statuses = {
            "UNKNOWN",
            "NOT_CHECKED",
            "AUTH_FAILED",
            "API_FORBIDDEN",
            "RATE_LIMITED",
            "PROVIDER_TIMEOUT",
            "PROVIDER_ERROR",
            "INVALID_RESPONSE",
        }

        usable = (
            provider == "virustotal"
            and status not in unusable_statuses
        )

        if usable and malicious > 0:
            adjustment = 20
            reason = "VirusTotal malicious detections found; risk +20."
        elif usable and suspicious > 0:
            adjustment = 10
            reason = "VirusTotal suspicious detections found; risk +10."
        elif usable:
            reason = (
                "No malicious or suspicious detections; "
                "behavioural risk unchanged."
            )

    score = min(100, base + adjustment)

    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 30:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "base_risk_score": base,
        "risk_adjustment": adjustment,
        "risk_score": score,
        "severity": severity,
        "threat_intelligence_reputation": reputation,
        "risk_enrichment_reason": reason,
    }
