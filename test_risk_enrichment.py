
from backend.risk_enrichment import (
    enrich_risk_with_threat_intelligence,
)


def test_malicious_ip_increases_risk():
    result = enrich_risk_with_threat_intelligence(
        65,
        {
            "provider": "virustotal",
            "status": "SUCCESS",
            "reputation": "MALICIOUS",
            "malicious_count": 3,
            "suspicious_count": 0,
        },
    )
    assert result["risk_score"] == 85
    assert result["risk_adjustment"] == 20
    assert result["severity"] == "CRITICAL"


def test_clean_ip_preserves_behavioural_risk():
    result = enrich_risk_with_threat_intelligence(
        65,
        {
            "provider": "virustotal",
            "status": "SUCCESS",
            "reputation": "CLEAN",
            "malicious_count": 0,
            "suspicious_count": 0,
        },
    )
    assert result["risk_score"] == 65
    assert result["risk_adjustment"] == 0
    assert result["severity"] == "HIGH"


def test_unavailable_intelligence_preserves_risk():
    result = enrich_risk_with_threat_intelligence(45, None)
    assert result["risk_score"] == 45
    assert result["risk_adjustment"] == 0
    assert result["severity"] == "MEDIUM"


if __name__ == "__main__":
    test_malicious_ip_increases_risk()
    test_clean_ip_preserves_behavioural_risk()
    test_unavailable_intelligence_preserves_risk()
    print("All 3 risk enrichment tests passed!")
