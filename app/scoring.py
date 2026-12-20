def calculate_risk_score(failed_attempts):
    """
    Calculate risk score based on the number
    of failed SSH authentication attempts.
    """

    if failed_attempts >= 20:
        return 95

    if failed_attempts >= 10:
        return 80

    if failed_attempts >= 5:
        return 65

    if failed_attempts >= 3:
        return 40

    return 10


def get_severity(risk_score):
    """
    Convert risk score into alert severity.
    """

    if risk_score >= 80:
        return "CRITICAL"

    if risk_score >= 60:
        return "HIGH"

    if risk_score >= 30:
        return "MEDIUM"

    return "LOW"