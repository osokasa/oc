"""Turns numbers into the labels the dashboard shows (docs/RISK_RULES.md)."""


def severity_for_score(score):
    """Risk score 0-100 -> CRITICAL / HIGH / MEDIUM / LOW."""
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def confidence_label(score):
    """Confidence 0.0-1.0 -> HIGH / MEDIUM / LOW."""
    if score >= 0.7:
        return "HIGH"
    if score >= 0.4:
        return "MEDIUM"
    return "LOW"
