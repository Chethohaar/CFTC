import logging
from . import config

logger = logging.getLogger(__name__)


def calculate_risk_classification(integrity_results: dict, threat_results: dict) -> dict:
    """Phase 4: Risk Classification Engine

    Combines integrity signals and threat detection findings to produce a definitive
    risk score (0 - 100) and severity classification (LOW, MEDIUM, HIGH).
    """
    raw_score = integrity_results.get("risk_points", 0) + threat_results.get("risk_points", 0)
    final_score = min(max(raw_score, 0), 100)

    all_findings = []
    all_findings.extend(integrity_results.get("findings", []))
    all_findings.extend(threat_results.get("findings", []))

    # Risk Tier Assignment
    if final_score <= config.RISK_THRESHOLD_LOW:
        severity = "LOW"
        recommended_action = "PROMOTE_TO_PRODUCTION"
        explanation = "File verified clean. Static asset conforms to security policy and contains no detected threats."
    elif final_score <= config.RISK_THRESHOLD_MEDIUM:
        severity = "MEDIUM"
        recommended_action = "QUARANTINE_FOR_ANALYST_REVIEW"
        explanation = "Suspicious characteristics or anomalous structure detected. Held in quarantine awaiting human validation."
    else:
        severity = "HIGH"
        recommended_action = "BLOCK_AND_QUARANTINE_MALICIOUS"
        explanation = "High-risk threat detected (malicious script, webshell, or policy violation). Promotion permanently blocked."

    logger.info(f"[Phase 4] Risk assessment complete: Score={final_score}/100, Tier={severity}, Action={recommended_action}")

    return {
        "risk_score": final_score,
        "severity": severity,
        "action": recommended_action,
        "explanation": explanation,
        "findings": all_findings,
        "entropy": threat_results.get("entropy", 0.0)
    }

