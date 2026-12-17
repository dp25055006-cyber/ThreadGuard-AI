"""
ThreadGuard AI - Risk Fusion Engine

Combines:
    1. Rule-based analysis
    2. Machine learning analysis
    3. Threat intelligence

The rule engine remains the primary signal.
ML is treated as a supporting signal because the
current model is trained on a relatively small
synthetic dataset.
"""


ML_LABEL_RISK = {
    "SAFE": 0,
    "PHISHING": 80,
    "SCAM": 75,
    "SOCIAL_ENGINEERING": 70,
    "IMPERSONATION": 75,
    "MALICIOUS_URL": 90,
    "GIVEAWAY_SCAM": 65,
    "INVESTMENT_SCAM": 75,
}


def get_ml_risk_score(ml_result: dict) -> int:
    """
    Convert the ML prediction into a risk score.

    The ML score is adjusted by model confidence.
    """

    prediction = ml_result.get(
        "prediction",
        "SAFE"
    )

    confidence = float(
        ml_result.get(
            "confidence",
            0
        )
    )

    base_score = ML_LABEL_RISK.get(
        prediction,
        0
    )

    adjusted_score = base_score * confidence

    return round(adjusted_score)


def calculate_fused_risk(
    rule_score: int,
    ml_result: dict,
    threat_intel_score: int,
) -> dict:
    """
    Combine rule, ML, and threat-intelligence signals.

    Weights:
        Rule = 55%
        Threat Intelligence = 30%
        ML = 15%

    Safety rules:
        - Strong threat intelligence cannot be downgraded.
        - A MEDIUM/HIGH rule result cannot be downgraded
          to LOW by a weak ML prediction.
    """

    RULE_WEIGHT = 0.55
    TI_WEIGHT = 0.30
    ML_WEIGHT = 0.15

    # ---------------------------------------------------------
    # Calculate ML risk
    # ---------------------------------------------------------

    ml_score = get_ml_risk_score(
        ml_result
    )

    # ---------------------------------------------------------
    # Calculate weighted contributions
    # ---------------------------------------------------------

    rule_contribution = (
        rule_score * RULE_WEIGHT
    )

    ti_contribution = (
        threat_intel_score * TI_WEIGHT
    )

    ml_contribution = (
        ml_score * ML_WEIGHT
    )

    weighted_score = (
        rule_contribution
        + ti_contribution
        + ml_contribution
    )

    # ---------------------------------------------------------
    # Start with weighted score
    # ---------------------------------------------------------

    final_score = round(
        weighted_score
    )

    final_score = max(
        0,
        min(
            final_score,
            100
        )
    )

    # ---------------------------------------------------------
    # Rule-based minimum safeguard
    # ---------------------------------------------------------
    #
    # If the rule engine has already identified
    # MEDIUM/HIGH risk, do not allow a weak ML
    # result to downgrade it to LOW.
    #
    # MEDIUM starts at 30.
    # ---------------------------------------------------------

    rule_floor_applied = False

    if rule_score >= 70 and final_score < 70:

        final_score = 70

        rule_floor_applied = True

    elif rule_score >= 30 and final_score < 30:

        final_score = 30

        rule_floor_applied = True

    # ---------------------------------------------------------
    # Strong Threat Intelligence override
    # ---------------------------------------------------------
    #
    # A strong TI match should keep the result HIGH.
    # ---------------------------------------------------------

    ti_override = False

    if threat_intel_score >= 70:

        if final_score < 70:
            final_score = 70

        ti_override = True

    # ---------------------------------------------------------
    # Final score protection
    # ---------------------------------------------------------

    final_score = max(
        0,
        min(
            final_score,
            100
        )
    )

    # ---------------------------------------------------------
    # Risk level
    # ---------------------------------------------------------

    if final_score >= 70:

        risk_level = "HIGH"

    elif final_score >= 30:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"

    # ---------------------------------------------------------
    # Return complete fusion result
    # ---------------------------------------------------------

    return {

        "risk_score": final_score,

        "risk_level": risk_level,

        "signals": {

            "rule_score": rule_score,

            "ml_score": ml_score,

            "ml_prediction": ml_result.get(
                "prediction",
                "SAFE"
            ),

            "ml_confidence": ml_result.get(
                "confidence",
                0
            ),

            "threat_intelligence_score": (
                threat_intel_score
            ),
        },

        "weights": {

            "rule": RULE_WEIGHT,

            "threat_intelligence": TI_WEIGHT,

            "ml": ML_WEIGHT,
        },

        "contributions": {

            "rule": round(
                rule_contribution,
                2
            ),

            "threat_intelligence": round(
                ti_contribution,
                2
            ),

            "ml": round(
                ml_contribution,
                2
            ),
        },

        "rule_floor_applied": (
            rule_floor_applied
        ),

        "ti_override": (
            ti_override
        ),
    }
    