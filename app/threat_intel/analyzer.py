"""
ThreadGuard AI - Threat Intelligence Analyzer
"""

import os

from app.threat_intel.reputation import (
    analyze_indicator,
)

from app.threat_intel.virustotal_provider import (
    VirusTotalProvider,
)


def _get_virustotal_provider() -> VirusTotalProvider:
    """Create the VirusTotal provider."""

    api_key = os.getenv(
        "THREAT_INTEL_API_KEY",
        ""
    )

    api_url = os.getenv(
        "VIRUSTOTAL_API_URL",
        "https://www.virustotal.com/api/v3"
    )

    timeout = int(
        os.getenv(
            "THREAT_INTEL_TIMEOUT",
            "5"
        )
    )

    return VirusTotalProvider(
        api_key=api_key,
        api_url=api_url,
        timeout=timeout,
    )


def _calculate_external_risk_score(
    result: dict
) -> int:
    """Convert external TI reputation into a risk score."""

    reputation = result.get(
        "reputation",
        "UNKNOWN"
    )

    severity = result.get(
        "severity",
        "NONE"
    )

    if reputation == "MALICIOUS":

        if severity == "HIGH":
            return 90

        if severity == "MEDIUM":
            return 75

        return 70

    if reputation == "SUSPICIOUS":

        if severity == "HIGH":
            return 70

        if severity == "MEDIUM":
            return 50

        return 40

    return 0


def _determine_ti_confidence(
    local_score: int,
    external_score: int,
    external_results: list
) -> str:
    """
    Determine confidence based on the available
    threat-intelligence evidence.
    """

    local_detected = local_score >= 70

    external_detected = any(
        result.get("reputation")
        in {
            "MALICIOUS",
            "SUSPICIOUS",
        }
        for result in external_results
    )

    if local_detected and external_detected:
        return "HIGH"

    if local_detected or external_detected:
        return "MEDIUM"

    if external_results:
        return "LOW"

    return "LOW"


def _determine_source_status(
    local_score: int,
    external_results: list,
    virustotal_configured: bool
) -> dict:
    """
    Describe which TI sources contributed
    useful information.
    """

    local_active = local_score >= 70

    external_active = any(
        result.get("reputation")
        in {
            "MALICIOUS",
            "SUSPICIOUS",
            "TRUSTED",
        }
        for result in external_results
    )

    return {
        "local_database": {
            "enabled": True,
            "active": local_active,
            "status": (
                "DETECTION"
                if local_active
                else "NO_MATCH"
            ),
        },
        "virustotal": {
            "enabled": virustotal_configured,
            "active": external_active,
            "status": (
                "DETECTION"
                if external_active
                else (
                    "AVAILABLE"
                    if virustotal_configured
                    else "NOT_CONFIGURED"
                )
            ),
        },
    }


def analyze_threat_intelligence(
    url_results: list
) -> dict:
    """
    Analyze detected URLs using:

    1. Local threat-intelligence database
    2. VirusTotal
    """

    reputation_results = []

    virustotal = _get_virustotal_provider()

    for url_result in url_results:

        url = url_result.get(
            "url",
            ""
        )

        domain = url_result.get(
            "domain",
            ""
        )

        if not url or not domain:
            continue

        # ---------------------------------------------
        # Local TI
        # ---------------------------------------------

        local_result = analyze_indicator(
            url=url,
            domain=domain,
        )

        local_score = local_result.get(
            "risk_score",
            0
        )

        # ---------------------------------------------
        # VirusTotal URL
        # ---------------------------------------------

        vt_url_result = (
            virustotal.check_url(url)
        )

        # ---------------------------------------------
        # VirusTotal domain
        # ---------------------------------------------

        vt_domain_result = (
            virustotal.check_domain(domain)
        )

        vt_results = []

        if (
            vt_url_result.get(
                "reputation"
            )
            != "UNKNOWN"
        ):
            vt_results.append(
                vt_url_result
            )

        if (
            vt_domain_result.get(
                "reputation"
            )
            != "UNKNOWN"
        ):
            vt_results.append(
                vt_domain_result
            )

        # ---------------------------------------------
        # VirusTotal risk score
        # ---------------------------------------------

        vt_scores = [
            _calculate_external_risk_score(
                result
            )
            for result in vt_results
        ]

        vt_score = (
            max(vt_scores)
            if vt_scores
            else 0
        )

        # ---------------------------------------------
        # Final TI score
        # ---------------------------------------------

        final_score = max(
            local_score,
            vt_score,
        )

        if final_score >= 70:
            risk_level = "HIGH"

        elif final_score >= 30:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

        # ---------------------------------------------
        # Indicators
        # ---------------------------------------------

        indicators = list(
            local_result.get(
                "indicators",
                []
            )
        )

        for result in vt_results:

            reputation = result.get(
                "reputation"
            )

            if reputation not in {
                "MALICIOUS",
                "SUSPICIOUS",
            }:
                continue

            indicator_type = result.get(
                "indicator_type",
                "indicator"
            )

            indicator = result.get(
                "indicator",
                ""
            )

            source = result.get(
                "source",
                "VirusTotal"
            )

            malicious_count = result.get(
                "malicious_detections",
                0
            )

            suspicious_count = result.get(
                "suspicious_detections",
                0
            )

            indicators.append(
                f"{indicator_type.title()} "
                f"{indicator} was identified as "
                f"{reputation} by {source} "
                f"({malicious_count} malicious, "
                f"{suspicious_count} suspicious detections)."
            )

        # ---------------------------------------------
        # Confidence
        # ---------------------------------------------

        confidence = _determine_ti_confidence(
            local_score=local_score,
            external_score=vt_score,
            external_results=vt_results,
        )

        # ---------------------------------------------
        # Source status
        # ---------------------------------------------

        source_status = _determine_source_status(
            local_score=local_score,
            external_results=vt_results,
            virustotal_configured=(
                virustotal.configured
            ),
        )

        reputation_results.append(
            {
                "url": url,
                "domain": domain,
                "risk_score": final_score,
                "risk_level": risk_level,
                "confidence": confidence,
                "indicators": list(
                    dict.fromkeys(
                        indicators
                    )
                ),
                "local_risk_score": local_score,
                "virustotal_risk_score": vt_score,
                "url_reputation": (
                    local_result.get(
                        "url_reputation",
                        {}
                    )
                ),
                "domain_reputation": (
                    local_result.get(
                        "domain_reputation",
                        {}
                    )
                ),
                "virustotal_url": (
                    vt_url_result
                ),
                "virustotal_domain": (
                    vt_domain_result
                ),
                "source_status": source_status,
            }
        )

    # ---------------------------------------------
    # Overall score
    # ---------------------------------------------

    if reputation_results:

        highest_score = max(
            result["risk_score"]
            for result in reputation_results
        )

    else:
        highest_score = 0

    if highest_score >= 70:
        risk_level = "HIGH"

    elif highest_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    # ---------------------------------------------
    # Indicators
    # ---------------------------------------------

    indicators = []

    for result in reputation_results:

        indicators.extend(
            result.get(
                "indicators",
                []
            )
        )

    # ---------------------------------------------
    # External results
    # ---------------------------------------------

    external_results = []

    for result in reputation_results:

        vt_url = result.get(
            "virustotal_url",
            {}
        )

        vt_domain = result.get(
            "virustotal_domain",
            {}
        )

        if vt_url.get(
            "reputation"
        ) != "UNKNOWN":

            external_results.append(
                vt_url
            )

        if vt_domain.get(
            "reputation"
        ) != "UNKNOWN":

            external_results.append(
                vt_domain
            )

    # ---------------------------------------------
    # Overall confidence
    # ---------------------------------------------

    if reputation_results:

        confidence_levels = [
            result.get(
                "confidence",
                "LOW"
            )
            for result in reputation_results
        ]

        if "HIGH" in confidence_levels:
            overall_confidence = "HIGH"

        elif "MEDIUM" in confidence_levels:
            overall_confidence = "MEDIUM"

        else:
            overall_confidence = "LOW"

    else:
        overall_confidence = "LOW"

    # ---------------------------------------------
    # Source summary
    # ---------------------------------------------

    local_active = any(
        result.get(
            "local_risk_score",
            0
        ) >= 70
        for result in reputation_results
    )

    virustotal_active = any(
        result.get(
            "virustotal_risk_score",
            0
        ) >= 40
        for result in reputation_results
    )

    return {
        "risk_score": highest_score,
        "risk_level": risk_level,
        "confidence": overall_confidence,
        "indicators": list(
            dict.fromkeys(
                indicators
            )
        ),
        "results": reputation_results,
        "external_provider": {
            "name": "VirusTotal",
            "configured": (
                virustotal.configured
            ),
            "enabled": True,
        },
        "external_results": external_results,
        "source_summary": {
            "local_database": {
                "enabled": True,
                "active": local_active,
            },
            "virustotal": {
                "enabled": (
                    virustotal.configured
                ),
                "active": virustotal_active,
            },
        },
    }


def fuse_threat_intelligence(
    local_result: dict,
    external_results: list | None = None
) -> dict:
    """
    Combine local and external TI results.
    """

    external_results = (
        external_results or []
    )

    results = [
        local_result
    ] + external_results

    malicious = [
        result
        for result in results
        if result.get(
            "reputation"
        ) == "MALICIOUS"
    ]

    suspicious = [
        result
        for result in results
        if result.get(
            "reputation"
        ) == "SUSPICIOUS"
    ]

    if malicious:

        reputation = "MALICIOUS"
        severity = "HIGH"

    elif suspicious:

        reputation = "SUSPICIOUS"
        severity = "MEDIUM"

    else:

        reputation = local_result.get(
            "reputation",
            "UNKNOWN"
        )

        severity = local_result.get(
            "severity",
            "NONE"
        )

    explanations = []

    for result in results:

        if result.get(
            "reputation"
        ) == "MALICIOUS":

            explanations.append(
                f"{result.get('indicator_type', 'indicator').title()} "
                f"{result.get('indicator')} was identified as "
                "MALICIOUS by "
                f"{result.get('source', 'Threat Intelligence')}."
            )

        elif result.get(
            "reputation"
        ) == "SUSPICIOUS":

            explanations.append(
                f"{result.get('indicator_type', 'indicator').title()} "
                f"{result.get('indicator')} was identified as "
                "SUSPICIOUS by "
                f"{result.get('source', 'Threat Intelligence')}."
            )

    return {
        "reputation": reputation,
        "severity": severity,
        "results": results,
        "source_count": len(results),
        "confidence": (
            "HIGH"
            if len(malicious) >= 2
            else "MEDIUM"
            if malicious or suspicious
            else "LOW"
        ),
        "explanations": explanations,
    }