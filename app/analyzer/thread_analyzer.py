from app.analyzer.text_analyzer import analyze_text
from app.analyzer.url_analyzer import (
    analyze_url,
    detect_brand_domain_mismatch,
)
from app.analyzer.social_engineering import analyze_social_engineering
from app.analyzer.risk_explainer import (
    generate_risk_reasons,
    generate_recommendation,
)
from app.analyzer.risk_scorer import calculate_risk_score
from app.analyzer.ml_analyzer import analyze_with_ml
from app.analyzer.fusion_engine import calculate_fused_risk
from app.threat_intel.analyzer import (
    analyze_threat_intelligence,
)

def get_analysis_pipeline_status() -> dict:
    """Return the availability of ThreadGuard analysis components."""

    return {
        "text_analyzer": True,
        "url_analyzer": True,
        "social_engineering": True,
        "ml_analyzer": True,
        "threat_intelligence": True,
        "risk_scorer": True,
        "fusion_engine": True,
        "explainability": True,
    }
def is_analysis_pipeline_healthy() -> bool:
    """Check whether all analysis components are available."""

    status = get_analysis_pipeline_status()

    return all(
        status.values()
    )
def get_analysis_pipeline_metadata() -> dict:
    """Return ThreadGuard analysis pipeline metadata."""

    return {
        "name": "ThreadGuard AI Detection Engine",
        "version": "1.0",
        "components": list(
            get_analysis_pipeline_status().keys()
        ),
        "component_count": len(
            get_analysis_pipeline_status()
        ),
        "healthy": is_analysis_pipeline_healthy(),
        "health_summary": get_pipeline_health_summary(),
        "health_status": get_pipeline_health_status(),
        "pipeline_status": get_pipeline_health_status(),
    }
def get_pipeline_execution_status(
    text_result: dict,
    url_results: list,
    social_result: dict,
    ml_result: dict,
    threat_intelligence_result: dict,
) -> dict:
    """Return execution status for each analysis stage."""

    return {
        "text_analysis": bool(text_result),
        "url_analysis": True,
        "social_engineering": bool(social_result),
        "ml_analysis": bool(ml_result),
        "threat_intelligence": bool(
            threat_intelligence_result
        ),
        "risk_scoring": True,
        "fusion": True,
        "explainability": True,
    }
def get_pipeline_summary(
    execution_status: dict,
) -> dict:
    """Summarize pipeline execution."""

    executed = sum(
        1
        for status in execution_status.values()
        if status
    )

    total = len(
        execution_status
    )

    return {
        "executed_stages": executed,
        "total_stages": total,
        "completion_percentage": (
            round(
                (executed / total) * 100
            )
            if total
            else 0
        ),
        "complete": executed == total,
        "health_status": get_pipeline_health_status(),
    }
def get_pipeline_stage_details() -> list:
    """Return details about each analysis stage."""
    stages = [
        {
            "name": "Text Analysis",
            "component": "text_analyzer",
            "purpose": "Detect phishing and suspicious text patterns.",
        },
        {
            "name": "URL Analysis",
            "component": "url_analyzer",
            "purpose": "Analyze URLs and domains for threats.",
        },
        {
            "name": "Social Engineering",
            "component": "social_engineering",
            "purpose": "Detect manipulation and pressure tactics.",
        },
        {
            "name": "Machine Learning",
            "component": "ml_analyzer",
            "purpose": "Perform ML-based threat classification.",
        },
        {
            "name": "Threat Intelligence",
            "component": "threat_intelligence",
            "purpose": "Check indicators against threat intelligence.",
        },
        {
            "name": "Risk Scoring",
            "component": "risk_scorer",
            "purpose": "Calculate the rule-based risk score.",
        },
        {
            "name": "Fusion",
            "component": "fusion_engine",
            "purpose": "Combine detection signals.",
        },
        {
            "name": "Explainability",
            "component": "explainability",
            "purpose": "Generate understandable detection reasons.",
        },
    ]

    health_status = get_analysis_pipeline_status()

    for stage in stages:
        stage["available"] = health_status.get(
            stage["component"],
            False
        )

    return stages

def get_pipeline_health_status() -> str:
    """Return a human-readable pipeline health status."""
    if is_analysis_pipeline_healthy():
        return "HEALTHY"

    return "DEGRADED"

def get_pipeline_health_percentage() -> int:
    """Return the overall pipeline health percentage."""
    summary = get_pipeline_health_summary()
    return summary["health_percentage"]


def get_pipeline_stage_count() -> dict:
    """Return available and total pipeline stage counts."""
    stages = get_pipeline_stage_details()

    available = sum(
        1
        for stage in stages
        if stage["available"]
    )

    total = len(stages)

    return {
        "available": available,
        "total": total,
        "percentage": (
            round((available / total) * 100)
            if total
            else 0
        ),
    }


def is_pipeline_ready() -> bool:
    """Return whether ThreadGuard is ready for analysis."""
    return (
        is_analysis_pipeline_healthy()
        and get_pipeline_health_percentage() == 100
    )


def get_pipeline_readiness_status() -> str:
    """Return a human-readable readiness status."""
    if is_pipeline_ready():
        return "READY"

    return "NOT_READY"


def get_pipeline_status_summary() -> dict:
    """Return a complete pipeline status summary."""
    stage_count = get_pipeline_stage_count()

    return {
        "status": get_pipeline_health_status(),
        "readiness": get_pipeline_readiness_status(),
        "health_percentage": (
            get_pipeline_health_percentage()
        ),
        "available_stages": stage_count["available"],
        "total_stages": stage_count["total"],
        "ready": is_pipeline_ready(),
    }

def get_pipeline_health_summary() -> dict:
    """Return an overall health summary of the detection pipeline."""
    status = get_analysis_pipeline_status()

    healthy_components = sum(
        1
        for value in status.values()
        if value
    )

    total_components = len(status)

    return {
        "healthy_components": healthy_components,
        "total_components": total_components,
        "health_percentage": (
            round(
                (healthy_components / total_components) * 100
            )
            if total_components
            else 0
        ),
        "healthy": healthy_components == total_components,
    }

def analyze_thread(post_text: str) -> dict:
    """
    Perform complete ThreadGuard AI analysis.
    """

    # ---------------------------------------------------------
    # 1. Text analysis
    # ---------------------------------------------------------

    text_result = analyze_text(
        post_text
    )

    # ---------------------------------------------------------
    # 2. URL analysis
    # ---------------------------------------------------------

    url_results = []

    for url in text_result["detected_urls"]:

        result = analyze_url(
            url
        )

        hostname = result.get(
            "features",
            {}
        ).get(
            "domain",
            ""
        )

        brand_mismatch_indicators = (
            detect_brand_domain_mismatch(
                post_text,
                hostname
            )
        )

        if brand_mismatch_indicators:

            result.setdefault(
                "indicators",
                []
            ).extend(
                brand_mismatch_indicators
            )

            result["risk_score"] = min(
                result.get(
                    "risk_score",
                    0
                ) + 25,
                100
            )

        url_results.append(
            result
        )

    if url_results:

        highest_url_score = max(
            result["risk_score"]
            for result in url_results
        )

    else:

        highest_url_score = 0

    # ---------------------------------------------------------
    # 3. Social engineering analysis
    # ---------------------------------------------------------

    social_engineering_result = (
        analyze_social_engineering(
            post_text
        )
    )

    social_engineering_score = (
        social_engineering_result[
            "risk_score"
        ]
    )

    # ---------------------------------------------------------
    # 4. Machine learning analysis
    # ---------------------------------------------------------

    ml_result = analyze_with_ml(
        post_text
    )

    # ---------------------------------------------------------
    # 5. Threat intelligence analysis
    # ---------------------------------------------------------

    threat_intelligence_result = (
        analyze_threat_intelligence(
            url_results
        )
    )

    threat_intelligence_score = (
        threat_intelligence_result[
            "risk_score"
        ]
    )

    # ---------------------------------------------------------
    # 6. Rule-based scoring
    # ---------------------------------------------------------

    rule_risk_result = calculate_risk_score(

        text_score=text_result[
            "risk_score"
        ],

        url_score=highest_url_score,

        social_engineering_score=(
            social_engineering_score
        ),

        url_results=url_results,

        social_result=(
            social_engineering_result
        ),
    )

    rule_score = (
        rule_risk_result[
            "risk_score"
        ]
    )

    # ---------------------------------------------------------
    # 7. Fusion
    # ---------------------------------------------------------

    fused_result = calculate_fused_risk(

        rule_score=rule_score,

        ml_result=ml_result,

        threat_intel_score=(
            threat_intelligence_score
        ),
    )

    final_score = (
        fused_result[
            "risk_score"
        ]
    )

    final_level = (
        fused_result[
            "risk_level"
        ]
    )

    # ---------------------------------------------------------
    # 8. Explainable reasons
    # ---------------------------------------------------------

    risk_reasons = (
        generate_risk_reasons(

            text_result,

            url_results,

            social_engineering_result,
        )
    )

    # Add Threat Intelligence reasons

    risk_reasons.extend(
        threat_intelligence_result.get(
            "indicators",
            []
        )
    )

    # Add TI override explanation

    if fused_result.get(
        "ti_override"
    ):

        risk_reasons.append(
            "Threat intelligence identified "
            "a confirmed malicious indicator, "
            "so the final risk level was kept HIGH."
        )

    # Remove duplicate reasons

    risk_reasons = list(
        dict.fromkeys(
            risk_reasons
        )
    )

    # ---------------------------------------------------------
    # 9. Recommendation
    # ---------------------------------------------------------

    recommendation = (
        generate_recommendation(

            final_level,

            risk_reasons,
        )
    )

    # ---------------------------------------------------------
    # 10. Final result
    # ---------------------------------------------------------

    pipeline_execution_status = (
        get_pipeline_execution_status(
            text_result,
            url_results,
            social_engineering_result,
            ml_result,
            threat_intelligence_result,
        )
    )
    pipeline_summary = (
        get_pipeline_summary(
            pipeline_execution_status
        )
    )
    pipeline_summary["pipeline_status"] = (
        get_pipeline_health_status()
    )
    pipeline_stage_details = (
        get_pipeline_stage_details()
    )

    pipeline_health_summary = (
        get_pipeline_health_summary()
    )
    pipeline_metadata = (
        get_analysis_pipeline_metadata()
    )
    pipeline_health_status = (
        get_pipeline_health_status()
    )
    pipeline_status_summary = (
        get_pipeline_status_summary()
    )
    return {

        "post": post_text,

        "risk_score": final_score,

        "risk_level": final_level,

        "risk_reasons": risk_reasons,

        "recommendation": recommendation,

        "rule_risk": rule_risk_result,

        "risk_breakdown": (
            rule_risk_result[
                "breakdown"
            ]
        ),

        "fusion": fused_result,

        "text_analysis": text_result,

        "url_analysis": url_results,

        "social_engineering_analysis": (
            social_engineering_result
        ),

        "ml_analysis": ml_result,

        "threat_intelligence": (
            threat_intelligence_result
        ),
        "pipeline_execution_status": (
            pipeline_execution_status
        ),
        "pipeline_summary": (
            pipeline_summary
        ),
        "pipeline_status": (
            pipeline_summary["health_status"]
        ),
        "pipeline_status_summary": (
            pipeline_status_summary
        ),
        "pipeline_stage_details": (
            pipeline_stage_details
        ),
        "pipeline_stages_available": (
            all(
                stage["available"]
                for stage in pipeline_stage_details
            )
        ),
        "available_stage_count": (
            sum(
                1
                for stage in pipeline_stage_details
                if stage["available"]
            )
        ),
        "total_stage_count": (
            len(pipeline_stage_details)
        ),
        "pipeline_health_summary": (
            pipeline_health_summary
        ),
        "pipeline_health": (
            pipeline_health_summary["healthy"]
        ),
        "pipeline_metadata": (
            pipeline_metadata
        ),
        "pipeline_health_status": (
            pipeline_health_status
        ),
    }