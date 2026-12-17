"""
ThreadGuard AI - Campaign Analysis API
"""

from fastapi import APIRouter, HTTPException, Query

from app.analyzer.campaign_detector import (
    detect_campaign_patterns,
)
from app.database.repository import (
    get_campaign_analysis_posts,
)


router = APIRouter(
    prefix="/api/campaigns",
    tags=["Campaign Detection"],
)


@router.get("/analyze")
def analyze_campaign(
    limit: int = Query(
        100,
        ge=1,
        le=500,
    )
):
    """
    Analyze recently stored posts for
    campaign-level patterns.
    """

    try:
        posts = get_campaign_analysis_posts(
            limit=limit
        )

        result = detect_campaign_patterns(
            posts
        )

        return {
            "success": True,
            "posts_analyzed": len(posts),
            "campaign": result,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )