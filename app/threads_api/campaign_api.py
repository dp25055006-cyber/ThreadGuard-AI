"""
ThreadGuard AI - Campaign & Account Analysis API
"""

from fastapi import APIRouter, HTTPException, Query

from app.analyzer.campaign_detector import (
    analyze_account_activity,
    detect_campaign_patterns,
)

from app.database.campaign_repository import (
    get_account_activity,
    get_campaign_posts,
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
    Analyze recently stored Threads posts
    for campaign-level patterns.
    """

    try:
        posts = get_campaign_posts(
            limit=limit
        )

        campaign = detect_campaign_patterns(
            posts
        )

        account_activity = (
            analyze_account_activity(posts)
        )

        return {
            "success": True,
            "posts_analyzed": len(posts),
            "campaign": campaign,
            "account_activity": account_activity,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )


@router.get("/accounts")
def analyze_accounts(
    limit: int = Query(
        500,
        ge=1,
        le=1000,
    )
):
    """
    Analyze account-level activity.

    Returns activity statistics for each
    Threads username found in stored metadata.
    """

    try:

        accounts = get_account_activity(
            limit=limit
        )

        return {
            "success": True,
            "accounts_analyzed": len(accounts),
            "accounts": accounts,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )