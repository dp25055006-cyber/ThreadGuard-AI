"""
ThreadGuard AI - Campaign & Account-Level Detection
"""

from collections import Counter
from urllib.parse import urlparse

from app.analyzer.text_analyzer import extract_urls


def _normalize_domain(url: str) -> str:
    """Extract a normalized domain from a URL."""

    try:
        domain = urlparse(url).netloc.lower()

        if domain.startswith("www."):
            domain = domain[4:]

        return domain

    except Exception:
        return ""


def _normalize_text(text: str) -> str:
    """Normalize text for comparison."""

    return " ".join(
        text.lower().split()
    )


def _extract_accounts(posts: list) -> list:
    """Extract usernames from Threads posts."""

    accounts = []

    for post in posts:

        username = (
            post.get("username")
            or post.get("user")
            or post.get("author")
            or ""
        )

        if username:
            accounts.append(
                str(username).lower()
            )

    return accounts


def _extract_domains(posts: list) -> list:
    """Extract domains used across posts."""

    domains = []

    for post in posts:

        text = post.get(
            "text",
            ""
        )

        for url in extract_urls(text):

            domain = _normalize_domain(url)

            if domain:
                domains.append(domain)

    return domains


def _extract_phrases(posts: list) -> list:
    """
    Extract repeated phrases from suspicious posts.

    Uses word-level 3-word sequences to identify
    recurring campaign language.
    """

    phrases = []

    for post in posts:

        text = _normalize_text(
            post.get(
                "text",
                ""
            )
        )

        words = text.split()

        if len(words) < 3:
            continue

        for index in range(
            len(words) - 2
        ):

            phrase = " ".join(
                words[
                    index:index + 3
                ]
            )

            phrases.append(phrase)

    return phrases


def detect_campaign_patterns(
    posts: list
) -> dict:
    """
    Detect repeated indicators across multiple posts.
    """

    if not isinstance(posts, list):
        raise TypeError(
            "posts must be a list"
        )

    valid_posts = [
        post
        for post in posts
        if isinstance(post, dict)
    ]

    post_count = len(
        valid_posts
    )

    if post_count == 0:

        return {
            "campaign_detected": False,
            "campaign_score": 0,
            "campaign_level": "LOW",
            "post_count": 0,
            "repeated_accounts": [],
            "repeated_domains": [],
            "repeated_phrases": [],
            "signals": [],
            "explanations": [],
        }

    # -------------------------------------------------
    # Account repetition
    # -------------------------------------------------

    account_counts = Counter(
        _extract_accounts(
            valid_posts
        )
    )

    repeated_accounts = [
        {
            "account": account,
            "count": count,
        }
        for account, count
        in account_counts.items()
        if count >= 2
    ]

    # -------------------------------------------------
    # Domain repetition
    # -------------------------------------------------

    domain_counts = Counter(
        _extract_domains(
            valid_posts
        )
    )

    repeated_domains = [
        {
            "domain": domain,
            "count": count,
        }
        for domain, count
        in domain_counts.items()
        if count >= 2
    ]

    # -------------------------------------------------
    # Phrase repetition
    # -------------------------------------------------

    phrase_counts = Counter(
        _extract_phrases(
            valid_posts
        )
    )

    repeated_phrases = [
        {
            "phrase": phrase,
            "count": count,
        }
        for phrase, count
        in phrase_counts.items()
        if count >= 2
    ]

    # -------------------------------------------------
    # Campaign signals
    # -------------------------------------------------

    signals = []
    explanations = []

    if repeated_accounts:

        signals.append(
            "REPEATED_ACCOUNT"
        )

        explanations.append(
            "The same account appears "
            "across multiple analyzed posts."
        )

    if repeated_domains:

        signals.append(
            "REPEATED_DOMAIN"
        )

        explanations.append(
            "The same domain appears "
            "across multiple analyzed posts."
        )

    if repeated_phrases:

        signals.append(
            "REPEATED_LANGUAGE"
        )

        explanations.append(
            "Similar language appears "
            "across multiple analyzed posts."
        )

    # -------------------------------------------------
    # Campaign score
    # -------------------------------------------------

    campaign_score = 0

    if repeated_accounts:
        campaign_score += 30

    if repeated_domains:
        campaign_score += 40

    if repeated_phrases:
        campaign_score += 30

    campaign_score = min(
        campaign_score,
        100
    )

    if campaign_score >= 70:

        campaign_level = "HIGH"

    elif campaign_score >= 30:

        campaign_level = "MEDIUM"

    else:

        campaign_level = "LOW"

    campaign_detected = (
        len(signals) >= 1
        and campaign_score >= 30
    )

    return {
        "campaign_detected": campaign_detected,
        "campaign_score": campaign_score,
        "campaign_level": campaign_level,
        "post_count": post_count,
        "repeated_accounts": repeated_accounts,
        "repeated_domains": repeated_domains,
        "repeated_phrases": repeated_phrases,
        "signals": signals,
        "explanations": explanations,
    }


def analyze_account_activity(
    posts: list
) -> dict:
    """
    Analyze activity patterns for individual accounts.
    """

    if not isinstance(posts, list):
        raise TypeError(
            "posts must be a list"
        )

    account_counts = Counter(
        _extract_accounts(
            posts
        )
    )

    accounts = []

    for account, count in (
        account_counts.items()
    ):

        accounts.append(
            {
                "account": account,
                "post_count": count,
                "repeated": count >= 2,
            }
        )

    return {
        "account_count": len(
            accounts
        ),
        "accounts": accounts,
    }