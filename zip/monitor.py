"""
ThreadGuard AI - Threads Monitoring Configuration
"""

DEFAULT_MONITOR_KEYWORDS = [
    "phishing",
    "scam",
    "giveaway",
    "investment",
    "account suspended",
    "security alert",
]


DEFAULT_SEARCH_TYPE = "RECENT"

DEFAULT_LIMIT = 25


class ThreadsMonitorConfig:
    """
    Configuration for real-time Threads monitoring.
    """

    def __init__(
        self,
        keywords: list[str] | None = None,
        search_type: str = DEFAULT_SEARCH_TYPE,
        limit: int = DEFAULT_LIMIT,
    ):
        self.keywords = (
            keywords
            if keywords is not None
            else DEFAULT_MONITOR_KEYWORDS.copy()
        )

        self.search_type = search_type.upper()

        self.limit = limit

        self.validate()

    def validate(self) -> None:
        """
        Validate monitoring configuration.
        """

        if not isinstance(self.keywords, list):
            raise TypeError(
                "Monitoring keywords must be a list."
            )

        if not self.keywords:
            raise ValueError(
                "At least one monitoring keyword is required."
            )

        cleaned_keywords = []

        for keyword in self.keywords:

            if not isinstance(keyword, str):
                raise TypeError(
                    "Monitoring keywords must be strings."
                )

            keyword = keyword.strip()

            if keyword:
                cleaned_keywords.append(keyword)

        if not cleaned_keywords:
            raise ValueError(
                "At least one valid monitoring keyword is required."
            )

        self.keywords = cleaned_keywords

        if self.search_type not in {
            "TOP",
            "RECENT",
        }:
            raise ValueError(
                "search_type must be TOP or RECENT."
            )

        if not isinstance(self.limit, int):
            raise TypeError(
                "Monitoring limit must be an integer."
            )

        if self.limit < 1 or self.limit > 100:
            raise ValueError(
                "Monitoring limit must be between 1 and 100."
            )

    def to_dict(self) -> dict:
        """
        Return monitoring configuration as a dictionary.
        """

        return {
            "keywords": self.keywords.copy(),
            "search_type": self.search_type,
            "limit": self.limit,
        }