from abc import ABC, abstractmethod


class ThreatIntelProvider(ABC):
    """Base interface for threat-intelligence providers."""

    @abstractmethod
    def check_url(self, url: str) -> dict:
        """Check URL reputation."""
        raise NotImplementedError

    @abstractmethod
    def check_domain(self, domain: str) -> dict:
        """Check domain reputation."""
        raise NotImplementedError