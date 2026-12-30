
"""Base interface for Blue Team detection rules."""

from abc import ABC, abstractmethod

from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)


class DetectionRule(ABC):
    """Defines the interface every detection rule must implement."""

    rule_id: str
    rule_name: str
    severity: str

    @abstractmethod
    def detect(
        self,
        context: DetectionContext,
    ) -> list[DetectionFinding]:
        """Analyze network observations and return detection findings."""
        raise NotImplementedError
