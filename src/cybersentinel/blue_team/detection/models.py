
"""Data models used by the Blue Team detection engine."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence


@dataclass(frozen=True, slots=True)
class DetectionFinding:
    """Represents suspicious activity identified by a detection rule."""

    rule_id: str
    rule_name: str
    severity: str
    description: str
    source_ip: str
    event_ids: tuple[str, ...]
    detected_at: str
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DetectionContext:
    """Provides network observations to detection rules."""

    events: Sequence[Mapping[str, Any]]
    analyzed_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
