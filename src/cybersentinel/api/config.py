"""Configuration for the CyberSentinel dashboard API."""

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[3]


def configured_path(environment_variable: str, default: str) -> Path:
    """Resolve a data path from an environment variable or project default."""

    value = os.getenv(environment_variable, default)
    path = Path(value).expanduser()

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    return path.resolve()


EVENTS_DB = configured_path(
    "CYBERSENTINEL_EVENTS_DB",
    "data/events.db",
)

ALERTS_DB = configured_path(
    "CYBERSENTINEL_ALERTS_DB",
    "data/alerts.db",
)

EXPORTS_DIR = configured_path(
    "CYBERSENTINEL_EXPORTS_DIR",
    "exports",
)

EVALUATIONS_DIR = configured_path(
    "CYBERSENTINEL_EVALUATIONS_DIR",
    "evaluations",
)
