
"""JSON Schema validation for CyberSentinel shared data contracts."""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator, FormatChecker


SchemaName = Literal[
    "simulation",
    "network_event",
    "alert",
    "evaluation",
]

SCHEMA_FILES: dict[str, str] = {
    "simulation": "simulation.schema.json",
    "network_event": "network_event.schema.json",
    "alert": "alert.schema.json",
    "evaluation": "evaluation.schema.json",
}

# validation.py -> shared -> cybersentinel -> src -> project root
PROJECT_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIRECTORY = PROJECT_ROOT / "schemas"


class DataValidationError(Exception):
    """Raised when a record does not satisfy its JSON Schema."""

    def __init__(self, schema_name: str, errors: list[str]) -> None:
        self.schema_name = schema_name
        self.errors = errors

        details = "\n".join(f"- {error}" for error in errors)
        super().__init__(
            f"Record failed {schema_name!r} schema validation:\n{details}"
        )


@lru_cache(maxsize=4)
def load_schema(schema_name: SchemaName) -> dict[str, Any]:
    """Load and validate a CyberSentinel JSON Schema."""

    if schema_name not in SCHEMA_FILES:
        raise ValueError(f"Unknown schema name: {schema_name}")

    schema_path = SCHEMA_DIRECTORY / SCHEMA_FILES[schema_name]

    if not schema_path.is_file():
        raise FileNotFoundError(
            f"Schema file not found: {schema_path}"
        )

    import json

    with schema_path.open("r", encoding="utf-8") as file:
        schema = json.load(file)

    Draft202012Validator.check_schema(schema)

    return schema


def validate_record(
    schema_name: SchemaName,
    record: Any,
) -> None:
    """
    Validate a record against a named CyberSentinel schema.

    Returns None when valid.
    Raises DataValidationError when invalid.
    """

    schema = load_schema(schema_name)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker(),
    )

    validation_errors = sorted(
        validator.iter_errors(record),
        key=lambda error: list(error.absolute_path),
    )

    if validation_errors:
        messages = []

        for error in validation_errors:
            location = (
                "/" + "/".join(str(part) for part in error.absolute_path)
                if error.absolute_path
                else "$"
            )

            messages.append(f"{location}: {error.message}")

        raise DataValidationError(schema_name, messages)
