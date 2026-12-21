"""Validate a complete CyberSentinel sample exchange package."""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DIR = ROOT / "examples" / "sample_exchange"

sys.path.insert(0, str(ROOT / "src"))

from cybersentinel.shared.integrity import (
    DataIntegrityError,
    validate_alert_integrity,
    validate_evaluation_integrity,
    validate_simulation_integrity,
)
from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


DATA_FILES = {
    "simulation.json": ("simulation", False),
    "network_events.json": ("network_event", True),
    "alerts.json": ("alert", True),
    "evaluation.json": ("evaluation", False),
}


def load_json(filename: str) -> Any:
    """Load a JSON file from the exchange package."""

    path = PACKAGE_DIR / filename

    if not path.is_file():
        raise FileNotFoundError(f"Missing package file: {filename}")

    with path.open(encoding="utf-8") as file:
        return json.load(file)


def validate_checksums() -> None:
    """Verify SHA-256 checksums for all package JSON files."""

    checksum_path = PACKAGE_DIR / "SHA256SUMS"

    if not checksum_path.is_file():
        raise FileNotFoundError("Missing SHA256SUMS file.")

    expected: dict[str, str] = {}

    for line in checksum_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue

        digest, filename = line.split(maxsplit=1)
        filename = filename.strip()

        if filename.startswith("*"):
            filename = filename[1:]

        if Path(filename).name != filename:
            raise ValueError(f"Invalid checksum filename: {filename}")

        if filename in expected:
            raise ValueError(f"Duplicate checksum entry: {filename}")

        expected[filename] = digest

    required = {*DATA_FILES, "exchange_manifest.json"}

    if set(expected) != required:
        raise ValueError(
            "SHA256SUMS must contain exactly these files: "
            + ", ".join(sorted(required))
        )

    for filename, expected_digest in expected.items():
        actual_digest = hashlib.sha256(
            (PACKAGE_DIR / filename).read_bytes()
        ).hexdigest()

        if actual_digest != expected_digest:
            raise ValueError(f"Checksum mismatch: {filename}")

        print(f"CHECKSUM OK: {filename}")


def validate_package_manifest(manifest: dict[str, Any]) -> None:
    """Check package metadata and declared record counts."""

    if manifest.get("package_version") != "1.0":
        raise ValueError("Unsupported package version.")

    declared_files = manifest.get("files")

    if not isinstance(declared_files, dict):
        raise ValueError("Manifest files must be an object.")

    if set(declared_files) != set(DATA_FILES):
        raise ValueError(
            "Manifest must declare exactly the four exchange data files."
        )


def main() -> int:
    print("CyberSentinel Sample Exchange Validation")
    print("=" * 45)

    try:
        validate_checksums()

        manifest = load_json("exchange_manifest.json")
        validate_package_manifest(manifest)

        records: dict[str, Any] = {}

        for filename, (schema_name, is_collection) in DATA_FILES.items():
            data = load_json(filename)

            items = data if is_collection else [data]

            if not isinstance(items, list):
                raise ValueError(
                    f"{filename} must contain "
                    + ("a JSON array." if is_collection else "one JSON object.")
                )

            declaration = manifest["files"][filename]

            if declaration.get("record_type") != schema_name:
                raise ValueError(
                    f"Incorrect record_type declared for {filename}."
                )

            if declaration.get("record_count") != len(items):
                raise ValueError(
                    f"Record count mismatch in {filename}."
                )

            for index, record in enumerate(items):
                try:
                    validate_record(schema_name, record)
                except DataValidationError as exc:
                    raise ValueError(
                        f"{filename}, record {index}: {exc}"
                    ) from exc

            records[schema_name] = items if is_collection else items[0]

            print(
                f"SCHEMA OK: {filename} "
                f"({len(items)} record(s))"
            )

        simulation = records["simulation"]
        events = records["network_event"]
        alerts = records["alert"]
        evaluation = records["evaluation"]

        validate_simulation_integrity(simulation)
        print("INTEGRITY OK: simulation")

        for alert in alerts:
            validate_alert_integrity(alert, events)

        print(f"INTEGRITY OK: {len(alerts)} alert(s)")

        validate_evaluation_integrity(
            evaluation,
            simulation=simulation,
            events=events,
            alerts=alerts,
        )

        print("INTEGRITY OK: evaluation")

        print("=" * 45)
        print("EXCHANGE PACKAGE VALIDATION PASSED")
        print(
            f"Records: 1 simulation, {len(events)} events, "
            f"{len(alerts)} alerts, 1 evaluation"
        )

        return 0

    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        DataIntegrityError,
    ) as exc:
        print(f"\nEXCHANGE PACKAGE VALIDATION FAILED:\n{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
