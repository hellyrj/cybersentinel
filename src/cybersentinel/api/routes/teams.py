"""Team data endpoints for the CyberSentinel dashboard."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Query

from cybersentinel.api import config


router = APIRouter(prefix="/api", tags=["Teams"])


def load_exports(
    directory: Path,
    filename: str,
) -> list[dict[str, Any]]:
    """Load valid JSON export records from a directory."""

    if not directory.is_dir():
        return []

    records = []

    for path in sorted(directory.glob(f"*/{filename}")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))

            if isinstance(data, dict):
                records.append(data)

        except (OSError, json.JSONDecodeError):
            continue

    return records


def verify_evaluation_integrity(
    evaluation_path: Path,
) -> str:
    """Verify an evaluation export against its SHA-256 checksum."""

    checksum_path = evaluation_path.parent / "SHA256SUMS"

    if not checksum_path.is_file():
        return "missing"

    try:
        expected_text = checksum_path.read_text(
            encoding="utf-8"
        ).strip()

        match = re.fullmatch(
            r"([0-9a-fA-F]{64})  evaluation\.json",
            expected_text,
        )

        if match is None:
            return "invalid"

        actual_digest = hashlib.sha256(
            evaluation_path.read_bytes()
        ).hexdigest()

        return (
            "valid"
            if actual_digest == match.group(1).lower()
            else "invalid"
        )

    except OSError:
        return "invalid"


@router.get("/simulations")
def list_simulations() -> dict[str, Any]:
    """List Red Team simulation manifests."""

    simulations = load_exports(
        config.EXPORTS_DIR,
        "simulation.json",
    )

    simulations.sort(
        key=lambda item: item.get("started_at", ""),
        reverse=True,
    )

    return {
        "count": len(simulations),
        "simulations": simulations,
    }


@router.get("/evaluations")
def list_evaluations(
    correlation_status: Literal[
        "matched",
        "partial",
        "unmatched",
        "inconclusive",
    ] | None = None,
    detection_outcome: Literal[
        "detected",
        "observed_not_detected",
        "not_observed",
        "inconclusive",
    ] | None = None,
    integrity_status: Literal[
        "valid",
        "invalid",
        "missing",
    ] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List and filter Purple Team evaluation exports."""

    evaluations = []

    if config.EVALUATIONS_DIR.is_dir():
        for path in sorted(
            config.EVALUATIONS_DIR.glob("*/evaluation.json")
        ):
            try:
                evaluation = json.loads(
                    path.read_text(encoding="utf-8")
                )

                if not isinstance(evaluation, dict):
                    continue

                status = verify_evaluation_integrity(path)

                if (
                    correlation_status is not None
                    and evaluation.get("correlation_status")
                    != correlation_status
                ):
                    continue

                detection = evaluation.get(
                    "detection_result", {}
                )

                if (
                    detection_outcome is not None
                    and detection.get("outcome")
                    != detection_outcome
                ):
                    continue

                if (
                    integrity_status is not None
                    and status != integrity_status
                ):
                    continue

                evaluations.append({
                    **evaluation,
                    "integrity_status": status,
                })

            except (OSError, json.JSONDecodeError):
                continue

    evaluations.sort(
        key=lambda item: item.get("evaluated_at", ""),
        reverse=True,
    )

    total = len(evaluations)

    return {
        "count": total,
        "limit": limit,
        "offset": offset,
        "evaluations": evaluations[offset:offset + limit],
    }
