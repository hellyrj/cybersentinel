"""Tests for Purple Team evaluation exporting."""

import hashlib
import json
from pathlib import Path
from uuid import uuid4

import pytest

from cybersentinel.purple_team.evaluation_exporter import (
    EvaluationExporter,
    EvaluationExportError,
)
from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


@pytest.fixture
def valid_evaluation() -> dict:
    event_id = str(uuid4())
    alert_id = str(uuid4())

    return {
        "schema_version": "1.0",
        "evaluation_id": str(uuid4()),
        "simulation_id": str(uuid4()),
        "evaluated_at": "2026-12-31T10:00:00Z",
        "correlation_status": "matched",
        "attempted_activity": {
            "attempted_count": 1,
            "protocol": "TCP",
        },
        "observed_activity": {
            "observed_count": 1,
            "event_ids": [event_id],
        },
        "detection_result": {
            "outcome": "detected",
            "detected_count": 1,
            "alert_ids": [alert_id],
        },
        "metrics": {
            "observation_rate": 1.0,
            "detection_rate": 1.0,
        },
        "limitations": [],
    }


@pytest.fixture
def exporter() -> EvaluationExporter:
    return EvaluationExporter()


def test_exports_evaluation(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    assert result.export_directory.is_dir()
    assert result.evaluation_path.is_file()
    assert result.checksum_path.is_file()


def test_exported_evaluation_contains_original_data(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    exported = json.loads(
        result.evaluation_path.read_text(encoding="utf-8")
    )

    assert exported == valid_evaluation


def test_exported_evaluation_passes_schema_validation(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    exported = json.loads(
        result.evaluation_path.read_text(encoding="utf-8")
    )

    validate_record("evaluation", exported)


def test_creates_correct_sha256_checksum(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    actual_digest = hashlib.sha256(
        result.evaluation_path.read_bytes()
    ).hexdigest()

    assert result.sha256 == actual_digest


def test_checksum_file_uses_exchange_format(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    expected = f"{result.sha256}  evaluation.json\n"

    assert result.checksum_path.read_text(
        encoding="utf-8"
    ) == expected


def test_export_directory_uses_evaluation_id(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    assert result.export_directory.name == (
        valid_evaluation["evaluation_id"]
    )


def test_rejects_invalid_evaluation(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    invalid_evaluation = {
        **valid_evaluation,
        "correlation_status": "invalid",
    }

    with pytest.raises(DataValidationError):
        exporter.export(invalid_evaluation, tmp_path)

    assert not tmp_path.exists() or list(tmp_path.iterdir()) == []


def test_refuses_to_overwrite_existing_export(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    destination = tmp_path / valid_evaluation["evaluation_id"]
    destination.mkdir(parents=True)

    sentinel = destination / "existing.txt"
    sentinel.write_text("preserve this file", encoding="utf-8")

    with pytest.raises(EvaluationExportError, match="already exists"):
        exporter.export(valid_evaluation, tmp_path)

    assert sentinel.read_text(encoding="utf-8") == "preserve this file"


def test_exports_different_evaluations_separately(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    first = exporter.export(valid_evaluation, tmp_path)

    second_evaluation = {
        **valid_evaluation,
        "evaluation_id": str(uuid4()),
    }

    second = exporter.export(second_evaluation, tmp_path)

    assert first.export_directory != second.export_directory
    assert first.evaluation_path.is_file()
    assert second.evaluation_path.is_file()


def test_export_result_contains_correct_paths(
    exporter: EvaluationExporter,
    valid_evaluation: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_evaluation, tmp_path)

    assert result.evaluation_path == (
        result.export_directory / "evaluation.json"
    )
    assert result.checksum_path == (
        result.export_directory / "SHA256SUMS"
    )
