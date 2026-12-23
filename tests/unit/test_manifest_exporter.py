
"""Tests for simulation manifest exporting."""

import hashlib
import json
from pathlib import Path
from uuid import uuid4

import pytest

from cybersentinel.red_team.manifest_exporter import (
    ManifestExporter,
    ManifestExportError,
)
from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


@pytest.fixture
def valid_manifest() -> dict:
    return {
        "schema_version": "1.0",
        "simulation_id": str(uuid4()),
        "scenario_id": "TS-01",
        "scenario_name": "Controlled TCP connection activity",
        "protocol": "TCP",
        "target": {
            "ip": "127.0.0.1",
            "port": 8080,
        },
        "started_at": "2026-12-23T10:00:00Z",
        "ended_at": "2026-12-23T10:00:10Z",
        "status": "completed",
        "statistics": {
            "attempted_count": 5,
            "successful_send_count": 5,
            "failed_send_count": 0,
        },
        "description": "Controlled local lab simulation.",
    }


@pytest.fixture
def exporter() -> ManifestExporter:
    return ManifestExporter()


def test_exports_manifest(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    assert result.export_directory.is_dir()
    assert result.manifest_path.is_file()
    assert result.checksum_path.is_file()


def test_exported_manifest_contains_original_data(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    exported = json.loads(
        result.manifest_path.read_text(encoding="utf-8")
    )

    assert exported == valid_manifest


def test_exported_manifest_passes_schema_validation(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    exported = json.loads(
        result.manifest_path.read_text(encoding="utf-8")
    )

    validate_record("simulation", exported)


def test_creates_correct_sha256_checksum(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    actual_digest = hashlib.sha256(
        result.manifest_path.read_bytes()
    ).hexdigest()

    assert result.sha256 == actual_digest


def test_checksum_file_uses_exchange_format(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    expected = (
        f"{result.sha256}  simulation.json\n"
    )

    assert result.checksum_path.read_text(
        encoding="utf-8"
    ) == expected


def test_export_directory_uses_simulation_id(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    assert result.export_directory.name == valid_manifest["simulation_id"]



def test_rejects_invalid_manifest(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    invalid_manifest = {
        **valid_manifest,
        "protocol": "INVALID",
    }

    with pytest.raises(DataValidationError):
        exporter.export(invalid_manifest, tmp_path)

    # The exporter must not create any files for an invalid manifest.
    assert list(tmp_path.iterdir()) == []



def test_refuses_to_overwrite_existing_export(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    destination = tmp_path / valid_manifest["simulation_id"]
    destination.mkdir(parents=True)

    sentinel = destination / "existing.txt"
    sentinel.write_text("preserve this file", encoding="utf-8")

    with pytest.raises(ManifestExportError, match="already exists"):
        exporter.export(valid_manifest, tmp_path)

    assert sentinel.read_text(encoding="utf-8") == "preserve this file"


def test_exports_different_simulations_separately(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    first = exporter.export(valid_manifest, tmp_path)

    second_manifest = {
        **valid_manifest,
        "simulation_id": str(uuid4()),
    }

    second = exporter.export(second_manifest, tmp_path)

    assert first.export_directory != second.export_directory
    assert first.manifest_path.is_file()
    assert second.manifest_path.is_file()


def test_export_result_contains_correct_paths(
    exporter: ManifestExporter,
    valid_manifest: dict,
    tmp_path: Path,
) -> None:
    result = exporter.export(valid_manifest, tmp_path)

    assert result.manifest_path == (
        result.export_directory / "simulation.json"
    )
    assert result.checksum_path == (
        result.export_directory / "SHA256SUMS"
    )
