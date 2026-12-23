
"""Export validated simulation manifests with SHA-256 checksums."""

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cybersentinel.shared.validation import validate_record


class ManifestExportError(Exception):
    """Raised when a simulation manifest cannot be exported."""


@dataclass(frozen=True)
class ExportResult:
    """Information about an exported simulation manifest."""

    export_directory: Path
    manifest_path: Path
    checksum_path: Path
    sha256: str


class ManifestExporter:
    """Export simulation manifests into isolated directories."""

    MANIFEST_FILENAME = "simulation.json"
    CHECKSUM_FILENAME = "SHA256SUMS"

    def export(
        self,
        manifest: dict[str, Any],
        output_directory: Path,
    ) -> ExportResult:
        """
        Validate and export a simulation manifest.

        Each simulation is exported into a directory named after its
        simulation_id. Existing exports are never intentionally overwritten.
        """

        # Validate before performing filesystem operations.
        validate_record("simulation", manifest)

        simulation_id = manifest["simulation_id"]
        output_directory = Path(output_directory)

        destination = output_directory / simulation_id

        if destination.exists():
            raise ManifestExportError(
                f"Export already exists: {destination}"
            )

        try:
            output_directory.mkdir(parents=True, exist_ok=True)

            # Build the export in a temporary directory first.
            staging_directory = Path(
                tempfile.mkdtemp(
                    prefix=f".{simulation_id}.",
                    dir=output_directory,
                )
            )

            try:
                manifest_bytes = (
                    json.dumps(
                        manifest,
                        indent=2,
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8")

                digest = hashlib.sha256(manifest_bytes).hexdigest()

                manifest_path = (
                    staging_directory / self.MANIFEST_FILENAME
                )
                checksum_path = (
                    staging_directory / self.CHECKSUM_FILENAME
                )

                manifest_path.write_bytes(manifest_bytes)

                checksum_content = (
                    f"{digest}  {self.MANIFEST_FILENAME}\n"
                )
                checksum_path.write_text(
                    checksum_content,
                    encoding="utf-8",
                )

                # Publish the completed directory.
                if destination.exists():
                    raise ManifestExportError(
                        f"Export already exists: {destination}"
                    )

                os.rename(staging_directory, destination)

            except Exception:
                if staging_directory.exists():
                    import shutil

                    shutil.rmtree(staging_directory)

                raise

        except ManifestExportError:
            raise
        except OSError as exc:
            raise ManifestExportError(
                f"Failed to export simulation manifest: {exc}"
            ) from exc

        return ExportResult(
            export_directory=destination,
            manifest_path=destination / self.MANIFEST_FILENAME,
            checksum_path=destination / self.CHECKSUM_FILENAME,
            sha256=digest,
        )
