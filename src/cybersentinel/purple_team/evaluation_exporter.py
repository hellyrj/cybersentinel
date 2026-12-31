"""Export validated Purple Team evaluations with SHA-256 checksums."""

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cybersentinel.shared.validation import validate_record


class EvaluationExportError(Exception):
    """Raised when an evaluation cannot be exported."""


@dataclass(frozen=True, slots=True)
class EvaluationExportResult:
    """Information about an exported evaluation."""

    export_directory: Path
    evaluation_path: Path
    checksum_path: Path
    sha256: str


class EvaluationExporter:
    """Export evaluation records into isolated directories."""

    EVALUATION_FILENAME = "evaluation.json"
    CHECKSUM_FILENAME = "SHA256SUMS"

    def export(
        self,
        evaluation: dict[str, Any],
        output_directory: str | Path,
    ) -> EvaluationExportResult:
        """Validate and atomically export an evaluation."""

        # Validate before touching the filesystem.
        validate_record("evaluation", evaluation)

        evaluation_id = evaluation["evaluation_id"]
        output_directory = Path(output_directory).expanduser()
        destination = output_directory / evaluation_id

        if destination.exists():
            raise EvaluationExportError(
                f"Export already exists: {destination}"
            )

        staging_directory = None

        try:
            output_directory.mkdir(parents=True, exist_ok=True)

            staging_directory = Path(
                tempfile.mkdtemp(
                    prefix=f".{evaluation_id}.",
                    dir=output_directory,
                )
            )

            evaluation_bytes = (
                json.dumps(
                    evaluation,
                    indent=2,
                    ensure_ascii=False,
                ) + "\n"
            ).encode("utf-8")

            digest = hashlib.sha256(evaluation_bytes).hexdigest()

            evaluation_path = (
                staging_directory / self.EVALUATION_FILENAME
            )
            checksum_path = (
                staging_directory / self.CHECKSUM_FILENAME
            )

            evaluation_path.write_bytes(evaluation_bytes)

            checksum_path.write_text(
                f"{digest}  {self.EVALUATION_FILENAME}\n",
                encoding="utf-8",
            )

            # Refuse to replace an existing evaluation.
            if destination.exists():
                raise EvaluationExportError(
                    f"Export already exists: {destination}"
                )

            os.rename(staging_directory, destination)
            staging_directory = None

        except EvaluationExportError:
            raise
        except OSError as exc:
            raise EvaluationExportError(
                f"Failed to export evaluation: {exc}"
            ) from exc
        finally:
            if (
                staging_directory is not None
                and staging_directory.exists()
            ):
                shutil.rmtree(staging_directory)

        return EvaluationExportResult(
            export_directory=destination,
            evaluation_path=destination / self.EVALUATION_FILENAME,
            checksum_path=destination / self.CHECKSUM_FILENAME,
            sha256=digest,
        )
