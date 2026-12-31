"""Command-line interface for CyberSentinel Purple Team."""

import argparse
import sqlite3
import sys
from pathlib import Path

from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.purple_team.evaluation_engine import EvaluationEngine
from cybersentinel.purple_team.evaluation_exporter import EvaluationExporter
from cybersentinel.purple_team.pipeline import (
    PurpleTeamPipeline,
    PurpleTeamPipelineError,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the Purple Team command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="cybersentinel-purple-team",
        description="Evaluate Blue Team observations against a Red Team simulation.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    evaluate_parser = subparsers.add_parser(
        "evaluate",
        help="Evaluate a simulation using stored Blue Team evidence.",
    )

    evaluate_parser.add_argument(
        "--manifest",
        required=True,
        type=Path,
        help="Path to the Red Team simulation.json manifest.",
    )

    evaluate_parser.add_argument(
        "--capture-session",
        required=True,
        help="UUID of the Blue Team capture session.",
    )

    evaluate_parser.add_argument(
        "--events-db",
        required=True,
        type=Path,
        help="Path to the existing Blue Team events SQLite database.",
    )

    evaluate_parser.add_argument(
        "--alerts-db",
        required=True,
        type=Path,
        help="Path to the existing Blue Team alerts SQLite database.",
    )

    evaluate_parser.add_argument(
        "--output",
        type=Path,
        default=Path("evaluations"),
        help="Directory for evaluation exports (default: evaluations).",
    )

    return parser


def evaluate_command(args: argparse.Namespace) -> int:
    """Run the Purple Team evaluation pipeline."""

    required_files = {
        "Simulation manifest": args.manifest,
        "Events database": args.events_db,
        "Alerts database": args.alerts_db,
    }

    for description, path in required_files.items():
        if not path.is_file():
            print(
                f"ERROR: {description} does not exist: {path}",
                file=sys.stderr,
            )
            return 1

    try:
        with SQLiteEventStore(args.events_db) as event_store:
            with SQLiteAlertStore(args.alerts_db) as alert_store:
                pipeline = PurpleTeamPipeline(
                    event_store=event_store,
                    alert_store=alert_store,
                    evaluation_engine=EvaluationEngine(),
                    evaluation_exporter=EvaluationExporter(),
                )

                result = pipeline.evaluate(
                    manifest_path=args.manifest,
                    capture_session_id=args.capture_session,
                    output_directory=args.output,
                )

    except (
        PurpleTeamPipelineError,
        OSError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    evaluation = result.evaluation
    observed = evaluation["observed_activity"]
    detection = evaluation["detection_result"]

    print("\nCyberSentinel Purple Team")
    print("-------------------------")
    print(f"Simulation ID:       {evaluation['simulation_id']}")
    print(f"Capture session:     {args.capture_session}")
    print(f"Correlation status:  {evaluation['correlation_status']}")
    print(f"Events loaded:       {result.events_loaded}")
    print(f"Alerts loaded:       {result.alerts_loaded}")
    print(f"Observed activity:   {observed['observed_count']}")
    print(f"Detection outcome:   {detection['outcome']}")
    print(f"Detected activity:   {detection['detected_count']}")

    metrics = evaluation.get("metrics", {})
    observation_rate = metrics.get("observation_rate")
    detection_rate = metrics.get("detection_rate")

    observation_text = (
        "N/A" if observation_rate is None
        else f"{observation_rate:.1%}"
    )
    detection_text = (
        "N/A" if detection_rate is None
        else f"{detection_rate:.1%}"
    )

    print(f"Observation rate:    {observation_text}")
    print(f"Detection rate:      {detection_text}")
    print(f"Export directory:    {result.export.export_directory}")
    print(f"Evaluation:          {result.export.evaluation_path}")
    print(f"Checksum:            {result.export.checksum_path}")
    print(f"SHA-256:             {result.export.sha256}")

    if evaluation.get("limitations"):
        print("\nLimitations:")
        for limitation in evaluation["limitations"]:
            print(f"  - {limitation}")

    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "evaluate":
        return evaluate_command(args)

    parser.error("Unknown command.")
    return 2
