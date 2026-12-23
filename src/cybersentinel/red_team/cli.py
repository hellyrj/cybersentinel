
"""Command-line interface for CyberSentinel Red Team."""

import argparse
import sys
from pathlib import Path

from cybersentinel.red_team.manifest_exporter import ManifestExportError
from cybersentinel.red_team.pipeline import RedTeamPipeline
from cybersentinel.red_team.scenario_manager import ScenarioError
from cybersentinel.red_team.simulation_logger import SimulationLoggingError
from cybersentinel.red_team.target_validator import TargetAuthorizationError


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="cybersentinel-red-team",
        description="Run authorized CyberSentinel Red Team scenarios.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Execute an authorized scenario.",
    )

    run_parser.add_argument(
        "--scenario",
        required=True,
        type=Path,
        help="Path to the scenario JSON file.",
    )

    run_parser.add_argument(
        "--authorization",
        required=True,
        type=Path,
        help="Path to the authorized targets JSON file.",
    )

    run_parser.add_argument(
        "--output",
        type=Path,
        default=Path("exports"),
        help="Directory for exported simulation results (default: exports).",
    )

    return parser


def run_command(args: argparse.Namespace) -> int:
    """Execute one scenario through the Red Team pipeline."""

    pipeline = RedTeamPipeline()

    try:
        result = pipeline.run(
            scenario_path=args.scenario,
            authorization_path=args.authorization,
            output_directory=args.output,
        )

    except (
        ScenarioError,
        TargetAuthorizationError,
        SimulationLoggingError,
        ManifestExportError,
        OSError,
        ValueError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    simulation = result.simulation_run

    print("\nCyberSentinel Red Team")
    print("----------------------")
    print(f"Scenario:       {result.scenario.scenario_id}")
    print(f"Name:           {result.scenario.name}")
    print(f"Target:         {simulation.target_ip}:{simulation.target_port}")
    print(f"Status:         {simulation.status}")
    print(f"Attempts:       {simulation.attempted_count}")
    print(f"Successful:     {simulation.successful_send_count}")
    print(f"Failed:         {simulation.failed_send_count}")
    print(f"Simulation ID:  {result.manifest['simulation_id']}")
    print(f"Export folder:  {result.export.export_directory}")
    print(f"Manifest:       {result.export.manifest_path}")
    print(f"Checksum:       {result.export.checksum_path}")
    print(f"SHA-256:        {result.export.sha256}")

    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        return run_command(args)

    parser.error("Unknown command.")
    return 2
