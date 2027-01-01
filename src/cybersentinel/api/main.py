"""FastAPI application for the CyberSentinel dashboard."""

import json
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from cybersentinel.api import config
from cybersentinel.api.routes.blue_team import router as blue_team_router
from cybersentinel.api.routes.teams import router as teams_router
from cybersentinel.api.routes.demos import router as demos_router


app = FastAPI(
    title="CyberSentinel API",
    description="Dashboard and controlled demonstration API for the CyberSentinel Purple Team Lab.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def count_database_rows(
    database_path: Path,
    table_name: str,
) -> int | None:
    """Count rows without creating or modifying a database."""

    if not database_path.is_file():
        return None

    allowed_tables = {
        "network_events",
        "security_alerts",
    }

    if table_name not in allowed_tables:
        raise ValueError("Unsupported table.")

    connection = sqlite3.connect(
        f"{database_path.as_uri()}?mode=ro",
        uri=True,
        timeout=5,
    )

    try:
        result = connection.execute(
            f"SELECT COUNT(*) FROM {table_name}"
        ).fetchone()

        return int(result[0])
    except sqlite3.Error:
        return None
    finally:
        connection.close()


def read_json_exports(
    directory: Path,
    filename: str,
) -> list[dict[str, Any]]:
    """Read JSON exports from a directory, skipping invalid files."""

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


def sum_simulation_statistic(
    simulations: list[dict[str, Any]],
    statistic: str,
) -> int:
    """Sum a non-negative integer statistic across simulation manifests."""

    total = 0

    for simulation in simulations:
        statistics = simulation.get("statistics")

        if not isinstance(statistics, dict):
            continue

        value = statistics.get(statistic, 0)

        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            total += value

    return total


def get_data_source_status() -> dict[str, str]:
    """Report whether each dashboard data source is available."""

    def database_status(path: Path, table: str) -> str:
        if not path.is_file():
            return "missing"

        if count_database_rows(path, table) is None:
            return "unavailable"

        return "available"

    return {
        "red_team": (
            "available" if config.EXPORTS_DIR.is_dir() else "missing"
        ),
        "blue_team_events": database_status(
            config.EVENTS_DB,
            "network_events",
        ),
        "blue_team_alerts": database_status(
            config.ALERTS_DB,
            "security_alerts",
        ),
        "purple_team": (
            "available"
            if config.EVALUATIONS_DIR.is_dir()
            else "missing"
        ),
    }


@app.get("/")
def root() -> dict[str, str]:
    return {
        "name": "CyberSentinel API",
        "version": "0.1.0",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health")
def health() -> dict[str, Any]:
    sources = get_data_source_status()

    return {
        "status": "healthy",
        "service": "cybersentinel-api",
        "data_sources": sources,
    }


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    simulations = read_json_exports(
        config.EXPORTS_DIR,
        "simulation.json",
    )

    evaluations = read_json_exports(
        config.EVALUATIONS_DIR,
        "evaluation.json",
    )

    event_count = count_database_rows(
        config.EVENTS_DB,
        "network_events",
    )

    alert_count = count_database_rows(
        config.ALERTS_DB,
        "security_alerts",
    )

    return {
        "simulations": {
            "count": len(simulations),
            "completed": sum(
                item.get("status") == "completed"
                for item in simulations
            ),
            "attempted": sum_simulation_statistic(
                simulations,
                "attempted_count",
            ),
            "successful_sends": sum_simulation_statistic(
                simulations,
                "successful_send_count",
            ),
            "failed_sends": sum_simulation_statistic(
                simulations,
                "failed_send_count",
            ),
        },
        "network_events": {
            "count": event_count,
            "available": event_count is not None,
        },
        "security_alerts": {
            "count": alert_count,
            "available": alert_count is not None,
        },
        "evaluations": {
            "count": len(evaluations),
        },
        "data_sources": get_data_source_status(),
    }


app.include_router(teams_router)

app.include_router(blue_team_router)

app.include_router(demos_router)
