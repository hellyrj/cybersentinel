"""Background job endpoints for controlled CyberSentinel demonstrations."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from threading import Lock
from uuid import uuid4

from fastapi import APIRouter, HTTPException

from cybersentinel.demo.runner import DemoRunner, SCENARIOS


router = APIRouter(prefix="/api/demos", tags=["Demonstrations"])

_executor = ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="cybersentinel-demo",
)

_lock = Lock()
_jobs: dict[str, dict] = {}
_active_job_id: str | None = None


def _timestamp() -> str:
    """Return a UTC timestamp in ISO 8601 format."""

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _execute_job(job_id: str, demo_type: str) -> None:
    """Execute a demo and update its background job record."""

    global _active_job_id

    with _lock:
        _jobs[job_id]["status"] = "running"
        _jobs[job_id]["started_at"] = _timestamp()

    try:
        result = DemoRunner().run(demo_type)

        with _lock:
            _jobs[job_id]["status"] = "completed"
            _jobs[job_id]["result"] = result
            _jobs[job_id]["completed_at"] = _timestamp()

    except Exception as exc:
        with _lock:
            _jobs[job_id]["status"] = "failed"
            _jobs[job_id]["error"] = str(exc)
            _jobs[job_id]["completed_at"] = _timestamp()

    finally:
        with _lock:
            if _active_job_id == job_id:
                _active_job_id = None


@router.post("/{demo_type}", status_code=202)
def start_demo(demo_type: str) -> dict:
    """Queue one predefined demonstration."""

    global _active_job_id

    if demo_type not in SCENARIOS:
        raise HTTPException(
            status_code=404,
            detail="Unknown demo. Available demos: tcp, dns, http.",
        )

    job_id = str(uuid4())

    job = {
        "job_id": job_id,
        "demo_type": demo_type,
        "status": "queued",
        "created_at": _timestamp(),
        "started_at": None,
        "completed_at": None,
        "result": None,
        "error": None,
    }

    with _lock:
        if _active_job_id is not None:
            raise HTTPException(
                status_code=409,
                detail="Another demonstration is already running.",
            )

        _active_job_id = job_id
        _jobs[job_id] = job

        try:
            _executor.submit(_execute_job, job_id, demo_type)
        except RuntimeError as exc:
            _active_job_id = None
            _jobs.pop(job_id, None)

            raise HTTPException(
                status_code=503,
                detail="Unable to queue the demonstration.",
            ) from exc

    return deepcopy(job)


@router.get("/{job_id}")
def get_demo_job(job_id: str) -> dict:
    """Retrieve the current status and result of a demonstration."""

    with _lock:
        job = _jobs.get(job_id)

        if job is None:
            raise HTTPException(
                status_code=404,
                detail="Demonstration job not found.",
            )

        return deepcopy(job)
