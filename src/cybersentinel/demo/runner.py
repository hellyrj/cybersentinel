"""Orchestrate complete, authorized CyberSentinel demonstrations."""

import signal
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from scapy.utils import PcapReader

from cybersentinel.api import config
from cybersentinel.blue_team.alerting.alert_manager import AlertManager
from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.blue_team_pipeline import BlueTeamPipeline
from cybersentinel.blue_team.detection.engine import DetectionEngine
from cybersentinel.blue_team.detection.rules import (
    DNSBurstRule,
    HTTPRequestBurstRule,
    TCPConnectionBurstRule,
)
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.blue_team.network_event_pipeline import (
    NetworkEventPipeline,
)
from cybersentinel.demo.services import (
    DNS_PORT,
    HTTP_PORT,
    HOST,
    dns_demo_service,
    http_demo_service,
)
from cybersentinel.purple_team.evaluation_engine import EvaluationEngine
from cybersentinel.purple_team.evaluation_exporter import EvaluationExporter
from cybersentinel.purple_team.pipeline import PurpleTeamPipeline
from cybersentinel.red_team.pipeline import RedTeamPipeline


SCENARIOS = {
    "tcp": {
        "path": "config/scenarios/tcp_connection_detection_demo.json",
        "filter": f"host {HOST} and tcp port {HTTP_PORT}",
        "service": "http",
    },
    "dns": {
        "path": "config/scenarios/dns_query_burst.json",
        "filter": f"host {HOST} and udp port {DNS_PORT}",
        "service": "dns",
    },
    "http": {
        "path": "config/scenarios/http_request_burst.json",
        "filter": f"host {HOST} and tcp port {HTTP_PORT}",
        "service": "http",
    },
}

TCPDUMP = Path("/usr/bin/tcpdump")


class DemoRunnerError(RuntimeError):
    """Raised when a complete demonstration cannot be executed."""


class DemoRunner:
    """Run one predefined Red, Blue, and Purple Team demonstration."""

    def __init__(self) -> None:
        self.project_root = config.PROJECT_ROOT
        self.authorization_path = (
            self.project_root / "config/authorized_targets.json"
        )

    def _start_capture(
        self,
        capture_path: Path,
        capture_filter: str,
    ) -> subprocess.Popen:
        """Start a bounded localhost-only packet capture."""

        if not TCPDUMP.is_file():
            raise DemoRunnerError("tcpdump was not found at /usr/bin/tcpdump.")

        capture_path.parent.mkdir(parents=True, exist_ok=True)

        command = [
            str(TCPDUMP),
            "-i", "lo",
            "-nn",
            "-s", "0",
            "-U",
            "-w", str(capture_path),
            capture_filter,
        ]

        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )

        # Give tcpdump a moment to initialize its capture interface.
        time.sleep(0.3)

        if process.poll() is not None:
            raise DemoRunnerError(
                "tcpdump exited before capture started. "
                "Check its permissions and interface configuration."
            )

        return process

    @staticmethod
    def _stop_capture(process: subprocess.Popen) -> None:
        """Stop tcpdump gracefully so it flushes and closes the PCAP."""

        if process.poll() is not None:
            return

        process.send_signal(signal.SIGINT)

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    @staticmethod
    def _validate_capture(capture_path: Path) -> int:
        """Ensure the capture is readable and contains packets."""

        if not capture_path.is_file():
            raise DemoRunnerError("Packet capture file was not created.")

        if capture_path.stat().st_size <= 24:
            raise DemoRunnerError("Packet capture contains no packet data.")

        packet_count = 0

        try:
            with PcapReader(str(capture_path)) as reader:
                for _ in reader:
                    packet_count += 1
        except Exception as exc:
            raise DemoRunnerError(
                f"Packet capture is invalid or incomplete: {exc}"
            ) from exc

        if packet_count == 0:
            raise DemoRunnerError("Packet capture contains zero packets.")

        return packet_count

    @staticmethod
    def _build_detection_engine() -> DetectionEngine:
        """Use thresholds appropriate for the bounded demo scenarios."""

        return DetectionEngine(
            rules=[
                TCPConnectionBurstRule(threshold=20, window_seconds=10),
                DNSBurstRule(threshold=3, window_seconds=10),
                HTTPRequestBurstRule(threshold=3, window_seconds=10),
            ]
        )

    def run(self, demo_type: str) -> dict:
        """Execute one predefined end-to-end demonstration."""

        if demo_type not in SCENARIOS:
            raise ValueError(
                "Unsupported demo. Choose tcp, dns, or http."
            )

        scenario_config = SCENARIOS[demo_type]
        scenario_path = self.project_root / scenario_config["path"]

        if not scenario_path.is_file():
            raise DemoRunnerError(
                f"Scenario configuration not found: {scenario_path}"
            )

        if not self.authorization_path.is_file():
            raise DemoRunnerError(
                "Authorized target configuration was not found."
            )

        capture_session_id = str(uuid4())
        capture_path = (
            config.PROJECT_ROOT
            / "data/captures"
            / f"{demo_type}-{capture_session_id}.pcap"
        )

        capture_process = None
        red_result = None

        with ExitStack() as services:
            if scenario_config["service"] == "dns":
                services.enter_context(dns_demo_service())
            else:
                services.enter_context(http_demo_service())

            try:
                capture_process = self._start_capture(
                    capture_path,
                    scenario_config["filter"],
                )

                red_result = RedTeamPipeline().run(
                    scenario_path=scenario_path,
                    authorization_path=self.authorization_path,
                    output_directory=config.EXPORTS_DIR,
                )
            finally:
                if capture_process is not None:
                    self._stop_capture(capture_process)

        if red_result is None:
            raise DemoRunnerError("Red Team simulation did not complete.")

        packet_count = self._validate_capture(capture_path)

        event_store = SQLiteEventStore(config.EVENTS_DB)
        alert_store = SQLiteAlertStore(config.ALERTS_DB)

        try:
            blue_pipeline = BlueTeamPipeline(
                network_pipeline=NetworkEventPipeline(),
                event_store=event_store,
                detection_engine=self._build_detection_engine(),
                alert_manager=AlertManager(),
                alert_store=alert_store,
            )

            blue_result = blue_pipeline.process_pcap(
                file_path=capture_path,
                capture_session_id=capture_session_id,
            )

            purple_pipeline = PurpleTeamPipeline(
                event_store=event_store,
                alert_store=alert_store,
                evaluation_engine=EvaluationEngine(),
                evaluation_exporter=EvaluationExporter(),
            )

            purple_result = purple_pipeline.evaluate(
                manifest_path=red_result.export.manifest_path,
                capture_session_id=capture_session_id,
                output_directory=config.EVALUATIONS_DIR,
            )

        finally:
            event_store.close()
            alert_store.close()

        evaluation = purple_result.evaluation
        simulation = red_result.manifest

        return {
            "demo_type": demo_type,
            "capture_session_id": capture_session_id,
            "simulation": {
                "simulation_id": simulation["simulation_id"],
                "scenario_id": simulation["scenario_id"],
                "status": simulation["status"],
                "attempted_count": simulation["statistics"]["attempted_count"],
                "successful_send_count": simulation["statistics"]["successful_send_count"],
                "failed_send_count": simulation["statistics"]["failed_send_count"],
                "manifest_path": str(red_result.export.manifest_path),
            },
            "capture": {
                "path": str(capture_path),
                "packets_captured": packet_count,
            },
            "blue_team": {
                "packets_processed": blue_result.network_result.packets_processed,
                "packets_with_errors": blue_result.network_result.packets_with_errors,
                "events_stored": blue_result.events_stored,
                "events_analyzed": blue_result.events_analyzed,
                "findings_created": blue_result.findings_created,
                "alerts_created": blue_result.alerts_created,
            },
            "purple_team": {
                "evaluation_id": evaluation["evaluation_id"],
                "correlation_status": evaluation["correlation_status"],
                "outcome": evaluation["detection_result"]["outcome"],
                "observation_rate": evaluation["metrics"]["observation_rate"],
                "detection_rate": evaluation["metrics"]["detection_rate"],
                "evaluation_path": str(purple_result.export.evaluation_path),
                "checksum": purple_result.export.sha256,
            },
        }
