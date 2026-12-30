
"""Tests for the Blue Team detection engine."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from cybersentinel.blue_team.detection.engine import DetectionEngine
from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)
from cybersentinel.blue_team.detection.rules.base import DetectionRule



class FakeDetectionRule(DetectionRule):
    rule_id = "TEST-001"
    rule_name = "Test Detection Rule"
    severity = "low"

    def __init__(self, findings=None, rule_id=None):
        self.findings = findings or []
        self.calls = 0

        if rule_id is not None:
            self.rule_id = rule_id

    def detect(self, context):
        self.calls += 1
        return self.findings


def make_finding():
    return DetectionFinding(
        rule_id="TEST-001",
        rule_name="Test Detection Rule",
        severity="low",
        description="Test suspicious activity.",
        source_ip="192.168.1.10",
        event_ids=(str(uuid4()),),
        detected_at="2026-12-30T10:00:00Z",
    )


def make_context():
    return DetectionContext(
        events=[],
        analyzed_at=datetime.now(timezone.utc),
    )


def test_engine_initializes_with_rules():
    rule = FakeDetectionRule()

    engine = DetectionEngine([rule])

    assert engine.rules == (rule,)


def test_engine_accepts_no_rules():
    engine = DetectionEngine([])

    assert engine.analyze(make_context()) == []


def test_engine_runs_registered_rules():
    rule = FakeDetectionRule()

    engine = DetectionEngine([rule])
    engine.analyze(make_context())

    assert rule.calls == 1


def test_engine_collects_findings():
    finding = make_finding()
    rule = FakeDetectionRule([finding])

    engine = DetectionEngine([rule])

    assert engine.analyze(make_context()) == [finding]


def test_engine_collects_findings_from_multiple_rules():
    first_finding = make_finding()
    second_finding = make_finding()

    first_rule = FakeDetectionRule(
        [first_finding],
        rule_id="TEST-001",
    )
    second_rule = FakeDetectionRule(
        [second_finding],
        rule_id="TEST-002",
    )

    engine = DetectionEngine([first_rule, second_rule])

    findings = engine.analyze(make_context())

    assert findings == [first_finding, second_finding]


def test_engine_rejects_duplicate_rule_ids():
    first_rule = FakeDetectionRule()
    second_rule = FakeDetectionRule()

    engine = None

    with pytest.raises(ValueError, match="unique"):
        engine = DetectionEngine([first_rule, second_rule])


def test_engine_rejects_non_detection_rules():
    with pytest.raises(TypeError, match="DetectionRule"):
        DetectionEngine([object()])


def test_engine_rejects_invalid_context():
    engine = DetectionEngine([])

    with pytest.raises(TypeError, match="DetectionContext"):
        engine.analyze([])


def test_engine_rejects_rule_returning_non_list():
    class InvalidRule(FakeDetectionRule):
        def detect(self, context):
            return "not a list"

    engine = DetectionEngine([InvalidRule()])

    with pytest.raises(TypeError, match="must return a list"):
        engine.analyze(make_context())


def test_engine_rejects_invalid_findings():
    class InvalidRule(FakeDetectionRule):
        def detect(self, context):
            return ["not a finding"]

    engine = DetectionEngine([InvalidRule()])

    with pytest.raises(TypeError, match="invalid finding"):
        engine.analyze(make_context())


def test_engine_propagates_rule_exceptions():
    class BrokenRule(FakeDetectionRule):
        def detect(self, context):
            raise RuntimeError("Detection failed")

    engine = DetectionEngine([BrokenRule()])

    with pytest.raises(RuntimeError, match="Detection failed"):
        engine.analyze(make_context())
