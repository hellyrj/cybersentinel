
"""Coordinates execution of Blue Team detection rules."""

from collections.abc import Iterable

from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)
from cybersentinel.blue_team.detection.rules.base import DetectionRule


class DetectionEngine:
    """Runs registered detection rules against network observations."""

    def __init__(self, rules: Iterable[DetectionRule]) -> None:
        self.rules = tuple(rules)

        if not all(isinstance(rule, DetectionRule) for rule in self.rules):
            raise TypeError("All rules must implement DetectionRule.")

        rule_ids = [rule.rule_id for rule in self.rules]

        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("Detection rule IDs must be unique.")

    def analyze(
        self,
        context: DetectionContext,
    ) -> list[DetectionFinding]:
        """Run all registered rules and collect their findings."""

        if not isinstance(context, DetectionContext):
            raise TypeError("context must be a DetectionContext.")

        findings = []

        for rule in self.rules:
            rule_findings = rule.detect(context)

            if not isinstance(rule_findings, list):
                raise TypeError(
                    f"Rule {rule.rule_id} must return a list of findings."
                )

            if not all(
                isinstance(finding, DetectionFinding)
                for finding in rule_findings
            ):
                raise TypeError(
                    f"Rule {rule.rule_id} returned an invalid finding."
                )

            findings.extend(rule_findings)

        return findings
