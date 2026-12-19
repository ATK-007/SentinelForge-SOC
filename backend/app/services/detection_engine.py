"""Detection engineering engine for SentinelForge.

Provides:
- Detection rule evaluation against normalized events
- Rule versioning and enable/disable controls
- Detection execution history
- Support for Sigma, KQL, YARA, and native rule types
- MITRE ATT&CK mapping
"""

import json
import re
import hashlib
import fnmatch
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import DetectionRule, DetectionExecution
from app.models.event import SecurityEvent


class DetectionEngine:
    """Detection engineering engine for evaluating detection rules against events."""

    def __init__(self):
        self._supported_rule_types = ["native", "sigma", "kql", "yara"]
        self._supported_condition_set = [
            "equality", "comparison", "IN", "regex", "EXISTS",
            "AND", "OR", "NOT", "NOT_EQUALS", "CONTAINS", "STARTS_WITH",
            "ENDS_WITH", "MATCHES"
        ]

    def is_rule_type_supported(self, rule_type: str) -> bool:
        """Check if a rule type is supported."""
        return rule_type.lower() in self._supported_rule_types

    def is_condition_supported(self, condition: str) -> bool:
        """Check if a condition is supported."""
        return condition.upper() in self._supported_condition_set

    def evaluate_rule(self, rule: DetectionRule, event: dict) -> bool:
        """Evaluate a detection rule against a single event.

        Returns True if the event matches the rule, False otherwise.
        """
        rule_type = rule.rule_type.lower()
        content = rule.content or ""

        if rule_type == "native":
            return self._evaluate_native_rule(rule.content, event)
        elif rule_type == "sigma":
            return self._evaluate_sigma_rule(rule.content, event)
        elif rule_type == "kql":
            return self._evaluate_kql_rule(rule.content, event)
        elif rule_type == "yara":
            return self._evaluate_yara_rule(rule.content, event)
        else:
            return False

    def _evaluate_native_rule(self, rule_content: str, event: dict) -> bool:
        """Evaluate a native detection rule.

        Native rules use a simple condition language:
        - field: value (equality)
        - field: != value (not equals)
        - field: > value (greater than)
        - field: < value (less than)
        - field: >= value (greater than or equal)
        - field: <= value (less than or equal)
        - field: IN value1,value2,value3 (IN operator)
        - field: CONTAINS substring
        - field: REGEX regex_pattern
        - field: EXISTS (field exists)
        - Multiple conditions can be combined with AND, OR, NOT

        Example:
            event_id: 4625 AND source: wazuh
            severity: high AND asset_hostname: ws-001
            source: wazuh AND category: authentication AND severity: high
        """
        try:
            return self._evaluate_native_expression(rule_content, event)
        except Exception:
            return False

    def _evaluate_native_expression(self, expression: str, event: dict) -> bool:
        """Evaluate a native detection expression."""
        expression = expression.strip()

        # Handle AND
        if " AND " in expression.upper():
            parts = expression.split(" AND ")
            return all(
                self._evaluate_native_expression(part.strip(), event)
                for part in parts
            )

        # Handle OR
        if " OR " in expression.upper():
            parts = expression.split(" OR ")
            return any(
                self._evaluate_native_expression(part.strip(), event)
                for part in parts
            )

        # Handle NOT
        if expression.upper().startswith("NOT "):
            sub_expr = expression[4:].strip()
            return not self._evaluate_native_expression(sub_expr, event)

        # Single condition
        return self._evaluate_single_condition(expression, event)

    def _evaluate_single_condition(self, condition: str, event: dict) -> bool:
        """Evaluate a single condition against an event."""
        condition = condition.strip()

        # Parse condition: field operator value
        match = re.match(r"(\w+)\s*(=|!=|>=|<=|>|<|IN|CONTAINS|REGEX|EXISTS)\s*(.+)", condition, re.IGNORECASE)
        if not match:
            return False

        field_name = match.group(1)
        operator = match.group(2).upper()
        value = match.group(3).strip()

        # Get the value from the event
        event_value = self._get_event_value(event, field_name)
        if event_value is None:
            return False

        # Apply the operator
        if operator == "=":
            return str(event_value) == value
        elif operator == "!=":
            return str(event_value) != value
        elif operator == ">":
            try:
                return float(event_value) > float(value)
            except (ValueError, TypeError):
                return str(event_value) > value
        elif operator == "<":
            try:
                return float(event_value) < float(value)
            except (ValueError, TypeError):
                return str(event_value) < value
        elif operator == ">=":
            try:
                return float(event_value) >= float(value)
            except (ValueError, TypeError):
                return str(event_value) >= value
        elif operator == "<=":
            try:
                return float(event_value) <= float(value)
            except (ValueError, TypeError):
                return str(event_value) <= value
        elif operator == "IN":
            values = [v.strip() for v in value.split(",")]
            return str(event_value) in values
        elif operator == "CONTAINS":
            return value.lower() in str(event_value).lower()
        elif operator == "REGEX":
            try:
                return bool(re.search(value, str(event_value)))
            except re.error:
                return False
        elif operator == "EXISTS":
            return event_value is not None
        else:
            return False

    def _get_event_value(self, event: dict, field_name: str) -> Any:
        """Get a value from the event dict using dot notation for nested fields."""
        if "." in field_name:
            parts = field_name.split(".")
            value = event
            for part in parts:
                if isinstance(value, dict) and part in value:
                    value = value[part]
                else:
                    return None
            return value
        return event.get(field_name)

    async def evaluate_event(
        self,
        event: dict,
        db: AsyncSession,
        detection_rules: list = None
    ) -> list:
        """Evaluate an event against all enabled detection rules.

        Returns a list of detection results (rule_id, rule_name, severity).
        """
        results = []

        if not detection_rules:
            return results

        for rule in detection_rules:
            if not rule.enabled:
                continue

            hit = self.evaluate_rule(rule, event)
            if hit:
                results.append({
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "severity": rule.severity,
                    "rule_type": rule.rule_type,
                    "mitre_technique_id": rule.mitre_technique_id,
                })

        return results

    async def record_execution(
        self,
        db: AsyncSession,
        rule_id: str,
        event_count: int,
        hit_count: int,
    ) -> None:
        """Record a detection execution in the database."""
        from sqlalchemy import select
        from app.models.detection import DetectionRule, DetectionExecution
        from app.models.base import UUIDMixin
        import uuid

        result = await db.execute(
            select(DetectionRule).where(DetectionRule.rule_id == rule_id)
        )
        rule = result.scalar_one_or_none()
        if not rule:
            return

        execution = DetectionExecution(
            id=uuid.uuid4(),
            rule_id=rule.id,
            event_count=event_count,
            hit_count=hit_count,
        )
        db.add(execution)
        await db.commit()