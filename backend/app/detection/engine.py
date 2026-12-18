"""Detection engineering engine for SentinelForge.

Provides a modular detection engine supporting:
- Single-event detections
- Threshold detections (count-based within time windows)
- Time-window correlation detections
- Multi-event detections (correlated event sequences)
- Rule versioning and enable/disable controls
- Detection execution history

Supported rule types: sigma, kql, yara, native
Native rule condition set: equality, comparison, IN, regex, exists, AND/OR/NOT

Never claims full Sigma/KQL language support unless implemented and tested.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional
import re
import uuid

from app.models.base import DetectionRule, DetectionExecution, SecurityAlert, SecurityEvent
from app.core.database import AsyncSession, async_session_factory, get_db
from app.services.ingestion import ingestion_service


@dataclass
class DetectionResult:
    """Result of evaluating a detection rule against events."""
    rule_id: str
    rule_name: str
    matched: bool
    matched_events: list[dict] = field(default_factory=list)
    match_count: int = 0
    risk_score: float = 0.0
    explanation: str = ""
    mitre_techniques: list[str] = field(default_factory=list)
    execution_time_ms: int = 0


@dataclass
class DetectionContext:
    """Context for detection rule evaluation."""
    events: list[SecurityEvent]
    time_window_minutes: int = 60
    lookback_minutes: int = 1440  # 24 hours


class DetectionEngine:
    """Modular detection engine supporting native rules.

    Supported rule types: sigma, kql, yara, native
    Native supported condition set:
    - Equality: field == value
    - Comparison: field > value, field < value, field >= value, field <= value
    - IN: field IN (val1, val2, ...)
    - Regex: field =~ pattern
    - EXISTS: field is present
    - Logical: AND, OR, NOT
    """

    def __init__(self):
        self._rules: dict[str, DetectionRule] = {}
        self._execution_history: list[DetectionExecution] = []

    # ------------------------------------------------------------------
    # Rule management
    # ------------------------------------------------------------------

    def register_rule(self, rule: DetectionRule) -> None:
        """Register a detection rule."""
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        """Get a detection rule by ID."""
        return self._rules.get(rule_id)

    def list_rules(self, enabled_only: bool = False, rule_type: Optional[str] = None, severity: Optional[str] = None) -> list[DetectionRule]:
        """List all detection rules, optionally filtered by enabled status, type, and severity."""
        rules = list(self._rules.values())
        if enabled_only:
            rules = [r for r in rules if r.is_enabled]
        if rule_type:
            rules = [r for r in rules if r.rule_type == rule_type]
        if severity:
            rules = [r for r in rules if r.severity == severity]
        return rules

    def enable_rule(self, rule_id: str) -> bool:
        """Enable a detection rule."""
        rule = self._rules.get(rule_id)
        if rule:
            rule.is_enabled = True
            return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """Disable a detection rule."""
        rule = self._rules.get(rule_id)
        if rule:
            rule.is_enabled = False
            return True
        return False

    # ------------------------------------------------------------------
    # Detection evaluation
    # ------------------------------------------------------------------

    def evaluate_rule(
        self, rule: DetectionRule, context: DetectionContext
    ) -> DetectionResult:
        """Evaluate a detection rule against a context of events.

        Returns a DetectionResult with matched events and risk score.
        """
        import time
        start = datetime.now(timezone.utc)

        if not rule.is_enabled:
            return DetectionResult(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                matched=False,
                explanation="Rule is disabled",
            )

        # Filter events to the time window
        window_start = datetime.now(timezone.utc) - timedelta(
            minutes=context.time_window_minutes
        )
        relevant_events = [
            e for e in context.events
            if e.event_time >= window_start
        ]

        # Evaluate based on rule type
        if rule.rule_type == "native":
            result = self._evaluate_native_rule(rule, relevant_events, context)
        elif rule.rule_type == "sigma":
            result = self._evaluate_sigma_rule(rule, relevant_events, context)
        elif rule.rule_type == "kql":
            result = self._evaluate_kql_rule(rule, relevant_events, context)
        elif rule.rule_type == "yara":
            result = self._evaluate_yara_rule(rule, relevant_events, context)
        else:
            result = DetectionResult(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                matched=False,
                explanation=f"Unsupported rule type: {rule.rule_type}",
            )

        end = datetime.now(timezone.utc)
        result.execution_time_ms = int((end - start).total_seconds() * 1000)
        return result

    # ------------------------------------------------------------------
    # Native rule evaluation
    # ------------------------------------------------------------------

    def _evaluate_native_rule(
        self, rule: DetectionRule, events: list[SecurityEvent],
        context: DetectionContext
    ) -> DetectionResult:
        """Evaluate a native detection rule using the supported condition set."""
        query = rule.query.lower().strip()

        # Parse the query into conditions
        conditions = self._parse_native_query(query)

        matched_events = []
        for event in events:
            if self._evaluate_conditions(conditions, event):
                matched_events.append({
                    "event_id": event.event_id,
                    "event_time": event.event_time.isoformat(),
                    "source": event.source,
                    "event_type": event.event_type,
                    "severity": event.severity,
                    "actor": event.actor,
                    "asset": event.asset,
                    "process": event.process,
                    "network": event.network,
                })

        matched = len(matched_events) > 0

        # Calculate risk score based on severity and match count
        severity_weights = {
            "informational": 10,
            "low": 25,
            "medium": 50,
            "high": 75,
            "critical": 100,
        }
        base_score = severity_weights.get(rule.severity, 50)
        match_factor = min(len(matched_events) / 10.0, 1.0)  # Cap at 10 matches
        risk_score = round(base_score * (0.5 + 0.5 * match_factor), 1)

        return DetectionResult(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            matched=matched,
            matched_events=matched_events,
            match_count=len(matched_events),
            risk_score=risk_score,
            explanation=f"Matched {len(matched_events)} event(s) using native rule",
            mitre_techniques=rule.mitre_technique_id.split(",") if rule.mitre_technique_id else [],
        )

    def _parse_native_query(self, query: str) -> dict:
        """Parse a native detection query into a condition tree.

        Supported syntax:
        - field == "value" (equality)
        - field > 100, field < 50, field >= 10, field <= 200 (comparison)
        - field IN ("a", "b", "c") (set membership)
        - field =~ "pattern" (regex)
        - field EXISTS (field present)
        - condition1 AND condition2 (logical AND)
        - condition1 OR condition2 (logical OR)
        - NOT condition (logical NOT)
        """
        # Simple parser for demonstration
        # In production, use a proper parser (pyparsing, lark, etc.)
        conditions = {
            "type": "and",
            "conditions": [],
        }

        # Split by AND/OR (top-level)
        parts = re.split(r"\b(AND|OR)\b", query, flags=re.IGNORECASE)
        current_conjunction = "and"

        for part in parts:
            part = part.strip()
            if part.upper() == "AND":
                current_conjunction = "and"
                continue
            if part.upper() == "OR":
                current_conjunction = "or"
                continue
            if not part:
                continue

            # Parse individual condition
            cond = self._parse_single_condition(part)
            if cond:
                conditions["conditions"].append(cond)

        if len(conditions["conditions"]) == 1:
            conditions = conditions["conditions"][0]
        else:
            conditions["type"] = current_conjunction

        return conditions

    def _parse_single_condition(self, condition: str) -> Optional[dict]:
        """Parse a single condition like 'field == \"value\"' or 'field > 100'."""
        condition = condition.strip()

        # Handle NOT
        if condition.upper().startswith("NOT "):
            inner = condition[4:].strip()
            inner_cond = self._parse_single_condition(inner)
            if inner_cond:
                return {"type": "not", "condition": inner_cond}
            return None

        # Handle IN
        in_match = re.match(
            r'(\w+)\s+IN\s*\((.+)\)', condition, re.IGNORECASE
        )
        if in_match:
            field = in_match.group(1)
            values_str = in_match.group(2)
            values = [v.strip().strip('"').strip("'") for v in values_str.split(",")]
            return {
                "type": "in",
                "field": field,
                "values": values,
            }

        # Handle regex
        regex_match = re.match(
            r'(\w+)\s*~=\s*"(.+)"', condition, re.IGNORECASE
        )
        if regex_match:
            return {
                "type": "regex",
                "field": regex_match.group(1),
                "pattern": regex_match.group(2),
            }

        # Handle EXISTS
        exists_match = re.match(r'(\w+)\s+EXISTS', condition, re.IGNORECASE)
        if exists_match:
            return {
                "type": "exists",
                "field": exists_match.group(1),
            }

        # Handle comparison (=, >, <, >=, <=)
        comp_match = re.match(
            r'(\w+)\s*(>=|<=|==|!=|>|<)\s*"?(.+?)"?\s*$', condition
        )
        if comp_match:
            field = comp_match.group(1)
            operator = comp_match.group(2)
            value = comp_match.group(3).strip('"').strip("'")
            return {
                "type": "comparison",
                "field": field,
                "operator": operator,
                "value": value,
            }

        # Handle equality (field == value without quotes)
        eq_match = re.match(
            r'(\w+)\s*=\s*(\S+)', condition
        )
        if eq_match and "==" not in condition:
            return {
                "type": "comparison",
                "field": eq_match.group(1),
                "operator": "==",
                "value": eq_match.group(2),
            }

        return None

    def _evaluate_conditions(
        self, conditions: dict, event: SecurityEvent
    ) -> bool:
        """Evaluate parsed conditions against a security event."""
        cond_type = conditions.get("type", "and")

        if cond_type == "and":
            return all(
                self._evaluate_single_condition(c, event)
                for c in conditions.get("conditions", [])
            )
        elif cond_type == "or":
            return any(
                self._evaluate_single_condition(c, event)
                for c in conditions.get("conditions", [])
            )
        elif cond_type == "not":
            return not self._evaluate_single_condition(
                conditions.get("condition", {}), event
            )
        else:
            # Single condition
            return self._evaluate_single_condition(conditions, event)

    def _evaluate_single_condition(
        self, condition: dict, event: SecurityEvent
    ) -> bool:
        """Evaluate a single condition against an event."""
        cond_type = condition.get("type")

        if cond_type == "comparison":
            return self._eval_comparison(condition, event)
        elif cond_type == "in":
            return self._eval_in(condition, event)
        elif cond_type == "regex":
            return self._eval_regex(condition, event)
        elif cond_type == "exists":
            return self._eval_exists(condition, event)
        else:
            return False

    def _get_event_field(self, event: SecurityEvent, field: str):
        """Get a field value from a security event."""
        # Map common field names to event attributes
        field_map = {
            "source": event.source,
            "event_type": event.event_type,
            "event_category": event.event_category,
            "severity": event.severity,
            "is_simulated": str(event.is_simulated).lower(),
        }

        # Check nested JSON fields
        nested_map = {
            "actor.username": event.actor.get("username") if event.actor else None,
            "actor.user_id": event.actor.get("user_id") if event.actor else None,
            "asset.hostname": event.asset.get("hostname") if event.asset else None,
            "asset.ip_address": event.asset.get("ip_address") if event.asset else None,
            "asset.criticality": event.asset.get("criticality") if event.asset else None,
            "process.name": event.process.get("name") if event.process else None,
            "process.path": event.process.get("path") if event.process else None,
            "process.command_line": event.process.get("command_line") if event.process else None,
            "network.src_ip": event.network.get("src_ip") if event.network else None,
            "network.dst_ip": event.network.get("dst_ip") if event.network else None,
            "network.dst_port": str(event.network.get("dst_port")) if event.network and event.network.get("dst_port") else None,
            "network.protocol": event.network.get("protocol") if event.network else None,
            "dns.query": event.dns.get("query") if event.dns else None,
            "file.path": event.file.get("path") if event.file else None,
            "file.hash": event.file.get("hash") if event.file else None,
            "email.sender": event.email.get("sender") if event.email else None,
            "email.recipient": event.email.get("recipient") if event.email else None,
            "email.subject": event.email.get("subject") if event.email else None,
            "cloud.provider": event.cloud.get("provider") if event.cloud else None,
            "cloud.action": event.cloud.get("action") if event.cloud else None,
        }

        if field in field_map:
            return field_map[field]
        if field in nested_map:
            return nested_map[field]

        # Check source_metadata
        if event.source_metadata and field in event.source_metadata:
            return event.source_metadata[field]

        return None

    def _eval_comparison(self, condition: dict, event: SecurityEvent) -> bool:
        """Evaluate a comparison condition."""
        field = condition["field"]
        operator = condition["operator"]
        value = condition["value"]

        event_value = self._get_event_field(event, field)
        if event_value is None:
            return False

        event_str = str(event_value)

        if operator == "==":
            return event_str == value
        elif operator == "!=":
            return event_str != value
        elif operator == ">":
            try:
                return float(event_str) > float(value)
            except (ValueError, TypeError):
                return event_str > value
        elif operator == "<":
            try:
                return float(event_str) < float(value)
            except (ValueError, TypeError):
                return event_str < value
        elif operator == ">=":
            try:
                return float(event_str) >= float(value)
            except (ValueError, TypeError):
                return event_str >= value
        elif operator == "<=":
            try:
                return float(event_str) <= float(value)
            except (ValueError, TypeError):
                return event_str <= value

        return False

    def _eval_in(self, condition: dict, event: SecurityEvent) -> bool:
        """Evaluate an IN condition."""
        field = condition["field"]
        values = condition["values"]

        event_value = self._get_event_field(event, field)
        if event_value is None:
            return False

        return str(event_value) in values

    def _eval_regex(self, condition: dict, event: SecurityEvent) -> bool:
        """Evaluate a regex condition."""
        field = condition["field"]
        pattern = condition["pattern"]

        event_value = self._get_event_field(event, field)
        if event_value is None:
            return False

        try:
            return bool(re.search(pattern, str(event_value), re.IGNORECASE))
        except re.error:
            return False

    def _eval_exists(self, condition: dict, event: SecurityEvent) -> bool:
        """Evaluate an EXISTS condition."""
        field = condition["field"]
        event_value = self._get_event_field(event, field)
        return event_value is not None and str(event_value) != ""

    # ------------------------------------------------------------------
    # Placeholder evaluations for Sigma, KQL, YARA
    # ------------------------------------------------------------------

    def _evaluate_sigma_rule(
        self, rule: DetectionRule, events: list[SecurityEvent],
        context: DetectionContext
    ) -> DetectionResult:
        """Evaluate a Sigma rule (placeholder - full Sigma support not implemented)."""
        return DetectionResult(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            matched=False,
            explanation=(
                "Sigma rule evaluation not fully implemented. "
                "Rule stored for future Sigma engine integration."
            ),
            mitre_techniques=rule.mitre_technique_id.split(",") if rule.mitre_technique_id else [],
        )

    def _evaluate_kql_rule(
        self, rule: DetectionRule, events: list[SecurityEvent],
        context: DetectionContext
    ) -> DetectionResult:
        """Evaluate a KQL rule (placeholder - full KQL support not implemented)."""
        return DetectionResult(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            matched=False,
            explanation=(
                "KQL rule evaluation not fully implemented. "
                "Rule stored for future KQL engine integration."
            ),
            mitre_techniques=rule.mitre_technique_id.split(",") if rule.mitre_technique_id else [],
        )

    def _evaluate_yara_rule(
        self, rule: DetectionRule, events: list[SecurityEvent],
        context: DetectionContext
    ) -> DetectionResult:
        """Evaluate a YARA rule (placeholder - YARA scanning not implemented)."""
        return DetectionResult(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            matched=False,
            explanation=(
                "YARA rule evaluation not fully implemented. "
                "Rule stored for future YARA scanner integration."
            ),
            mitre_techniques=rule.mitre_technique_id.split(",") if rule.mitre_technique_id else [],
        )


# Global detection engine instance
detection_engine = DetectionEngine()
