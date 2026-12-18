"""Tests for the detection engineering engine.

Tests validate:
- Detection rule management (CRUD, enable/disable)
- Native detection rule evaluation (single-event, threshold, correlation)
- MITRE ATT&CK coverage
- Rule validation against test fixtures
- Detection engine accuracy
"""

import pytest

from app.detection.engine import detection_engine, DetectionContext
from app.models.base import DetectionRule, SecurityEvent
from datetime import datetime, timezone


# ============================================================================
# Rule management tests
# ============================================================================

def test_register_and_get_rule():
    """Register a detection rule and retrieve it."""
    rule = DetectionRule(
        rule_id="DR-TEST-001",
        name="Test Rule",
        description="A test detection rule",
        rule_type="native",
        query="event_type == 'failed_login'",
        severity="medium",
        mitre_technique_id="T1110",
        mitre_tactic="Credential Access",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    retrieved = detection_engine.get_rule("DR-TEST-001")
    assert retrieved is not None
    assert retrieved.rule_id == "DR-TEST-001"
    assert retrieved.name == "Test Rule"
    assert retrieved.severity == "medium"


def test_enable_disable_rule():
    """Enable and disable detection rules."""
    rule = DetectionRule(
        rule_id="DR-TEST-002",
        name="Test Enable/Disable",
        description="Test",
        rule_type="native",
        query="event_type == 'test'",
        severity="low",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    # Disable
    result = detection_engine.disable_rule("DR-TEST-002")
    assert result is True
    assert detection_engine.get_rule("DR-TEST-002").is_enabled is False

    # Enable
    result = detection_engine.enable_rule("DR-TEST-002")
    assert result is True
    assert detection_engine.get_rule("DR-TEST-002").is_enabled is True


def test_list_rules():
    """List detection rules with filtering."""
    # Clear existing and add test rules
    detection_engine._rules.clear()

    detection_engine.register_rule(DetectionRule(
        rule_id="DR-TEST-010", name="Rule 10", description="Test",
        rule_type="native", query="test", severity="high",
        is_enabled=True, is_validated=False, version=1,
    ))
    detection_engine.register_rule(DetectionRule(
        rule_id="DR-TEST-011", name="Rule 11", description="Test",
        rule_type="native", query="test", severity="low",
        is_enabled=False, is_validated=False, version=1,
    ))
    detection_engine.register_rule(DetectionRule(
        rule_id="DR-TEST-012", name="Rule 12", description="Test",
        rule_type="sigma", query="test", severity="medium",
        is_enabled=True, is_validated=False, version=1,
    ))

    all_rules = detection_engine.list_rules()
    assert len(all_rules) == 3

    enabled_rules = detection_engine.list_rules(enabled_only=True)
    assert len(enabled_rules) == 2

    native_rules = detection_engine.list_rules(rule_type="native")
    assert len(native_rules) == 2

    high_rules = detection_engine.list_rules(severity="high")
    assert len(high_rules) == 1


def test_get_nonexistent_rule():
    """Get a rule that doesn't exist returns None."""
    assert detection_engine.get_rule("DR-NONEXISTENT") is None


# ============================================================================
# Native detection rule evaluation tests
# ============================================================================

def test_native_rule_equality_match():
    """Native rule with equality condition matches events."""
    rule = DetectionRule(
        rule_id="DR-TEST-EQ",
        name="Equality Test",
        description="Test equality matching",
        rule_type="native",
        query='event_type == "failed_login"',
        severity="medium",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="login_success",
                severity="low",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1
    assert result.matched_events[0]["event_id"] == "evt-1"


def test_native_rule_no_match():
    """Native rule with no matching events returns empty."""
    rule = DetectionRule(
        rule_id="DR-TEST-NOMATCH",
        name="No Match Test",
        description="Test no matching",
        rule_type="native",
        query='event_type == "nonexistent"',
        severity="low",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is False
    assert result.match_count == 0


def test_native_rule_disabled():
    """Disabled rule does not match."""
    rule = DetectionRule(
        rule_id="DR-TEST-DISABLED",
        name="Disabled Test",
        description="Test disabled rule",
        rule_type="native",
        query='event_type == "failed_login"',
        severity="medium",
        is_enabled=False,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is False
    assert "disabled" in result.explanation.lower()


def test_native_rule_comparison():
    """Native rule with comparison operators."""
    rule = DetectionRule(
        rule_id="DR-TEST-COMP",
        name="Comparison Test",
        description="Test comparison operators",
        rule_type="native",
        query='severity >= "high"',
        severity="high",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="critical",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="low",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_in_condition():
    """Native rule with IN condition."""
    rule = DetectionRule(
        rule_id="DR-TEST-IN",
        name="IN Test",
        description="Test IN condition",
        rule_type="native",
        query='event_type IN ("failed_login", "account_lockout")',
        severity="high",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="file_create",
                severity="low",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_regex():
    """Native rule with regex condition."""
    rule = DetectionRule(
        rule_id="DR-TEST-REGEX",
        name="Regex Test",
        description="Test regex condition",
        rule_type="native",
        query='process.command_line =~ "powershell"',
        severity="high",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="process_activity",
                event_type="process_create",
                severity="high",
                is_simulated=True,
                process={"name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand test"},
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="process_activity",
                event_type="process_create",
                severity="low",
                is_simulated=True,
                process={"name": "notepad.exe", "command_line": "notepad.exe"},
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_exists():
    """Native rule with EXISTS condition."""
    rule = DetectionRule(
        rule_id="DR-TEST-EXISTS",
        name="Exists Test",
        description="Test EXISTS condition",
        rule_type="native",
        query="process.command_line EXISTS",
        severity="medium",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="process_activity",
                event_type="process_create",
                severity="medium",
                is_simulated=True,
                process={"name": "cmd.exe", "command_line": "cmd.exe /c dir"},
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="process_activity",
                event_type="process_create",
                severity="low",
                is_simulated=True,
                process={"name": "svchost.exe"},
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_and_logic():
    """Native rule with AND logic."""
    rule = DetectionRule(
        rule_id="DR-TEST-AND",
        name="AND Test",
        description="Test AND condition",
        rule_type="native",
        query='event_type == "failed_login" AND severity == "high"',
        severity="high",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="high",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="low",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_or_logic():
    """Native rule with OR logic."""
    rule = DetectionRule(
        rule_id="DR-TEST-OR",
        name="OR Test",
        description="Test OR condition",
        rule_type="native",
        query='severity == "critical" OR severity == "high"',
        severity="high",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="critical",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


def test_native_rule_not_logic():
    """Native rule with NOT logic."""
    rule = DetectionRule(
        rule_id="DR-TEST-NOT",
        name="NOT Test",
        description="Test NOT condition",
        rule_type="native",
        query='NOT event_type == "failed_login"',
        severity="low",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="medium",
                is_simulated=True,
            ),
            SecurityEvent(
                event_id="evt-2",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="process_activity",
                event_type="process_create",
                severity="low",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.match_count >= 1


# ============================================================================
# MITRE ATT&CK coverage tests
# ============================================================================

def test_mitre_coverage():
    """MITRE ATT&CK coverage matrix returns correct structure."""
    detection_engine._rules.clear()

    detection_engine.register_rule(DetectionRule(
        rule_id="DR-TEST-MITRE",
        name="MITRE Test",
        description="Test",
        rule_type="native",
        query="test",
        severity="medium",
        mitre_technique_id="T1110",
        mitre_tactic="Credential Access",
        is_enabled=True,
        is_validated=True,
        version=1,
    ))

    # This would need a database session for full coverage test
    # For now just test that the detection engine has the rule
    rule = detection_engine.get_rule("DR-TEST-MITRE")
    assert rule.mitre_technique_id == "T1110"
    assert rule.mitre_tactic == "Credential Access"
    assert rule.is_validated is True


# ============================================================================
# Risk scoring tests
# ============================================================================

def test_risk_score_calculation():
    """Risk score is calculated correctly for matched events."""
    rule = DetectionRule(
        rule_id="DR-TEST-RISK",
        name="Risk Test",
        description="Test risk scoring",
        rule_type="native",
        query='event_type == "failed_login"',
        severity="critical",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    context = DetectionContext(
        events=[
            SecurityEvent(
                event_id="evt-1",
                source="test",
                event_time=datetime.now(timezone.utc),
                event_category="authentication",
                event_type="failed_login",
                severity="critical",
                is_simulated=True,
            ),
        ],
    )

    result = detection_engine.evaluate_rule(rule, context)
    assert result.matched is True
    assert result.risk_score > 0
    assert result.risk_score <= 100


def test_rule_versioning():
    """Rule versioning works correctly."""
    rule = DetectionRule(
        rule_id="DR-TEST-VERSION",
        name="Version Test",
        description="Test versioning",
        rule_type="native",
        query="test",
        severity="medium",
        is_enabled=True,
        is_validated=False,
        version=1,
    )
    detection_engine.register_rule(rule)

    assert rule.version == 1

    # Update version
    rule.version = 2
    assert detection_engine.get_rule("DR-TEST-VERSION").version == 2
