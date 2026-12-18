"""Tests for MITRE ATT&CK integration.

Tests validate:
- MITRE ATT&CK dataset import and technique management
- Technique validation (valid/invalid IDs)
- Technique-to-entity mapping (rules, alerts, incidents)
- Coverage matrix generation
- ATT&CK Navigator export
- Mapping validation (invalid IDs, unmapped techniques)
- API route registration
"""

import pytest

from app.intelligence.mitre import (
    MITREAttackDataset,
    MITREAttackMapper,
    mitre_dataset,
    mitre_mapper,
)


# ============================================================================
# MITRE dataset tests
# ============================================================================

def test_dataset_init():
    """MITRE dataset initializes empty."""
    ds = MITREAttackDataset()
    assert ds.techniques == {}
    assert ds.tactics == {}
    assert ds.version is None
    assert ds.source is None


def test_dataset_validate_technique_id():
    """Technique ID validation against dataset."""
    ds = MITREAttackDataset()
    # Empty dataset - no techniques valid
    assert ds.validate_technique_id("T1110") is False
    assert ds.validate_technique_id("T9999") is False

    # Add a technique manually
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
        "version": "12.1",
    }
    assert ds.validate_technique_id("T1110") is True
    assert ds.validate_technique_id("T9999") is False


def test_dataset_get_technique():
    """Get technique by ID."""
    ds = MITREAttackDataset()
    assert ds.get_technique("T1110") is None

    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    tech = ds.get_technique("T1110")
    assert tech is not None
    assert tech["name"] == "Brute Force"


def test_dataset_get_all_techniques():
    """Get all techniques from dataset."""
    ds = MITREAttackDataset()
    assert ds.get_all_techniques() == []

    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    ds.techniques["T1059"] = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
    }
    techniques = ds.get_all_techniques()
    assert len(techniques) == 2


def test_dataset_get_techniques_by_tactic():
    """Get techniques by tactic."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    ds.techniques["T1059"] = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
    }

    cred_access = ds.get_techniques_by_tactic("Credential Access")
    assert len(cred_access) == 1
    assert cred_access[0]["technique_id"] == "T1110"

    execution = ds.get_techniques_by_tactic("Execution")
    assert len(execution) == 1
    assert execution[0]["technique_id"] == "T1059"


def test_dataset_is_subtechnique():
    """Check sub-technique identification."""
    ds = MITREAttackDataset()
    ds.techniques["T1059"] = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
        "is_subtechnique": False,
    }
    ds.techniques["T1059.001"] = {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactics": ["Execution"],
        "is_subtechnique": True,
    }

    assert ds.is_subtechnique("T1059.001") is True
    assert ds.is_subtechnique("T1059") is False


# ============================================================================
# MITRE mapper tests
# ============================================================================

def test_mapper_init():
    """MITRE mapper initializes with empty mappings."""
    ds = MITREAttackDataset()
    mapper = MITREAttackMapper(ds)
    assert mapper._rule_mappings == {}
    assert mapper._alert_mappings == {}
    assert mapper._incident_mappings == {}


def test_mapper_map_rule_to_technique():
    """Map detection rule to technique."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)

    assert mapper.map_rule_to_technique("DR-001", "T1110") is True
    assert mapper.map_rule_to_technique("DR-001", "T9999") is False  # invalid technique

    techniques = mapper.get_rules_for_technique("T1110")
    assert "DR-001" in techniques


def test_mapper_unmap_rule_from_technique():
    """Unmap detection rule from technique."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)
    mapper.map_rule_to_technique("DR-001", "T1110")

    assert mapper.unmap_rule_from_technique("DR-001", "T1110") is True
    techniques = mapper.get_rules_for_technique("T1110")
    assert "DR-001" not in techniques

    # Unmapping non-existent mapping returns False
    assert mapper.unmap_rule_from_technique("DR-001", "T1110") is False


def test_mapper_map_alert_to_technique():
    """Map security alert to technique."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)

    assert mapper.map_alert_to_technique("ALT-001", "T1110") is True
    techniques = mapper.get_techniques_for_alert("ALT-001")
    assert "T1110" in techniques


def test_mapper_map_incident_to_technique():
    """Map incident to technique."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)

    assert mapper.map_incident_to_technique("INC-001", "T1110") is True
    techniques = mapper.get_techniques_for_incident("INC-001")
    assert "T1110" in techniques


def test_mapper_get_rules_for_technique():
    """Get rules mapped to technique."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)
    mapper.map_rule_to_technique("DR-001", "T1110")
    mapper.map_rule_to_technique("DR-002", "T1110")

    rules = mapper.get_rules_for_technique("T1110")
    assert "DR-001" in rules
    assert "DR-002" in rules
    assert len(rules) == 2


# ============================================================================
# Coverage matrix tests
# ============================================================================

def test_coverage_matrix_empty():
    """Coverage matrix with no techniques."""
    ds = MITREAttackDataset()
    mapper = MITREAttackMapper(ds)
    coverage = mapper.get_coverage_matrix()
    assert coverage["total_techniques"] == 0
    assert coverage["covered_techniques"] == 0
    assert coverage["coverage_percentage"] == 0


def test_coverage_matrix_with_techniques():
    """Coverage matrix with techniques and rules."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    ds.techniques["T1059"] = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
    }
    mapper = MITREAttackMapper(ds)
    mapper.map_rule_to_technique("DR-001", "T1110")
    mapper.map_rule_to_technique("DR-002", "T1110")
    # T1059 has no rules - coverage gap

    coverage = mapper.get_coverage_matrix()
    assert coverage["total_techniques"] == 2
    assert coverage["covered_techniques"] == 1  # only T1110 has rules
    assert coverage["coverage_percentage"] == 50.0

    # Find T1110 in coverage
    t1110 = [t for t in coverage["techniques"] if t["technique_id"] == "T1110"][0]
    assert t1110["is_covered"] is True
    assert t1110["detection_count"] == 2

    # Find T1059 in coverage
    t1059 = [t for t in coverage["techniques"] if t["technique_id"] == "T1059"][0]
    assert t1059["is_covered"] is False
    assert t1059["coverage_gap"] is True


# ============================================================================
# Validation tests
# ============================================================================

def test_validate_all_mappings_valid():
    """Validate all mappings when all are valid."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)
    mapper.map_rule_to_technique("DR-001", "T1110")

    result = mapper.validate_all_mappings()
    assert result["is_valid"] is True
    assert result["total_invalid"] == 0
    assert result["total_unmapped"] == 0  # T1110 is mapped, so not unmapped
    # Wait, T1110 IS mapped, so it shouldn't be in unmapped
    # Let me re-check... T1110 is mapped to DR-001, so it's not unmapped
    # But there are no other techniques, so unmapped should be 0
    # Actually, the dataset only has T1110, and it's mapped, so unmapped = 0
    assert result["total_unmapped"] == 0


def test_validate_all_mappings_invalid():
    """Validate mappings with invalid technique IDs."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)
    # Map to invalid technique
    mapper._rule_mappings["DR-001"] = ["T9999"]

    result = mapper.validate_all_mappings()
    assert result["is_valid"] is False
    assert result["total_invalid"] == 1
    assert result["invalid_mappings"][0]["technique_id"] == "T9999"


def test_validate_all_mappings_unmapped():
    """Validate mappings with unmapped techniques."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    ds.techniques["T1059"] = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
    }
    mapper = MITREAttackMapper(ds)
    # Only map T1110, leaving T1059 unmapped
    mapper.map_rule_to_technique("DR-001", "T1110")

    result = mapper.validate_all_mappings()
    assert result["is_valid"] is True  # No invalid mappings
    assert result["total_unmapped"] == 1  # T1059 is unmapped
    assert result["unmapped_techniques"][0]["technique_id"] == "T1059"


# ============================================================================
# Navigator export tests
# ============================================================================

def test_export_attack_navigator():
    """Export ATT&CK Navigator layer."""
    ds = MITREAttackDataset()
    ds.techniques["T1110"] = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
    }
    mapper = MITREAttackMapper(ds)
    mapper.map_rule_to_technique("DR-001", "T1110")

    layer = mapper.export_attack_navigator()
    assert layer["name"] == "SentinelForge MITRE ATT&CK Coverage"
    assert layer["domain"] == "mitre-enterprise"
    assert len(layer["techniques"]) == 1
    assert layer["techniques"][0]["techniqueID"] == "T1110"
    assert layer["techniques"][0]["score"] == 0  # DR-001 not in detection engine


# ============================================================================
# API route registration tests
# ============================================================================

def test_mitre_routes_registered():
    """MITRE routes are registered under /api/v1/mitre."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/mitre/techniques", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "techniques" in data
    assert "total" in data

    resp = client.get("/api/v1/mitre/coverage", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total_techniques" in data
    assert "covered_techniques" in data
    assert "coverage_percentage" in data

    resp = client.get("/api/v1/mitre/navigator", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "name" in data
    assert "techniques" in data

    resp = client.get("/api/v1/mitre/validate", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "is_valid" in data


def test_mitre_technique_endpoint():
    """Get technique endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/mitre/techniques/T1110", headers=headers)
    assert resp.status_code == 404  # Technique not in dataset


def test_mitre_import_endpoint():
    """Import MITRE dataset endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    # Test with invalid file
    resp = client.post(
        "/api/v1/mitre/import",
        files={"file": ("test.json", b"invalid json", "application/json")},
        headers=headers,
    )
    assert resp.status_code == 400

