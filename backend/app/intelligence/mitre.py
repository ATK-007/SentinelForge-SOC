"""MITRE ATT&CK integration for SentinelForge.

Provides:
- Import official ATT&CK Enterprise framework dataset with version metadata
- Map detection rules, alerts, incidents to tactics, techniques, sub-techniques
- Coverage matrix showing available/validated/untested detections, coverage gaps
- Technique details with investigation guidance and associated detection rules
- ATT&CK Navigator-compatible exports
- Automated validation for technique identifiers and mapping consistency
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.core.config import get_settings, Settings
from app.core.database import AsyncSession, async_session_factory, get_db
from app.models.base import (
    MITRETechnique,
    DetectionRule,
    SecurityAlert,
    Incident,
)
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

settings = get_settings()


class MITREAttackDataset:
    """MITRE ATT&CK Enterprise framework dataset.

    Supports importing official ATT&CK STIX 2.1 bundles and managing
    technique metadata for mapping detections to adversary behavior.
    """

    def __init__(self):
        self.techniques: dict[str, dict] = {}
        self.tactics: dict[str, dict] = {}
        self.version: Optional[str] = None
        self.source: Optional[str] = None
        self.import_date: Optional[datetime] = None

    def import_stix_bundle(self, bundle_path: str) -> dict:
        """Import ATT&CK STIX 2.1 bundle from a JSON file.

        Parses techniques, sub-techniques, and tactics from the bundle
        and preserves version metadata.
        """
        bundle_path = Path(bundle_path)
        if not bundle_path.exists():
            raise FileNotFoundError(f"ATT&CK bundle not found: {bundle_path}")

        with open(bundle_path, "r") as f:
            bundle = json.load(f)

        objects = bundle.get("objects", [])

        # Extract version info
        self.version = bundle.get("spec_version", "unknown")
        self.source = bundle.get("id", "unknown")
        self.import_date = datetime.now(timezone.utc)

        techniques = {}
        tactics = {}

        for obj in objects:
            obj_type = obj.get("type", "")

            if obj_type == "attack-pattern":
                technique_id = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        technique_id = ref.get("external_id")
                        break

                if technique_id:
                    tactics_list = obj.get("tactics", [])
                    technique_data = {
                        "technique_id": technique_id,
                        "name": obj.get("name", ""),
                        "description": obj.get("description", ""),
                        "tactics": tactics_list,
                        "version": self.version,
                        "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
                        "deprecated": obj.get("x_mitre_deprecated", False),
                        "platforms": obj.get("x_mitre_platforms", []),
                        "data_sources": obj.get("x_mitre_data_sources", []),
                        "permissions_required": obj.get("x_mitre_permissions_required", []),
                        "detection": obj.get("x_mitre_detection", ""),
                    }
                    techniques[technique_id] = technique_data

            elif obj_type == "intrusion-set":
                # Capture tactic info from intrusion sets if needed
                pass

        self.techniques = techniques
        self.tactics = tactics

        return {
            "techniques_imported": len(techniques),
            "tactics_imported": len(tactics),
            "version": self.version,
            "source": self.source,
            "import_date": self.import_date.isoformat() if self.import_date else None,
        }

    def get_technique(self, technique_id: str) -> Optional[dict]:
        """Get technique details by ID."""
        return self.techniques.get(technique_id)

    def get_all_techniques(self) -> list[dict]:
        """Get all imported techniques."""
        return list(self.techniques.values())

    def get_techniques_by_tactic(self, tactic: str) -> list[dict]:
        """Get techniques mapped to a specific tactic."""
        return [t for t in self.techniques.values() if tactic in t.get("tactics", [])]

    def validate_technique_id(self, technique_id: str) -> bool:
        """Validate that a technique ID exists in the imported dataset."""
        return technique_id in self.techniques

    def is_subtechnique(self, technique_id: str) -> bool:
        """Check if a technique ID is a sub-technique."""
        tech = self.techniques.get(technique_id)
        if tech:
            return tech.get("is_subtechnique", False)
        return False


# Global MITRE ATT&CK dataset instance
mitre_dataset = MITREAttackDataset()


class MITREAttackMapper:
    """MITRE ATT&CK mapping engine.

    Maps detection rules, alerts, and incidents to MITRE ATT&CK tactics,
    techniques, and sub-techniques. Provides coverage analysis and
    Navigator-compatible exports.
    """

    def __init__(self, dataset: MITREAttackDataset):
        self.dataset = dataset
        self._rule_mappings: dict[str, list[str]] = {}  # rule_id -> [technique_ids]
        self._alert_mappings: dict[str, list[str]] = {}  # alert_id -> [technique_ids]
        self._incident_mappings: dict[str, list[str]] = {}  # incident_id -> [technique_ids]

    def map_rule_to_technique(self, rule_id: str, technique_id: str) -> bool:
        """Map a detection rule to a MITRE ATT&CK technique.

        Validates that the technique ID exists in the dataset.
        """
        if not self.dataset.validate_technique_id(technique_id):
            return False

        if rule_id not in self._rule_mappings:
            self._rule_mappings[rule_id] = []
        if technique_id not in self._rule_mappings[rule_id]:
            self._rule_mappings[rule_id].append(technique_id)
        return True

    def unmap_rule_from_technique(self, rule_id: str, technique_id: str) -> bool:
        """Remove a technique mapping from a detection rule."""
        if rule_id in self._rule_mappings:
            if technique_id in self._rule_mappings[rule_id]:
                self._rule_mappings[rule_id].remove(technique_id)
                return True
        return False

    def map_alert_to_technique(self, alert_id: str, technique_id: str) -> bool:
        """Map a security alert to a MITRE ATT&CK technique."""
        if not self.dataset.validate_technique_id(technique_id):
            return False

        if alert_id not in self._alert_mappings:
            self._alert_mappings[alert_id] = []
        if technique_id not in self._alert_mappings[alert_id]:
            self._alert_mappings[alert_id].append(technique_id)
        return True

    def map_incident_to_technique(self, incident_id: str, technique_id: str) -> bool:
        """Map an incident to a MITRE ATT&CK technique."""
        if not self.dataset.validate_technique_id(technique_id):
            return False

        if incident_id not in self._incident_mappings:
            self._incident_mappings[incident_id] = []
        if technique_id not in self._incident_mappings[incident_id]:
            self._incident_mappings[incident_id].append(technique_id)
        return True

    def get_techniques_for_rule(self, rule_id: str) -> list[str]:
        """Get all technique IDs mapped to a detection rule."""
        return self._rule_mappings.get(rule_id, [])

    def get_techniques_for_alert(self, alert_id: str) -> list[str]:
        """Get all technique IDs mapped to a security alert."""
        return self._alert_mappings.get(alert_id, [])

    def get_techniques_for_incident(self, incident_id: str) -> list[str]:
        """Get all technique IDs mapped to an incident."""
        return self._incident_mappings.get(incident_id, [])

    def get_rules_for_technique(self, technique_id: str) -> list[str]:
        """Get all detection rule IDs mapped to a technique."""
        return [rid for rid, tids in self._rule_mappings.items() if technique_id in tids]

    def get_alerts_for_technique(self, technique_id: str) -> list[str]:
        """Get all security alert IDs mapped to a technique."""
        return [aid for aid, tids in self._alert_mappings.items() if technique_id in tids]

    def get_incidents_for_technique(self, technique_id: str) -> list[str]:
        """Get all incident IDs mapped to a technique."""
        return [iid for iid, tids in self._incident_mappings.items() if technique_id in tids]

    def get_coverage_matrix(self) -> dict:
        """Generate MITRE ATT&CK coverage matrix.

        Returns coverage statistics per technique including detection rule
        counts, validation status, and coverage gaps.
        """
        techniques = self.dataset.get_all_techniques()
        coverage = []

        for tech in techniques:
            tid = tech["technique_id"]
            rules = self.get_rules_for_technique(tid)
            validated_rules = [
                rid for rid in rules
                if self._is_rule_validated(rid)
            ]

            coverage.append({
                "technique_id": tid,
                "technique_name": tech["name"],
                "tactic": tech["tactics"][0] if tech.get("tactics") else "unknown",
                "is_subtechnique": tech.get("is_subtechnique", False),
                "detection_rules": rules,
                "validated_rules": validated_rules,
                "detection_count": len(rules),
                "validated_count": len(validated_rules),
                "is_covered": len(rules) > 0,
                "is_validated": len(validated_rules) > 0,
                "coverage_gap": len(rules) == 0,
            })

        total = len(coverage)
        covered = sum(1 for c in coverage if c["is_covered"])
        validated = sum(1 for c in coverage if c["is_validated"])

        return {
            "total_techniques": total,
            "covered_techniques": covered,
            "validated_techniques": validated,
            "coverage_percentage": round((covered / total * 100), 1) if total > 0 else 0,
            "validation_percentage": round((validated / total * 100), 1) if total > 0 else 0,
            "techniques": coverage,
        }

    def _is_rule_validated(self, rule_id: str) -> bool:
        """Check if a detection rule is validated."""
        # This would check against the detection rule database
        # For now, check if the rule exists in the engine
        from app.detection.engine import detection_engine
        rule = detection_engine.get_rule(rule_id)
        return rule.is_validated if rule else False

    def export_attack_navigator(self) -> dict:
        """Export ATT&CK Navigator-compatible layer format.

        Returns a layer file compatible with MITRE ATT&CK Navigator
        for visualizing coverage across the ATT&CK matrix.
        """
        techniques = self.dataset.get_all_techniques()
        techniques_data = []

        for tech in techniques:
            tid = tech["technique_id"]
            rules = self.get_rules_for_technique(tid)
            validated_rules = [
                rid for rid in rules
                if self._is_rule_validated(rid)
            ]

            score = len(validated_rules)
            comment = f"{len(rules)} detection rule(s), {len(validated_rules)} validated"

            techniques_data.append({
                "techniqueID": tid,
                "tactic": tech["tactics"][0] if tech.get("tactics") else "",
                "techniqueName": tech["name"],
                "score": score,
                "comment": comment,
                "enabled": True,
            })

        return {
            "name": "SentinelForge MITRE ATT&CK Coverage",
            "description": "MITRE ATT&CK coverage generated from SentinelForge detection rules",
            "domain": "mitre-enterprise",
            "version": "4.3",
            "techniques": techniques_data,
        }

    def validate_all_mappings(self) -> dict:
        """Validate all technique mappings against the dataset.

        Returns validation results including invalid mappings and
        unmapped techniques.
        """
        invalid_mappings = []
        unmapped_techniques = []

        # Check all rule mappings
        for rule_id, technique_ids in self._rule_mappings.items():
            for tid in technique_ids:
                if not self.dataset.validate_technique_id(tid):
                    invalid_mappings.append({
                        "rule_id": rule_id,
                        "technique_id": tid,
                        "error": "Invalid technique ID",
                    })

        # Check all alert mappings
        for alert_id, technique_ids in self._alert_mappings.items():
            for tid in technique_ids:
                if not self.dataset.validate_technique_id(tid):
                    invalid_mappings.append({
                        "alert_id": alert_id,
                        "technique_id": tid,
                        "error": "Invalid technique ID",
                    })

        # Check all incident mappings
        for incident_id, technique_ids in self._incident_mappings.items():
            for tid in technique_ids:
                if not self.dataset.validate_technique_id(tid):
                    invalid_mappings.append({
                        "incident_id": incident_id,
                        "technique_id": tid,
                        "error": "Invalid technique ID",
                    })

        # Find techniques with no mappings
        all_technique_ids = set(self.dataset.techniques.keys())
        mapped_ids = set()
        for tids in self._rule_mappings.values():
            mapped_ids.update(tids)
        for tids in self._alert_mappings.values():
            mapped_ids.update(tids)
        for tids in self._incident_mappings.values():
            mapped_ids.update(tids)

        unmapped_technique_ids = all_technique_ids - mapped_ids
        for tid in unmapped_technique_ids:
            tech = self.dataset.get_technique(tid)
            unmapped_techniques.append({
                "technique_id": tid,
                "technique_name": tech.get("name", "") if tech else "",
                "tactic": tech.get("tactics", [""])[0] if tech and tech.get("tactics") else "",
            })

        return {
            "invalid_mappings": invalid_mappings,
            "unmapped_techniques": unmapped_techniques,
            "total_invalid": len(invalid_mappings),
            "total_unmapped": len(unmapped_techniques),
            "is_valid": len(invalid_mappings) == 0,
        }


# Global MITRE ATT&CK mapper instance
mitre_mapper = MITREAttackMapper(mitre_dataset)


async def import_mitre_dataset_from_db(db: AsyncSession) -> dict:
    """Import MITRE ATT&CK techniques from the database into the mapper.

    Reads techniques from the mitre_techniques table and populates
    the mapper's internal dataset.
    """
    result = await db.execute(select(MITRETechnique))
    techniques = result.scalars().all()

    count = 0
    for tech in techniques:
        mitre_dataset.techniques[tech.technique_id] = {
            "technique_id": tech.technique_id,
            "name": tech.name,
            "description": tech.description or "",
            "tactics": [tech.tactic] if tech.tactic else [],
            "version": tech.version or "unknown",
            "is_subtechnique": "." in tech.technique_id if tech.technique_id else False,
            "deprecated": False,
            "platforms": [],
            "data_sources": [],
            "permissions_required": [],
            "detection": tech.description or "",
        }
        count += 1

    return {
        "techniques_imported": count,
        "version": "database",
        "source": "database",
    }


async def sync_detection_rules_to_mapper(db: AsyncSession) -> dict:
    """Sync all detection rules from the database to the MITRE mapper.

    Reads detection rules and their MITRE technique mappings from the
    database and populates the mapper.
    """
    result = await db.execute(select(DetectionRule))
    rules = result.scalars().all()

    count = 0
    for rule in rules:
        if rule.mitre_technique_id:
            for tid in rule.mitre_technique_id.split(","):
                tid = tid.strip()
                if tid:
                    mitre_mapper.map_rule_to_technique(rule.rule_id, tid)
        count += 1

    return {
        "rules_synced": count,
    }


async def sync_alerts_to_mapper(db: AsyncSession) -> dict:
    """Sync security alerts to the MITRE mapper."""
    result = await db.execute(select(SecurityAlert))
    alerts = result.scalars().all()

    count = 0
    for alert in alerts:
        if alert.mitre_techniques:
            for tid in alert.mitre_techniques:
                tid = tid.strip() if tid else ""
                if tid:
                    mitre_mapper.map_alert_to_technique(str(alert.id), tid)
        count += 1

    return {
        "alerts_synced": count,
    }


async def sync_incidents_to_mapper(db: AsyncSession) -> dict:
    """Sync incidents to the MITRE mapper."""
    result = await db.execute(select(Incident))
    incidents = result.scalars().all()

    count = 0
    for incident in incidents:
        if incident.mitre_techniques:
            for tid in incident.mitre_techniques:
                tid = tid.strip() if tid else ""
                if tid:
                    mitre_mapper.map_incident_to_technique(str(incident.id), tid)
        count += 1

    return {
        "incidents_synced": count,
    }
