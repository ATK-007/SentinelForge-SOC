"""Incident management package for SentinelForge."""

from app.incidents.engine import (
    IncidentManager,
    Incident,
    InvestigationTimelineEntry,
    AnalystNote,
    EscalationRecord,
    INCIDENT_STATUSES,
    INCIDENT_SEVERITIES,
    incident_manager,
)

__all__ = [
    "IncidentManager",
    "Incident",
    "InvestigationTimelineEntry",
    "AnalystNote",
    "EscalationRecord",
    "INCIDENT_STATUSES",
    "INCIDENT_SEVERITIES",
    "incident_manager",
]
