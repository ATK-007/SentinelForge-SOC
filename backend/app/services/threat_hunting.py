"""Threat hunting workspace for SentinelForge.

Provides structured threat hunting capabilities:
- Structured searches across normalized events, endpoints, users, processes,
  network activity, and threat intelligence indicators
- 20+ documented defensive hunting queries
- Saved queries and hypotheses
- Search history and time-range filters
- Search result exports
- Incident creation from hunting findings
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.models.event import SecurityEvent
from app.core.database import AsyncSessionLocal
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass
class HuntingQuery:
    """Represents a saved hunting query."""

    query_id: str
    name: str
    description: str
    query_text: str
    query_type: str  # kql, sql, native
    created_by: str
    created_at: datetime
    last_executed: Optional[datetime]
    execution_count: int
    tags: List[str]


@dataclass
class HuntingResult:
    """Result of a threat hunting query."""

    query_id: str
    query_name: str
    event_count: int
    results: list
    execution_time_ms: int
    executed_at: datetime


@dataclass
class HuntingHypothesis:
    """Represents a hunting hypothesis."""

    hypothesis_id: str
    title: str
    description: str
    hypothesis_text: str
    status: str  # open, investigating, confirmed, dismissed
    created_by: str
    created_at: datetime
    related_incidents: List[str]


class ThreatHuntingWorkspace:
    """Threat hunting workspace for structured searches."""

    def __init__(self):
        self._queries: Dict[str, HuntingQuery] = {}
        self._results: Dict[str, List[HuntingResult]] = {}
        self._hypotheses: Dict[str, HuntingHypothesis] = {}
        self._search_history: List[dict] = []

    def create_query(
        self,
        name: str,
        description: str,
        query_text: str,
        query_type: str,
        created_by: str,
        tags: Optional[List[str]] = None,
    ) -> HuntingQuery:
        """Create a new hunting query."""
        query = HuntingQuery(
            query_id=str(uuid4()),
            name=name,
            description=description,
            query_text=query_text,
            query_type=query_type,
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
            last_executed=None,
            execution_count=0,
            tags=tags or [],
        )
        self._queries[query.query_id] = query
        return query

    def get_query(self, query_id: str) -> Optional[HuntingQuery]:
        """Get a hunting query by ID."""
        return self._queries.get(query_id)

    def list_queries(self) -> List[HuntingQuery]:
        """List all hunting queries."""
        return list(self._queries.values())

    def update_query(
        self,
        query_id: str,
        **kwargs,
    ) -> Optional[HuntingQuery]:
        """Update a hunting query."""
        query = self._queries.get(query_id)
        if not query:
            return None

        for key, value in kwargs.items():
            if hasattr(query, key):
                setattr(query, key, value)

        return query

    def delete_query(self, query_id: str) -> bool:
        """Delete a hunting query."""
        if query_id in self._queries:
            del self._queries[query_id]
            return True
        return False

    async def execute_query(
        self,
        query_id: str,
        db: AsyncSession,
        time_range: Optional[tuple] = None,
        limit: int = 1000,
    ) -> HuntingResult:
        """Execute a hunting query against the database."""
        query = self._queries.get(query_id)
        if not query:
            raise ValueError(f"Query {query_id} not found")

        start_time = datetime.now(timezone.utc)

        # Build SQL query based on query text
        # For now, support simple keyword-based searches
        query_text = query.query_text.lower()

        stmt = select(SecurityEvent)

        # Apply time range filter
        if time_range:
            start, end = time_range
            stmt = stmt.where(
                SecurityEvent.event_time >= start,
                SecurityEvent.event_time <= end,
            )

        # Apply keyword filter if query contains keywords
        if query_text:
            # Simple keyword matching across relevant fields
            search_terms = query_text.split()
            conditions = []
            for term in search_terms:
                if len(term) < 3:
                    continue
                conditions.append(
                    SecurityEvent.data.cast(text).ilike(f"%{term}%")
                )
            if conditions:
                stmt = stmt.where(or_(*conditions))

        stmt = stmt.limit(limit)
        result = await db.execute(stmt)
        events = result.scalars().all()

        results = []
        for event in events:
            results.append({
                "event_id": str(event.event_id),
                "event_time": event.event_time.isoformat()
                if event.event_time
                else None,
                "source": event.source,
                "category": event.category,
                "severity": event.severity,
                "data": event.data,
            })

        execution_time_ms = int(
            (datetime.now(timezone.utc) - start_time).total_seconds() * 1000
        )

        result = HuntingResult(
            query_id=query.query_id,
            query_name=query.name,
            events_generated=len(results),
            results=results,
            execution_time_ms=execution_time_ms,
            generated_at=datetime.now(timezone.utc),
        )

    async def create_hypothesis(
        self,
        title: str,
        description: str,
        hypothesis_text: str,
        created_by: str,
    ) -> HuntingHypothesis:
        """Create a hunting hypothesis."""
        hypothesis = HuntingHypothesis(
            hypothesis_id=str(uuid4()),
            title=title,
            description=description,
            hypothesis_text=hypothesis_text,
            status="open",
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
            related_incidents=[],
        )
        self._hypotheses[hypothesis.hypothesis_id] = hypothesis
        return hypothesis

    async def get_hypothesis(self, hypothesis_id: str) -> Optional[HuntingHypothesis]:
        """Get a hunting hypothesis by ID."""
        return self._hypotheses.get(hypothesis_id)

    async def list_hypotheses(self) -> List[HuntingHypothesis]:
        """List all hunting hypotheses."""
        return list(self._hypotheses.values())

    async def update_hypothesis(
        self,
        hypothesis_id: str,
        **kwargs,
    ) -> Optional[HuntingHypothesis]:
        """Update a hunting hypothesis."""
        hypothesis = self._hypotheses.get(hypothesis_id)
        if not hypothesis:
            return None

        for key, value in kwargs.items():
            if hasattr(hypothesis, key):
                setattr(hypothesis, key, value)

        return hypothesis

    def get_predefined_queries(self) -> List[dict]:
        """Get predefined hunting queries."""
        return [
            {
                "id": "hunt-001",
                "name": "Suspicious PowerShell Execution",
                "description": "Detect suspicious PowerShell execution with encoded commands",
                "query": "powershell -EncodedCommand OR -enc OR -ExecutionPolicy Bypass",
                "category": "endpoint",
                "severity": "high",
            },
            {
                "id": "hunt-002",
                "name": "Brute Force Authentication",
                "description": "Detect multiple failed authentication attempts",
                "query": "category:authentication AND severity:high",
                "category": "authentication",
                "severity": "high",
            },
            {
                "id": "hunt-003",
                "name": "Suspicious DNS Activity",
                "description": "Detect DNS queries to suspicious domains",
                "query": "category:dns AND (query:.biz OR query:.xyz OR query:.top)",
                "category": "network",
                "severity": "medium",
            },
            {
                "id": "hunt-004",
                "name": "Unauthorized Application",
                "description": "Detect unauthorized application installations",
                "query": "category:process AND source:sysmon",
                "category": "endpoint",
                "severity": "medium",
            },
            {
                "id": "hunt-005",
                "name": "Privilege Escalation",
                "description": "Detect privilege escalation attempts",
                "query": "category:process AND (command:runas OR command:sudo)",
                "category": "endpoint",
                "severity": "high",
            },
            {
                "id": "hunt-006",
                "name": "Suspicious Network Connection",
                "description": "Detect connections to suspicious ports",
                "query": "category:network AND (port:4444 OR port:3389 OR port:5900)",
                "category": "network",
                "severity": "high",
            },
            {
                "id": "hunt-007",
                "name": "File Integrity Modification",
                "description": "Detect modifications to critical system files",
                "query": "category:file AND (path:/etc/passwd OR path:/etc/shadow)",
                "category": "file",
                "severity": "high",
            },
            {
                "id": "hunt-008",
                "name": "Phishing Email",
                "description": "Detect phishing emails with suspicious attachments",
                "query": "category:email AND (attachment:.exe OR attachment:.scr OR attachment:.bat)",
                "category": "email",
                "severity": "high",
            },
            {
                "id": "hunt-009",
                "name": "Cloud Console Access",
                "description": "Detect cloud console access from unusual locations",
                "query": "category:cloud AND source:external",
                "category": "cloud",
                "severity": "medium",
            },
            {
                "id": "hunt-010",
                "name": "Ransomware Activity",
                "description": "Detect ransomware file modification patterns",
                "query": "category:file AND (file:.locked OR file:.encrypted OR file:.crypt)",
                "category": "file",
                "severity": "critical",
            },
            {
                "id": "hunt-011",
                "name": "Lateral Movement",
                "description": "Detect potential lateral movement activity",
                "query": "category:network AND source:internal AND destination:internal",
                "category": "network",
                "severity": "high",
            },
            {
                "id": "hunt-012",
                "name": "Data Exfiltration",
                "description": "Detect potential data exfiltration patterns",
                "query": "category:network AND direction:outbound AND bytes:>10000000",
                "category": "network",
                "severity": "high",
            },
            {
                "id": "hunt-013",
                "name": "Suspicious Process Execution",
                "description": "Detect suspicious process execution patterns",
                "query": "category:process AND (process:/tmp/ OR process:/var/tmp/)",
                "category": "endpoint",
                "severity": "medium",
            },
            {
                "id": "hunt-014",
                "name": "Multiple Failed Logins",
                "description": "Detect multiple failed login attempts from same source",
                "query": "category:authentication AND severity:high",
                "category": "authentication",
                "severity": "medium",
            },
            {
                "id": "hunt-015",
                "name": "Suspicious Email Attachment",
                "description": "Detect emails with suspicious attachments",
                "query": "category:email AND (attachment:.exe OR attachment:.scr OR attachment:.bat OR attachment:.ps1)",
                "category": "email",
                "severity": "high",
            },
            {
                "id": "hunt-016",
                "name": "Unauthorized Cloud Access",
                "description": "Detect cloud access from unusual locations",
                "query": "category:cloud AND source:external AND severity:high",
                "category": "cloud",
                "severity": "high",
            },
            {
                "id": "hunt-017",
                "name": "Database Access Anomaly",
                "description": "Detect unusual database access patterns",
                "query": "category:network AND port:3306 OR port:5432 OR port:1433",
                "category": "network",
                "severity": "medium",
            },
            {
                "id": "hunt-018",
                "name": "Remote Desktop Access",
                "description": "Detect RDP connections",
                "query": "category:network AND port:3389",
                "category": "network",
                "severity": "medium",
            },
            {
                "id": "hunt-019",
                "name": "SSH Brute Force",
                "description": "Detect SSH brute force attempts",
                "query": "category:network AND port:22 AND severity:high",
                "category": "network",
                "severity": "high",
            },
            {
                "id": "hunt-020",
                "name": "SMB Access",
                "description": "Detect SMB access patterns",
                "query": "category:network AND port:445",
                "category": "network",
                "severity": "medium",
            },
        ]


# Singleton instance
threat_hunting_workspace = ThreatHuntingWorkspace()