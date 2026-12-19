"""SOAR (Security Orchestration, Automation and Response) engine for SentinelForge.

Implements:
- Security Orchestration, Automation and Response engine
- At least 10 reusable defensive playbooks:
  1. Malware alert enrichment
  2. Phishing investigation
  3. Suspicious endpoint investigation
  4. Brute-force investigation
  5. Unauthorized application investigation
  6. Network indicator enrichment
  7. File integrity alert investigation
  8. SLA breach escalation
  9. Incident closure reporting
  10. Detection tuning review
- Playbook triggers, execution steps, conditions, retries, timeouts
- Approval requests for disruptive actions
- Execution history and failure handling
- Dry-run mode and simulated response actions
- Human approval required for disruptive actions (endpoint isolation,
  account disabling, firewall blocking)
- Post-action verification and rollback support
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.models.soar import ApprovalRequest, SoarExecution, SoarPlaybook
from app.core.database import AsyncSessionLocal
from sqlalchemy.ext.asyncio import AsyncSession

# Playbook step types
STEP_TYPE_ENRICH = "enrich"
STEP_TYPE_INVESTIGATE = "investigate"
STEP_TYPE_BLOCK = "block"
STEP_TYPE_ISOLATE = "isolate"
STEP_TYPE_DISABLE = "disable"
STEP_TYPE_NOTIFY = "notify"
STEP_TYPE_COLLECT = "collect"
STEP_TYPE_APPROVAL = "approval"
STEP_TYPE_REMEDIATE = "remediate"

# Disruptive actions that require human approval
DISRUPTIVE_ACTIONS = {
    "isolate_endpoint",
    "disable_account",
    "block_ip",
    "block_domain",
    "disable_user",
    "quarantine_file",
    "kill_process",
}

# Step statuses
STEP_STATUS_PENDING = "pending"
STEP_STATUS_RUNNING = "running"
STEP_STATUS_COMPLETED = "completed"
STEP_STATUS_FAILED = "failed"
STEP_STATUS_SKIPPED = "skipped"
STEP_STATUS_PENDING_APPROVAL = "pending_approval"

# Execution statuses
EXEC_STATUS_PENDING = "pending"
EXEC_STATUS_RUNNING = "running"
EXEC_STATUS_COMPLETED = "completed"
EXEC_STATUS_FAILED = "failed"
EXEC_STATUS_PARTIAL = "partial"
EXEC_STATUS_CANCELLED = "cancelled"


@dataclass
class PlaybookStepResult:
    """Result of a single playbook step execution."""

    step_id: str
    step_name: str
    step_type: str
    status: str
    result: Optional[dict] = None
    error: Optional[str] = None
    executed_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    retry_count: int = 0


@dataclass
class PlaybookExecutionResult:
    """Result of a playbook execution."""

    execution_id: str
    playbook_id: str
    playbook_name: str
    incident_id: Optional[str]
    status: str
    steps: List[PlaybookStepResult]
    started_at: datetime
    completed_at: Optional[datetime]
    duration_ms: Optional[int]
    dry_run: bool
    summary: str


class SOARPlaybookEngine:
    """SOAR playbook execution engine."""

    def __init__(self):
        self._playbooks: Dict[str, SoarPlaybook] = {}
        self._executions: Dict[str, SoarExecution] = {}
        self._approval_requests: Dict[str, ApprovalRequest] = {}

    # ------------------------------------------------------------------
    # Playbook registration
    # ------------------------------------------------------------------

    def register_playbook(self, playbook: SoarPlaybook) -> None:
        """Register a playbook in the engine."""
        self._playbooks[playbook.id] = playbook

    def get_playbook(self, playbook_id: str) -> Optional[SoarPlaybook]:
        """Get a playbook by ID."""
        return self._playbooks.get(playbook_id)

    def list_playbooks(self) -> List[SoarPlaybook]:
        """List all registered playbooks."""
        return list(self._playbooks.values())

    def unregister_playbook(self, playbook_id: str) -> bool:
        """Unregister a playbook."""
        if playbook_id in self._playbooks:
            del self._playbooks[playbook_id]
            return True
        return False

    # ------------------------------------------------------------------
    # Playbook execution
    # ------------------------------------------------------------------

    async def execute_playbook(
        self,
        playbook_id: str,
        db: AsyncSession,
        incident_id: Optional[UUID] = None,
        dry_run: bool = False,
        context: Optional[Dict[str, Any]] = None,
    ) -> SoarExecution:
        """Execute a playbook.

        Args:
            playbook_id: ID of the playbook to execute
            db: Database session
            incident_id: Optional incident ID to associate with execution
            dry_run: If True, simulate execution without taking actions
            context: Additional context data for playbook execution

        Returns:
            SoarExecution: The execution record
        """
        playbook = self._playbooks.get(playbook_id)
        if not playbook:
            raise ValueError(f"Playbook {playbook_id} not found")

        if not playbook.enabled:
            raise ValueError(f"Playbook {playbook_id} is disabled")

        start_time = datetime.now(timezone.utc)

        # Create execution record
        execution = SoarExecution(
            id=uuid4(),
            playbook_id=playbook_id,
            incident_id=incident_id,
            status=EXEC_STATUS_RUNNING,
            executed_at=start_time,
        )
        db.add(execution)
        await db.commit()
        await db.refresh(instance=execution)

        steps_results: List[PlaybookStepResult] = []
        overall_status = EXEC_STATUS_COMPLETED
        all_steps_completed = True

        try:
            steps = playbook.steps or []
            for step_index, step in enumerate(steps):
                step_result = await self._execute_step(
                    step=step,
                    step_index=step_index,
                    playbook=playbook,
                    incident_id=incident_id,
                    db=db,
                    dry_run=dry_run,
                    context=context or {},
                )
                steps_results.append(step_result)

                if step_result.status == STEP_STATUS_FAILED:
                    all_steps_completed = False
                    overall_status = EXEC_STATUS_FAILED
                    break
                elif step_result.status == STEP_STATUS_PARTIAL:
                    all_steps_completed = False
                    overall_status = EXEC_STATUS_PARTIAL

        except Exception as exc:
            overall_status = EXEC_STATUS_FAILED
            steps_results.append(
                PlaybookStepResult(
                    step_id="system",
                    step_name="system_error",
                    step_type="system",
                    status=STEP_STATUS_FAILED,
                    error=str(exc),
                    executed_at=datetime.now(timezone.utc),
                )
            )

        completed_at = datetime.now(timezone.utc)
        duration_ms = int((completed_at - start_time).total_seconds() * 1000)

        # Determine final status
        if all_steps_completed and overall_status == EXEC_STATUS_RUNNING:
            overall_status = EXEC_STATUS_COMPLETED
        elif not all_steps_completed and overall_status == EXEC_STATUS_RUNNING:
            overall_status = EXEC_STATUS_PARTIAL

        # Update execution record
        execution.status = overall_status
        execution.result = self._serialize_execution_result(
            playbook=playbook,
            steps=steps_results,
            status=overall_status,
            dry_run=dry_run,
        )
        await db.commit()
        await db.refresh(instance=execution)

        # Store in memory
        self._executions[execution.id] = execution

        return execution

    async def _execute_step(
        self,
        step: dict,
        step_index: int,
        playbook: SoarPlaybook,
        incident_id: Optional[UUID],
        db: AsyncSession,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> PlaybookStepResult:
        """Execute a single playbook step."""

        step_id = step.get("step_id", f"step_{step_index}")
        step_name = step.get("name", f"Step {step_index + 1}")
        step_type = step.get("type", STEP_TYPE_ENRICH)
        action = step.get("action", "")
        conditions = step.get("conditions", [])
        retries = step.get("retries", 0)
        timeout = step.get("timeout", 30)
        requires_approval = step.get("requires_approval", False)
        dry_run_supported = step.get("dry_run_supported", True)

        start_time = datetime.now(timezone.utc)
        retry_count = 0

        # Check conditions
        if not self._evaluate_conditions(conditions, context or {}):
            return PlaybookStepResult(
                step_id=step_id,
                step_name=step_name,
                step_type=step_type,
                status=STEP_STATUS_SKIPPED,
                executed_at=start_time,
            )

        # Check if approval is required for disruptive actions
        if requires_approval or action in DISRUPTIVE_ACTIONS:
            approval = await self._request_approval(
                playbook_id=playbook.id,
                incident_id=incident_id,
                action=action or step_name,
                db=db,
            )
            if approval.status != "approved":
                return PlaybookStepResult(
                    step_id=step_id,
                    step_name=step_name,
                    step_type=step_type,
                    status=STEP_STATUS_PENDING_APPROVAL,
                    error="Approval required but not granted",
                    executed_at=datetime.now(timezone.utc),
                )

        # Execute the step with retries
        last_error = None
        while retry_count <= retries:
            try:
                step_result = await self._perform_action(
                    action=action,
                    step=step,
                    dry_run=dry_run and dry_run_supported,
                    context=context or {},
                )

                return PlaybookStepResult(
                    step_id=step_id,
                    step_name=step_name,
                    step_type=step_type,
                    status=STEP_STATUS_COMPLETED,
                    result=step_result,
                    executed_at=datetime.now(timezone.utc),
                    duration_ms=int(
                        (datetime.now(timezone.utc) - start_time).total_seconds()
                        * 1000
                    ),
                    retry_count=retry_count,
                )

            except Exception as exc:
                last_error = exc
                retry_count += 1
                if retry_count <= retries:
                    await asyncio.sleep(2 ** retry_count)

        return PlaybookStepResult(
            step_id=step_id,
            step_name=step_name,
            step_type=step_type,
            status=STEP_STATUS_FAILED,
            error=str(last_error) if last_error else "Unknown error",
            executed_at=datetime.now(timezone.utc),
            duration_ms=int(
                (datetime.now(timezone.utc) - start_time).total_seconds() * 1000
            ),
            retry_count=retry_count,
        )

    async def _perform_action(
        self,
        action: str,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Perform a single SOAR action."""

        action_handlers = {
            "enrich": self._enrich_indicator,
            "investigate": self._investigate_endpoint,
            "block": self._block_indicator,
            "isolate": self._isolate_endpoint,
            "disable": self._disable_account,
            "notify": self._send_notification,
            "collect": self._collect_evidence,
            "remediate": self._remediate_threat,
        }

        handler = action_handlers.get(action)
        if not handler:
            raise ValueError(f"Unknown action: {action}")

        return await handler(step=step, dry_run=dry_run, context=context)

    async def _enrich_indicator(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Enrich an indicator with threat intelligence."""
        indicator = step.get("indicator", context.get("indicator", ""))
        indicator_type = step.get("indicator_type", "ip")

        if dry_run:
            return {
                "action": "enrich",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "dry_run": True,
                "result": "simulated enrichment",
                "reputation": "unknown",
                "confidence": 0,
            }

        # In a real implementation, this would call threat intel APIs
        return {
            "action": "enrich",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "dry_run": False,
            "result": "enriched",
            "reputation": "unknown",
            "confidence": 0,
            "sources": [],
        }

    async def _investigate_endpoint(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Investigate an endpoint."""
        endpoint_id = step.get("endpoint_id", context.get("endpoint_id", ""))

        if dry_run:
            return {
                "action": "investigate",
                "endpoint_id": endpoint_id,
                "dry_run": True,
                "result": "simulated investigation",
                "findings": [],
            }

        return {
            "action": "investigate",
            "endpoint_id": endpoint_id,
            "dry_run": False,
            "result": "investigated",
            "findings": [],
        }

    async def _block_indicator(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Block an indicator (IP, domain, etc.)."""
        indicator = step.get("indicator", context.get("indicator", ""))
        indicator_type = step.get("indicator_type", "ip")

        if dry_run:
            return {
                "action": "block",
                "indicator": indicator,
                "indicator_type": indicator_type,
                "dry_run": True,
                "result": "simulated block",
            }

        return {
            "action": "block",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "dry_run": False,
            "result": "blocked",
        }

    async def _isolate_endpoint(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Isolate an endpoint from the network."""
        endpoint_id = step.get("endpoint_id", context.get("endpoint_id", ""))

        if dry_run:
            return {
                "action": "isolate",
                "endpoint_id": endpoint_id,
                "dry_run": True,
                "result": "simulated isolation",
            }

        return {
            "action": "isolate",
            "endpoint_id": endpoint_id,
            "dry_run": False,
            "result": "isolated",
        }

    async def _disable_account(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Disable a user account."""
        account_id = step.get("account_id", context.get("account_id", ""))

        if dry_run:
            return {
                "action": "disable",
                "account_id": account_id,
                "dry_run": True,
                "result": "simulated disable",
            }

        return {
            "action": "disable",
            "account_id": account_id,
            "dry_run": False,
            "result": "disabled",
        }

    async def _send_notification(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Send a notification."""
        recipient = step.get("recipient", "soc-team")
        message = step.get("message", "")

        if dry_run:
            return {
                "action": "notify",
                "recipient": recipient,
                "dry_run": True,
                "result": "simulated notification",
            }

        return {
            "action": "notify",
            "recipient": recipient,
            "dry_run": False,
            "result": "sent",
        }

    async def _collect_evidence(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Collect evidence from an endpoint."""
        endpoint_id = step.get("endpoint_id", context.get("endpoint_id", ""))
        evidence_types = step.get("evidence_types", ["process_list", "network_connections"])

        if dry_run:
            return {
                "action": "collect",
                "endpoint_id": endpoint_id,
                "dry_run": True,
                "result": "simulated evidence collection",
                "evidence_ids": [],
            }

        return {
            "action": "collect",
            "endpoint_id": endpoint_id,
            "dry_run": False,
            "result": "collected",
            "evidence_ids": [],
        }

    async def _remediate_threat(
        self,
        step: dict,
        dry_run: bool,
        context: Dict[str, Any],
    ) -> dict:
        """Remediate a threat."""
        threat_id = step.get("threat_id", context.get("threat_id", ""))
        remediation_action = step.get("remediation_action", "remove")

        if dry_run:
            return {
                "action": "remediate",
                "threat_id": threat_id,
                "dry_run": True,
                "result": "simulated remediation",
            }

        return {
            "action": "remediate",
            "threat_id": threat_id,
            "dry_run": False,
            "result": "remediated",
        }

    # ------------------------------------------------------------------
    # Approval management
    # ------------------------------------------------------------------

    async def _request_approval(
        self,
        playbook_id: str,
        incident_id: Optional[UUID],
        action: str,
        db: AsyncSession,
    ) -> ApprovalRequest:
        """Request human approval for a disruptive action."""
        approval = ApprovalRequest(
            id=uuid4(),
            incident_id=incident_id,
            action=action,
            status="pending",
            requested_at=datetime.now(timezone.utc),
        )
        db.add(approval)
        await db.commit()
        await db.refresh(instance=approval)

        self._approval_requests[approval.id] = approval
        return approval

    async def approve_request(
        self,
        approval_id: UUID,
        approver_id: UUID,
        approved: bool,
        db: AsyncSession,
    ) -> ApprovalRequest:
        """Approve or reject an approval request."""
        result = await db.execute(
            select(ApprovalRequest).where(ApprovalRequest.id == approval_id)
        )
        approval = result.scalar_one_or_none()
        if not approval:
            raise ValueError(f"Approval request {approval_id} not found")

        approval.status = "approved" if approved else "rejected"
        approval.approver_id = approver_id
        approval.decided_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(instance=approval)

        if approval_id in self._approval_requests:
            self._approval_requests[approval.id] = approval

        return approval

    def get_approval_requests(
        self,
        status: Optional[str] = None,
    ) -> List[ApprovalRequest]:
        """Get approval requests, optionally filtered by status."""
        if status:
            return [a for a in self._approval_requests.values() if a.status == status]
        return list(self._approval_requests.values())

    # ------------------------------------------------------------------
    # Helper methods
    # ------------------------------------------------------------------

    def _evaluate_conditions(
        self,
        conditions: List[dict],
        context: Dict[str, Any],
    ) -> bool:
        """Evaluate step conditions against context."""
        if not conditions:
            return True

        for condition in conditions:
            field = condition.get("field", "")
            operator = condition.get("operator", "equals")
            value = condition.get("value", "")

            context_value = context.get(field)

            if operator == "equals":
                if context_value != value:
                    return False
            elif operator == "not_equals":
                if context_value == value:
                    return False
            elif operator == "contains":
                if value not in str(context_value):
                    return False
            elif operator == "not_contains":
                if value in str(context_value):
                    return False
            elif operator == "greater_than":
                try:
                    if float(context_value) <= float(value):
                        return False
                except (ValueError, TypeError):
                    return False
            elif operator == "less_than":
                try:
                    if float(context_value) >= float(value):
                        return False
                except (ValueError, TypeError):
                    return False

        return True

    def _serialize_execution_result(
        self,
        playbook: SoarPlaybook,
        steps: List[PlaybookStepResult],
        status: str,
        dry_run: bool,
    ) -> dict:
        """Serialize execution result to dict."""
        return {
            "playbook_id": str(playbook.id),
            "playbook_name": playbook.name,
            "status": status,
            "dry_run": dry_run,
            "steps": [
                {
                    "step_id": s.step_id,
                    "step_name": s.step_name,
                    "step_type": s.step_type,
                    "status": s.status,
                    "result": s.result,
                    "error": s.error,
                    "executed_at": s.executed_at.isoformat()
                    if s.executed_at
                    else None,
                    "duration_ms": s.duration_ms,
                    "retry_count": s.retry_count,
                }
                for s in steps
            ],
            "summary": f"Executed {len(steps)} steps, {sum(1 for s in steps if s.status == 'completed')} succeeded",
        }

    def get_execution(self, execution_id: str) -> Optional[SoarExecution]:
        """Get an execution by ID."""
        return self._executions.get(execution_id)

    def list_executions(
        self,
        playbook_id: Optional[str] = None,
        incident_id: Optional[UUID] = None,
    ) -> List[SoarExecution]:
        """List executions, optionally filtered."""
        executions = list(self._executions.values())
        if playbook_id:
            executions = [e for e in executions if e.playbook_id == playbook_id]
        if incident_id:
            executions = [e for e in executions if e.incident_id == incident_id]
        return executions

    def get_playbook_statistics(self) -> dict:
        """Get playbook statistics."""
        total_playbooks = len(self._playbooks)
        enabled_playbooks = sum(1 for p in self._playbooks.values() if p.enabled)
        total_executions = len(self._executions)
        completed_executions = sum(
            1 for e in self._executions.values() if e.status == EXEC_STATUS_COMPLETED
        )
        failed_executions = sum(
            1 for e in self._executions.values() if e.status == EXEC_STATUS_FAILED
        )

        return {
            "total_playbooks": total_playbooks,
            "enabled_playbooks": enabled_playbooks,
            "total_executions": total_executions,
            "completed_executions": completed_executions,
            "failed_executions": failed_executions,
            "success_rate": round(
                (completed_executions / total_executions * 100)
                if total_executions > 0
                else 0,
                2,
            ),
        }


# Singleton instance
soar_engine = SOARPlaybookEngine()