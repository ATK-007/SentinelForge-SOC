"""SOAR playbook API routes.

Implements:
- Security Orchestration, Automation and Response (SOAR) playbook management
- Playbook execution with triggers, steps, conditions, retries, timeouts
- Approval requests for disruptive actions (endpoint isolation, account disabling, firewall blocking)
- Execution history and failure handling
- Dry-run mode and simulated response actions
- Human approval required for disruptive actions
- Post-action verification and rollback support
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from uuid import UUID

from app.api.deps import get_db_session, get_current_user, require_role
from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.soar import SoarPlaybook, SoarExecution, ApprovalRequest
from app.schemas.soar import (
    SoarPlaybookCreate,
    SoarPlaybookListResponse,
    SoarPlaybookResponse,
    SoarPlaybookUpdate,
    SoarExecutionCreate,
    SoarExecutionListResponse,
    SoarExecutionResponse,
    ApprovalRequestCreate,
    ApprovalRequestListResponse,
    ApprovalRequestResponse,
    ApprovalDecision,
)
from app.services.soar import soar_engine

router = APIRouter(prefix="/soar", tags=["soar"])

# ============================================================================
# Playbook CRUD routes
# ============================================================================

crud = CRUDBase(SoarPlaybook)


@router.post(
    "/playbooks",
    response_model=SoarPlaybookResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a SOAR playbook",
)
async def create_playbook(
    obj_in: SoarPlaybookCreate,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Create a new SOAR playbook."""
    return await crud.create(db, obj_in=obj_in)


@router.get(
    "/playbooks",
    response_model=SoarPlaybookListResponse,
    summary="List SOAR playbooks",
)
async def list_playbooks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort_by: Optional[str] = Query(None),
    sort_order: str = Query("asc"),
    search: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """List SOAR playbooks with pagination and filtering."""
    items, total = await crud.get_multi(
        db,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_order=sort_order,
        search=search,
        search_fields=["name", "description"],
    )
    pages = (total + page_size - 1) // page_size if page_size else 0
    return SoarPlaybookListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/playbooks/{item_id}",
    response_model=SoarPlaybookResponse,
    summary="Get SOAR playbook by ID",
)
async def get_playbook(
    item_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Get a SOAR playbook by ID."""
    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return item


@router.patch(
    "/playbooks/{item_id}",
    response_model=SoarPlaybookResponse,
    summary="Update SOAR playbook",
)
async def update_playbook(
    item_id: str,
    obj_in: SoarPlaybookUpdate,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Update a SOAR playbook."""
    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return await crud.update(db, db_obj=item, obj_in=obj_in)


@router.delete(
    "/playbooks/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete SOAR playbook",
)
async def delete_playbook(
    item_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Delete a SOAR playbook."""
    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.delete(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return None


# ============================================================================
# Playbook execution routes
# ============================================================================

@router.post(
    "/playbooks/{playbook_id}/execute",
    response_model=SoarExecutionResponse,
    summary="Execute a SOAR playbook",
)
async def execute_playbook(
    playbook_id: str,
    incident_id: Optional[UUID] = Query(None),
    dry_run: bool = Query(False),
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Execute a SOAR playbook.

    Args:
        playbook_id: ID of the playbook to execute
        incident_id: Optional incident ID to associate with execution
        dry_run: If True, simulate execution without taking actions
    """
    try:
        uid = UUID(playbook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid playbook ID format")

    try:
        execution = await soar_engine.execute_playbook(
            playbook_id=uid,
            db=db,
            incident_id=incident_id,
            dry_run=dry_run,
        )
        return execution
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get(
    "/playbooks/{playbook_id}/executions",
    response_model=SoarExecutionListResponse,
    summary="List playbook executions",
)
async def list_playbook_executions(
    playbook_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """List executions for a specific playbook."""
    try:
        uid = UUID(playbook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid playbook ID format")

    result = await db.execute(
        select(SoarExecution).where(SoarExecution.playbook_id == uid)
    )
    executions = result.scalars().all()

    # Apply pagination
    total = len(executions)
    start = (page - 1) * page_size
    end = start + page_size
    paginated = executions[start:end]
    pages = (total + page_size - 1) // page_size if page_size else 0

    return SoarExecutionListResponse(
        items=paginated,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/executions/{execution_id}",
    response_model=SoarExecutionResponse,
    summary="Get playbook execution by ID",
)
async def get_playbook_execution(
    execution_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Get a playbook execution by ID."""
    try:
        uid = UUID(execution_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid execution ID format")

    result = await db.execute(
        select(SoarExecution).where(SoarExecution.id == uid)
    )
    execution = result.scalar_one_or_none()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    return execution


# ============================================================================
# Approval request routes
# ============================================================================

@router.post(
    "/approvals",
    response_model=ApprovalRequestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an approval request for a disruptive action",
)
async def create_approval_request(
    obj_in: ApprovalRequestCreate,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Create an approval request for a disruptive SOAR action."""
    try:
        approval = await soar_engine._request_approval(
            playbook_id=obj_in.playbook_id,
            incident_id=obj_in.incident_id,
            action=obj_in.action,
            db=db,
        )
        return approval
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get(
    "/approvals",
    response_model=ApprovalRequestListResponse,
    summary="List approval requests",
)
async def list_approval_requests(
    status: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """List approval requests, optionally filtered by status."""
    approvals = soar_engine.get_approval_requests(status=status)
    return ApprovalRequestListResponse(
        items=approvals,
        total=len(approvals),
    )


@router.get(
    "/approvals/{approval_id}",
    response_model=ApprovalRequestResponse,
    summary="Get approval request by ID",
)
async def get_approval_request(
    approval_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Get an approval request by ID."""
    try:
        uid = UUID(approval_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid approval ID format")

    result = await db.execute(
        select(ApprovalRequest).where(ApprovalRequest.id == uid)
    )
    approval = result.scalar_one_or_none()
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    return approval


@router.post(
    "/approvals/{approval_id}/decide",
    response_model=ApprovalRequestResponse,
    summary="Approve or reject an approval request",
)
async def decide_approval(
    approval_id: str,
    decision: ApprovalDecision,
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Approve or reject an approval request."""
    try:
        uid = UUID(approval_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid approval ID format")

    try:
        approval = await soar_engine.approve_request(
            approval_id=uid,
            approver_id=current_user.id,
            approved=decision.approved,
            db=db,
        )
        return approval
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


# ============================================================================
# Playbook statistics
# ============================================================================

@router.get(
    "/statistics",
    response_model=dict,
    summary="Get SOAR playbook statistics",
)
async def get_soar_statistics(
    db: AsyncSession = Depends(get_db_session),
    current_user=Depends(get_current_user),
):
    """Get SOAR playbook statistics."""
    return soar_engine.get_playbook_statistics()