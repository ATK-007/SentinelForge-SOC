"""AI-powered SOC Copilot API routes.

Implements optional AI-assisted investigation capabilities using NVIDIA API.
All AI-generated content is clearly distinguished from observed facts.
AI never executes commands or approves containment actions.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Any, Dict, List, Optional

from app.api.deps import get_db_session, get_current_user
from app.models.user import User
from app.services.ai_copilot import (
    ai_copilot,
    CopilotRequest,
    CopilotResponse,
    CopilotCapability,
)

router = AIRouter = APIRouter(prefix="/ai/copilot", tags=["ai-copilot"])


@router.post(
    "/query",
    response_model=dict,
    summary="Query the AI SOC copilot",
)
async def ai_copilot_query(
    capability: str,
    input_data: dict,
    context: Optional[dict] = None,
    db = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Query the AI SOC copilot for investigation assistance.

    All AI-generated content is clearly distinguished from observed facts.
    AI never executes commands or approves containment actions.
    """
    try:
        result = await ai_copilot.query_ai(
            capability=capability,
            input_data=input_data,
            context=context,
        )
        return {
            "request_id": result.request_id,
            "capability": result.capability,
            "status": result.status,
            "result": result.result,
            "evidence_references": result.evidence_references,
            "is_hypothesis": result.is_hypothesis,
            "ai_generated": result.ai_generated,
            "processing_time_ms": result.processing_time_ms,
            "explanation": result.explanation,
            "error": result.error,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.post(
    "/alert-summarization",
    response_model=dict,
    summary="AI alert summarization",
)
async def alert_summarization(
    alert_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Summarize a security alert using AI."""
    result = await ai_copilot.query_ai(
        capability="alert_summarization",
        input_data=alert_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "summary": result.result.get("summary", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/log-interpretation",
    response_model=dict,
    summary="AI security log interpretation",
)
async def log_interpretation(
    log_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Interpret security logs using AI."""
    result = await ai_copilot.query_ai(
        capability="log_interpretation",
        input_data=log_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "interpretation": result.result.get("interpretation", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/incident-timeline",
    response_model=dict,
    summary="AI incident timeline summarization",
)
async def incident_timeline(
    incident_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Summarize incident timeline using AI."""
    result = await ai_copilot.query_ai(
        capability="incident_timeline",
        input_data=incident_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "timeline_summary": result.result.get("timeline_summary", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/severity-recommendation",
    response_model=dict,
    summary="AI evidence-based severity recommendation",
)
async def severity_recommendation(
    evidence_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get AI-based severity recommendation."""
    result = await ai_copilot.query_ai(
        capability="severity_recommendation",
        input_data=evidence_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "recommendation": result.result.get("recommendation", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/mitre-mapping",
    response_model=dict,
    summary="AI MITRE ATT&CK mapping suggestions",
)
async def mitre_mapping(
    event_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get MITRE ATT&CK mapping suggestions from AI."""
    result = await ai_copilot.query_ai(
        capability="mitre_mapping",
        input_data=event_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "mapping": result.result.get("mapping", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/kql-generation",
    response_model=dict,
    summary="AI defensive KQL query generation",
)
async def kql_generation(
    query_request: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Generate defensive KQL queries using AI."""
    result = await ai_copilot.query_ai(
        capability="kql_generation",
        input_data=query_request,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "kql_query": result.result.get("kql_query", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/investigation-checklist",
    response_model=dict,
    summary="AI investigation checklist generation",
)
async def investigation_checklist(
    incident_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Generate investigation checklist using AI."""
    result = await ai_copilot.query_ai(
        capability="investigation_checklist",
        input_data=incident_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "checklist": result.result.get("checklist", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/false-positive-analysis",
    response_model=dict,
    summary="AI false-positive analysis assistance",
)
async def false_positive_analysis(
    alert_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get AI-assisted false positive analysis."""
    result = await ai_copilot.query_ai(
        capability="false_positive_analysis",
        input_data=alert_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "analysis": result.result.get("analysis", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/remediation-recommendation",
    response_model=dict,
    summary="AI remediation recommendations",
)
async def remediation_recommendation(
    incident_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get AI-assisted remediation recommendations."""
    result = await ai_copilot.query_ai(
        capability="remediation_recommendation",
        input_data=incident_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "recommendations": result.result.get("recommendations", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/incident-report",
    response_model=dict,
    summary="AI incident report drafting",
)
async def incident_report(
    incident_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Draft an incident report using AI."""
    result = await ai_copilot.query_ai(
        capability="incident_report",
        input_data=incident_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "report": result.result.get("report", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.post(
    "/threat-hunting",
    response_model=dict,
    summary="AI natural-language threat hunting assistance",
)
async def threat_hunting_assistance(
    query_data: dict,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get AI-assisted threat hunting assistance."""
    result = await ai_copilot.query_ai(
        capability="threat_hunting",
        input_data=query_data,
        context={"user_id": str(current_user.id)},
    )
    return {
        "request_id": result.request_id,
        "assistance": result.result.get("assistance", ""),
        "evidence_references": result.evidence_references,
        "is_hypothesis": result.is_hypothesis,
        "ai_generated": result.ai_generated,
        "explanation": result.explanation,
    }


@router.get(
    "/status",
    response_model=dict,
    summary="Get AI copilot status",
)
async def ai_copilot_status():
    """Get AI copilot status and configuration."""
    return {
        "enabled": ai_copilot.is_enabled(),
        "nvidia_api_configured": bool(
            getattr(settings, "NVIDIA_API_KEY", None)
        ),
        "rate_limit": {
            "max_requests_per_window": ai_copilot._max_requests_per_window,
            "window_seconds": ai_copilot._rate_limit_window,
            "current_count": ai_copilot._request_count,
        },
        "capabilities": [
            "alert_summarization",
            "log_interpretation",
            "incident_timeline",
            "severity_recommendation",
            "mitre_mapping",
            "kql_generation",
            "investigation_checklist",
            "false_positive_analysis",
            "remediation_recommendation",
            "incident_report",
            "threat_hunting",
        ],
        "safety_features": [
            "prompt_injection_protection",
            "sensitive_data_redaction",
            "structured_output_validation",
            "token_tracking",
            "rate_limits",
            "request_timeouts",
            "human_approval_required",
            "no_autonomous_actions",
        ],
    }