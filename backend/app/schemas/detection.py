"""Detection rule schemas."""

from typing import Any, List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class DetectionRuleBase(BaseSchema):
    rule_id: str = Field(..., min_length=1, max_length=100)
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    rule_type: str = Field("native", min_length=1, max_length=20)
    content: str
    severity: str = Field(..., min_length=1, max_length=20)
    enabled: bool = True
    version: int = Field(1, ge=1)
    required_telemetry: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    investigation_guidance: Optional[str] = None
    false_positive_considerations: Optional[str] = None
    config: Optional[dict[str, Any]] = None


class DetectionRuleCreate(DetectionRuleBase):
    pass


class DetectionRuleUpdate(BaseSchema):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    rule_type: Optional[str] = Field(None, min_length=1, max_length=20)
    content: Optional[str] = None
    severity: Optional[str] = Field(None, min_length=1, max_length=20)
    enabled: Optional[bool] = None
    version: Optional[int] = Field(None, ge=1)
    required_telemetry: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    investigation_guidance: Optional[str] = None
    false_positive_considerations: Optional[str] = None
    config: Optional[dict[str, Any]] = None


class DetectionRuleResponse(TimestampSchema):
    id: UUID
    rule_id: str
    name: str
    description: Optional[str] = None
    rule_type: str
    content: str
    severity: str
    enabled: bool
    version: int
    required_telemetry: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    investigation_guidance: Optional[str] = None
    false_positive_considerations: Optional[str] = None
    config: Optional[dict[str, Any]] = None

    model_config = {"from_attributes": True}


class DetectionRuleListResponse(BaseSchema):
    items: List[DetectionRuleResponse]
    total: int
