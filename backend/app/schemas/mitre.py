"""MITRE ATT&CK schemas."""

from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class MitreTechniqueBase(BaseSchema):
    technique_id: str = Field(..., min_length=1, max_length=50)
    name: str = Field(..., min_length=1, max_length=255)
    tactic: Optional[str] = None
    technique_url: Optional[str] = None
    version: Optional[str] = None
    description: Optional[str] = None


class MitreTechniqueCreate(MitreTechniqueBase):
    pass


class MitreTechniqueUpdate(BaseSchema):
    technique_id: Optional[str] = Field(None, min_length=1, max_length=50)
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    tactic: Optional[str] = None
    technique_url: Optional[str] = None
    version: Optional[str] = None
    description: Optional[str] = None


class MitreTechniqueResponse(TimestampSchema):
    id: UUID
    technique_id: str
    name: str
    tactic: Optional[str] = None
    technique_url: Optional[str] = None
    version: Optional[str] = None
    description: Optional[str] = None

    model_config = {"from_attributes": True}


class MitreTechniqueListResponse(BaseSchema):
    items: List[MitreTechniqueResponse]
    total: int
