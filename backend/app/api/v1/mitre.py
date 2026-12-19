"""MITRE ATT&CK API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.mitre import MitreTechnique
from app.schemas.mitre import (
    MitreTechniqueCreate,
    MitreTechniqueListResponse,
    MitreTechniqueResponse,
    MitreTechniqueUpdate,
)

router = APIRouter(prefix="/mitre", tags=["mitre"])

crud = CRUDBase(MitreTechnique)

router = create_crud_router(
    prefix="/mitre",
    tags=["mitre"],
    model_name="MitreTechnique",
    crud=crud,
    create_schema=MitreTechniqueCreate,
    update_schema=MitreTechniqueUpdate,
    response_schema=MitreTechniqueResponse,
    list_response=MitreTechniqueListResponse,
    search_fields=["technique_id", "name", "tactic"],
)
