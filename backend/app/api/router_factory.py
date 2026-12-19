"""Generic router factory for standard CRUD endpoints.

Generates:
- GET    /{prefix}        - list (paginated, filterable, sortable, searchable)
- GET    /{prefix}/{id}   - get one
- POST   /{prefix}        - create
- PATCH  /{prefix}/{id}   - update
- DELETE /{prefix}/{id}   - delete
"""

from typing import Callable, List, Optional, Type

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session
from app.crud.base import CRUDBase


def create_crud_router(
    *,
    prefix: str,
    tags: List[str],
    model_name: str,
    crud: CRUDBase,
    create_schema: Type[BaseModel],
    update_schema: Type[BaseModel],
    response_schema: Type[BaseModel],
    list_response: Type[BaseModel],
    search_fields: Optional[List[str]] = None,
    require_auth: bool = True,
    role_dependency: Optional[Callable] = None,
) -> APIRouter:
    router = APIRouter(prefix=prefix, tags=tags)

    dependencies = [Depends(role_dependency)] if role_dependency else []

    @router.get(
        "",
        response_model=list_response,
        summary=f"List {model_name}",
        dependencies=dependencies,
    )
    async def list_items(
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=100),
        sort_by: Optional[str] = Query(None),
        sort_order: str = Query("asc"),
        search: Optional[str] = Query(None),
        db: AsyncSession = Depends(get_db_session),
    ):
        items, total = await crud.get_multi(
            db,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_order=sort_order,
            search=search,
            search_fields=search_fields,
        )
        pages = (total + page_size - 1) // page_size if page_size else 0
        return list_response(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )

    @router.get(
        "/{item_id}",
        response_model=response_schema,
        summary=f"Get {model_name} by ID",
        dependencies=dependencies,
    )
    async def get_item(item_id: str, db: AsyncSession = Depends(get_db_session)):
        from uuid import UUID

        try:
            uid = UUID(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid ID format")
        item = await crud.get(db, id=uid)
        if not item:
            raise HTTPException(status_code=404, detail=f"{model_name} not found")
        return item

    @router.post(
        "",
        response_model=response_schema,
        status_code=status.HTTP_201_CREATED,
        summary=f"Create {model_name}",
        dependencies=dependencies,
    )
    async def create_item(
        obj_in: create_schema, db: AsyncSession = Depends(get_db_session)
    ):
        return await crud.create(db, obj_in=obj_in)

    @router.patch(
        "/{item_id}",
        response_model=response_schema,
        summary=f"Update {model_name}",
        dependencies=dependencies,
    )
    async def update_item(
        item_id: str,
        obj_in: update_schema,
        db: AsyncSession = Depends(get_db_session),
    ):
        from uuid import UUID

        try:
            uid = UUID(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid ID format")
        item = await crud.get(db, id=uid)
        if not item:
            raise HTTPException(status_code=404, detail=f"{model_name} not found")
        return await crud.update(db, db_obj=item, obj_in=obj_in)

    @router.delete(
        "/{item_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary=f"Delete {model_name}",
        dependencies=dependencies,
    )
    async def delete_item(item_id: str, db: AsyncSession = Depends(get_db_session)):
        from uuid import UUID

        try:
            uid = UUID(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid ID format")
        item = await crud.delete(db, id=uid)
        if not item:
            raise HTTPException(status_code=404, detail=f"{model_name} not found")
        return None

    return router
