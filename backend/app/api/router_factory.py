"""API router factory for generating standard CRUD routers.

Each entity gets a router with:
- GET /{entity}      — list with pagination, filtering, sorting, search
- GET /{entity}/{id} — get by id
- POST /{entity}     — create
- PATCH /{entity}/{id} — update
- DELETE /{entity}/{id} — delete
"""

from typing import Any, Callable, List, Optional, Type
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.services.crud import CRUDBase, PaginationParams, SortParams
from app.schemas import (
    APIResponse, PaginationParams as PaginationParamsSchema,
    SortParams as SortParamsSchema,
)


def make_crud_router(
    *,
    prefix: str,
    tags: List[str],
    crud: CRUDBase,
    create_schema: Type,
    update_schema: Type,
    response_schema: Type,
    search_fields: Optional[List[str]] = None,
    filter_fields: Optional[List[str]] = None,
    allow_delete: bool = True,
) -> APIRouter:
    """Generate a standard CRUD router for an entity."""
    router = APIRouter(prefix=prefix, tags=tags)

    @router.get(
        "/",
        response_model=APIResponse,
        summary=f"List {prefix.strip('/').replace('_', ' ')}",
    )
    async def list_items(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=1000),
        sort_by: Optional[str] = Query(default=None),
        sort_order: str = Query(default="asc", pattern="^(asc|desc)$"),
        search: Optional[str] = Query(default=None),
        db: AsyncSession = Depends(get_db),
    ):
        pagination = PaginationParams(page=page, page_size=page_size)
        sorting = SortParams(sort_by=sort_by, sort_order=sort_order)

        items, total = await crud.get_multi(
            db,
            pagination=pagination,
            sorting=sorting,
            filters={},
            search=search,
            search_fields=search_fields,
        )

        pages = (total + page_size - 1) // page_size if page_size else 0
        return APIResponse(
            data=items,
            meta={
                "total": total,
                "page": page,
                "page_size": page_size,
                "pages": pages,
                "sort_by": sort_by,
                "sort_order": sort_order,
            },
        )

    @router.get(
        "/{item_id}",
        response_model=APIResponse,
        summary=f"Get {prefix.strip('/').replace('_', ' ')} by id",
    )
    async def get_item(item_id: UUID, db: AsyncSession = Depends(get_db)):
        item = await crud.get(db, item_id)
        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found",
            )
        return APIResponse(data=item)

    @router.post(
        "/",
        response_model=APIResponse,
        status_code=status.HTTP_201_CREATED,
        summary=f"Create {prefix.strip('/').replace('_', ' ')}",
    )
    async def create_item(obj_in: create_schema, db: AsyncSession = Depends(get_db)):
        item = await crud.create(db, obj_in)
        return APIResponse(data=item, meta={"created": True})

    @router.patch(
        "/{item_id}",
        response_model=APIResponse,
        summary=f"Update {prefix.strip('/').replace('_', ' ')}",
    )
    async def update_item(
        item_id: UUID, obj_in: update_schema, db: AsyncSession = Depends(get_db)
    ):
        item = await crud.get(db, item_id)
        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found",
            )
        item = await crud.update(db, item, obj_in)
        return APIResponse(data=item)

    if allow_delete:

        @router.delete(
            "/{item_id}",
            response_model=APIResponse,
            summary=f"Delete {prefix.strip('/').replace('_', ' ')}",
        )
        async def delete_item(item_id: UUID, db: AsyncSession = Depends(get_db)):
            item = await crud.delete(db, item_id)
            if not item:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Item not found",
                )
            return APIResponse(data=None, meta={"deleted": True})

    return router
