"""Generic CRUD utilities for SentinelForge API endpoints.

Provides reusable create / read / update / delete operations with
pagination, filtering, sorting and search support for SQLAlchemy models.
"""

from typing import Any, Generic, List, Optional, Type, TypeVar
from uuid import UUID

from sqlalchemy import select, func, or_, and_, asc, desc
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase

from app.schemas import PaginationParams, SortParams

ModelType = TypeVar("ModelType", bound=DeclarativeBase)
CreateSchemaType = TypeVar("CreateSchemaType")
UpdateSchemaType = TypeVar("UpdateSchemaType")


class CRUDBase(Generic[ModelType, CreateSchemaType, UpdateSchemaType]):
    """Generic CRUD operations for a SQLAlchemy model."""

    def __init__(self, model: Type[ModelType]):
        self.model = model

    async def get(self, db: AsyncSession, id: UUID) -> Optional[ModelType]:
        result = await db.execute(select(self.model).where(self.model.id == id))
        return result.scalar_one_or_none()

    async def get_multi(
        self,
        db: AsyncSession,
        *,
        pagination: PaginationParams,
        sorting: SortParams,
        filters: Optional[dict[str, Any]] = None,
        search: Optional[str] = None,
        search_fields: Optional[List[str]] = None,
    ) -> tuple[List[ModelType], int]:
        """Return (items, total_count) with pagination, filtering, sorting, search."""
        query = select(self.model)

        # Filters (exact match on listed fields)
        if filters:
            conditions = []
            for field, value in filters.items():
                if value is not None:
                    column = getattr(self.model, field, None)
                    if column is not None:
                        conditions.append(column == value)
            if conditions:
                query = query.where(and_(*conditions))

        # Search (ILIKE across specified text fields)
        if search and search_fields:
            search_conditions = []
            for field in search_fields:
                column = getattr(self.model, field, None)
                if column is not None:
                    search_conditions.append(column.ilike(f"%{search}%"))
            if search_conditions:
                query = query.where(or_(*search_conditions))

        # Count total before pagination
        count_query = select(func.count()).select_from(query.subquery())
        total_result = await db.execute(count_query)
        total = total_result.scalar_one()

        # Sorting
        if sorting.sort_by:
            column = getattr(self.model, sorting.sort_by, None)
            if column is not None:
                query = query.order_by(
                    asc(column) if sorting.sort_order == "asc" else desc(column)
                )
        else:
            # Default sort by created_at desc if available
            created_col = getattr(self.model, "created_at", None)
            if created_col is not None:
                query = query.order_by(desc(created_col))

        # Pagination
        offset = (pagination.page - 1) * pagination.page_size
        query = query.offset(offset).limit(pagination.page_size)

        result = await db.execute(query)
        items = result.scalars().all()
        return items, total

    async def create(self, db: AsyncSession, obj_in: CreateSchemaType) -> ModelType:
        obj_data = obj_in.model_dump(exclude_unset=True)
        db_obj = self.model(**obj_data)
        db.add(db_obj)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj

    async def update(
        self, db: AsyncSession, db_obj: ModelType, obj_in: UpdateSchemaType
    ) -> ModelType:
        update_data = obj_in.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(db_obj, field, value)
        await db.commit()
        await db.refresh(db_obj)
        return db_obj

    async def delete(self, db: AsyncSession, id: UUID) -> Optional[ModelType]:
        result = await db.execute(select(self.model).where(self.model.id == id))
        db_obj = result.scalar_one_or_none()
        if db_obj:
            await db.delete(db_obj)
            await db.commit()
        return db_obj
