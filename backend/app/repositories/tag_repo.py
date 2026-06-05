from __future__ import annotations

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import Tag


class TagRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def get_all(self) -> list[Tag]:
        result = await self._db.execute(select(Tag).order_by(Tag.name))
        return list(result.scalars().all())

    async def get_by_id(self, tag_id: int) -> Tag | None:
        result = await self._db.execute(select(Tag).where(Tag.id == tag_id))
        return result.scalar_one_or_none()

    async def get_by_name(self, name: str) -> Tag | None:
        result = await self._db.execute(select(Tag).where(Tag.name == name))
        return result.scalar_one_or_none()

    async def create(self, name: str, color: str = "#6366f1") -> Tag:
        tag = Tag(name=name, color=color)
        self._db.add(tag)
        await self._db.commit()
        await self._db.refresh(tag)
        return tag

    async def delete(self, tag_id: int) -> bool:
        result = await self._db.execute(
            delete(Tag).where(Tag.id == tag_id).returning(Tag.id)
        )
        await self._db.commit()
        return result.scalar_one_or_none() is not None

    async def add_to_asset(self, asset_id: int, tag_id: int) -> None:
        await self._db.execute(
            text(
                "INSERT INTO asset_tags (asset_id, tag_id) VALUES (:a, :t) "
                "ON CONFLICT DO NOTHING"
            ),
            {"a": asset_id, "t": tag_id},
        )
        await self._db.commit()

    async def remove_from_asset(self, asset_id: int, tag_id: int) -> bool:
        result = await self._db.execute(
            text(
                "DELETE FROM asset_tags WHERE asset_id = :a AND tag_id = :t "
                "RETURNING asset_id"
            ),
            {"a": asset_id, "t": tag_id},
        )
        await self._db.commit()
        return result.scalar_one_or_none() is not None

    async def get_tags_by_assets(self, asset_ids: list[int]) -> dict[int, list[str]]:
        if not asset_ids:
            return {}
        rows = await self._db.execute(
            text(
                "SELECT at.asset_id, t.name FROM asset_tags at "
                "JOIN tags t ON t.id = at.tag_id "
                "WHERE at.asset_id = ANY(:ids)"
            ),
            {"ids": asset_ids},
        )
        result: dict[int, list[str]] = {aid: [] for aid in asset_ids}
        for asset_id, tag_name in rows.all():
            result[asset_id].append(tag_name)
        return result

    async def get_asset_ids_by_tags(self, tag_names: list[str]) -> set[int]:
        if not tag_names:
            return set()
        rows = await self._db.execute(
            text(
                "SELECT DISTINCT at.asset_id FROM asset_tags at "
                "JOIN tags t ON t.id = at.tag_id "
                "WHERE t.name = ANY(:names)"
            ),
            {"names": tag_names},
        )
        return {row[0] for row in rows.all()}
