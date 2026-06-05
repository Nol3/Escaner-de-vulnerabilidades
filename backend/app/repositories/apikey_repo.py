from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import ApiKey


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def generate_api_key() -> tuple[str, str]:
    raw = f"vsk_{secrets.token_urlsafe(32)}"
    return raw, _hash_key(raw)


class ApiKeyRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def find_by_raw(self, raw_key: str) -> ApiKey | None:
        key_hash = _hash_key(raw_key)
        result = await self._db.execute(
            select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.is_active == True)  # noqa: E712
        )
        key = result.scalar_one_or_none()
        if key:
            if not key.is_valid:
                return None
            key.last_used_at = datetime.now(timezone.utc)
            await self._db.commit()
        return key

    async def get_by_username(self, username: str) -> list[ApiKey]:
        result = await self._db.execute(
            select(ApiKey)
            .where(ApiKey.username == username)
            .order_by(ApiKey.id.desc())
        )
        return list(result.scalars().all())

    async def get_by_id(self, key_id: int) -> ApiKey | None:
        result = await self._db.execute(select(ApiKey).where(ApiKey.id == key_id))
        return result.scalar_one_or_none()

    async def create(
        self,
        username: str,
        name: str,
        expires_at: "datetime | None" = None,
    ) -> tuple[ApiKey, str]:
        raw_key, key_hash = generate_api_key()
        key = ApiKey(username=username, name=name, key_hash=key_hash, expires_at=expires_at)
        self._db.add(key)
        await self._db.commit()
        await self._db.refresh(key)
        return key, raw_key

    async def revoke(self, key_id: int, username: str) -> bool:
        key = await self.get_by_id(key_id)
        if not key or key.username != username:
            return False
        key.is_active = False
        await self._db.commit()
        return True
