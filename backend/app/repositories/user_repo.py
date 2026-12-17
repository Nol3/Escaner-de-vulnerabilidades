from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import User, UserRole


class UserRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def find_by_username(self, username: str) -> User | None:
        """Return an active user only."""
        result = await self._db.execute(
            select(User).where(User.username == username, User.is_active == True)  # noqa: E712
        )
        return result.scalar_one_or_none()

    async def find_by_username_any(self, username: str) -> User | None:
        """Return a user regardless of is_active (auth must distinguish disabled)."""
        result = await self._db.execute(
            select(User).where(User.username == username)
        )
        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: int) -> User | None:
        result = await self._db.execute(
            select(User).where(User.id == user_id)
        )
        return result.scalar_one_or_none()

    async def get_all(self) -> list[User]:
        result = await self._db.execute(select(User).order_by(User.id))
        return list(result.scalars().all())

    async def count(self) -> int:
        result = await self._db.execute(select(func.count()).select_from(User))
        return result.scalar_one()

    async def create(
        self, username: str, password_hash: str, role: UserRole = UserRole.OPERATOR
    ) -> User:
        user = User(username=username, password_hash=password_hash, role=role)
        self._db.add(user)
        await self._db.commit()
        await self._db.refresh(user)
        return user

    async def update_role(self, user_id: int, role: UserRole) -> User | None:
        user = await self.get_by_id(user_id)
        if user is None:
            return None
        user.role = role
        await self._db.commit()
        await self._db.refresh(user)
        return user

    async def deactivate(self, user_id: int) -> bool:
        user = await self.get_by_id(user_id)
        if user is None:
            return False
        user.is_active = False
        user.token_version += 1
        await self._db.commit()
        return True

    async def bump_token_version(self, username: str) -> bool:
        user = await self.find_by_username_any(username)
        if user is None:
            return False
        user.token_version += 1
        await self._db.commit()
        return True

    async def set_totp_secret(self, username: str, secret: str) -> bool:
        user = await self.find_by_username(username)
        if user is None:
            return False
        user.totp_secret = secret
        user.totp_enabled = False
        await self._db.commit()
        return True

    async def enable_totp(self, username: str) -> bool:
        user = await self.find_by_username(username)
        if user is None or not user.totp_secret:
            return False
        user.totp_enabled = True
        await self._db.commit()
        return True

    async def disable_totp(self, username: str) -> bool:
        user = await self.find_by_username(username)
        if user is None:
            return False
        user.totp_secret = None
        user.totp_enabled = False
        await self._db.commit()
        return True
