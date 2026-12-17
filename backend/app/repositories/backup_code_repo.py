from __future__ import annotations

import hashlib
import secrets
import string

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import TotpBackupCode

_ALPHABET = string.ascii_uppercase + string.digits


def _random_code(length: int = 10) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def _hash_code(code: str) -> str:
    normalized = code.strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class TotpBackupCodeRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def generate(self, user_id: int, count: int = 8) -> list[str]:
        """Replace previous codes. Returns plaintext codes once; stores hashes."""
        existing = await self._db.execute(
            select(TotpBackupCode).where(TotpBackupCode.user_id == user_id)
        )
        for row in existing.scalars().all():
            await self._db.delete(row)

        codes: list[str] = []
        for _ in range(count):
            code = _random_code()
            self._db.add(
                TotpBackupCode(user_id=user_id, code=_hash_code(code))
            )
            codes.append(code)

        await self._db.commit()
        return codes

    async def find_unused(self, user_id: int, code: str) -> TotpBackupCode | None:
        result = await self._db.execute(
            select(TotpBackupCode).where(
                TotpBackupCode.user_id == user_id,
                TotpBackupCode.code == _hash_code(code),
                TotpBackupCode.used == False,  # noqa: E712
            )
        )
        return result.scalar_one_or_none()

    async def mark_used(self, code_id: int) -> None:
        result = await self._db.execute(
            select(TotpBackupCode).where(TotpBackupCode.id == code_id)
        )
        record = result.scalar_one_or_none()
        if record:
            record.used = True
            await self._db.commit()
