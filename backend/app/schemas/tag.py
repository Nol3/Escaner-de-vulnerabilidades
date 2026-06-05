from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, field_validator


class TagCreate(BaseModel):
    name: str
    color: str = "#6366f1"

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        v = v.strip().lower()
        if not v:
            raise ValueError("Tag name cannot be empty")
        return v

    @field_validator("color")
    @classmethod
    def valid_hex_color(cls, v: str) -> str:
        v = v.strip()
        if not (v.startswith("#") and len(v) in (4, 7)):
            raise ValueError("Color must be a hex color like #6366f1")
        return v


class AssetTagAdd(BaseModel):
    tag_id: int


class TagResponse(BaseModel):
    id: int
    name: str
    color: str
    created_at: datetime

    model_config = {"from_attributes": True}
