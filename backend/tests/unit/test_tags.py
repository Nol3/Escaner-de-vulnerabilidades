from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.tag import TagCreate


class TestTagCreate:
    def test_valid_tag(self):
        t = TagCreate(name="production", color="#ff0000")
        assert t.name == "production"
        assert t.color == "#ff0000"

    def test_name_lowercased_and_stripped(self):
        t = TagCreate(name="  PROD  ")
        assert t.name == "prod"

    def test_empty_name_raises(self):
        with pytest.raises(ValidationError):
            TagCreate(name="   ")

    def test_default_color(self):
        t = TagCreate(name="staging")
        assert t.color == "#6366f1"

    def test_short_hex_color_valid(self):
        t = TagCreate(name="dev", color="#abc")
        assert t.color == "#abc"

    def test_invalid_color_no_hash(self):
        with pytest.raises(ValidationError):
            TagCreate(name="dev", color="ff0000")

    def test_invalid_color_wrong_length(self):
        with pytest.raises(ValidationError):
            TagCreate(name="dev", color="#ff000")


class TestAssetResponseTags:
    def test_tags_default_empty(self):
        from app.schemas.scan import AssetResponse
        from datetime import datetime, timezone

        r = AssetResponse(
            id=1, subnet="10.0.0.1", label="test",
            created_at=datetime.now(timezone.utc),
        )
        assert r.tags == []

    def test_tags_populated(self):
        from app.schemas.scan import AssetResponse
        from datetime import datetime, timezone

        r = AssetResponse(
            id=1, subnet="10.0.0.1", label="test",
            created_at=datetime.now(timezone.utc),
            tags=["prod", "pci"],
        )
        assert "prod" in r.tags
        assert "pci" in r.tags
