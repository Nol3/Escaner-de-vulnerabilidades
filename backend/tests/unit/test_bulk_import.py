from __future__ import annotations

from app.api.v1.endpoints.scans import _parse_csv_rows


class TestParseCsvRows:
    def test_valid_csv(self):
        content = "subnet,label\n10.0.0.1,web\n10.0.0.2,db\n"
        rows, err = _parse_csv_rows(content)
        assert err is None
        assert len(rows) == 2
        assert rows[0] == {"row": 2, "subnet": "10.0.0.1", "label": "web"}
        assert rows[1] == {"row": 3, "subnet": "10.0.0.2", "label": "db"}

    def test_missing_subnet_header_returns_error(self):
        content = "ip,label\n10.0.0.1,web\n"
        rows, err = _parse_csv_rows(content)
        assert err is not None
        assert "subnet" in err
        assert rows == []

    def test_no_label_column(self):
        content = "subnet\n10.0.0.1\n"
        rows, err = _parse_csv_rows(content)
        assert err is None
        assert rows[0]["label"] == ""

    def test_empty_rows_skipped(self):
        content = "subnet,label\n\n10.0.0.1,web\n  ,test\n"
        rows, err = _parse_csv_rows(content)
        assert err is None
        assert len(rows) == 1
        assert rows[0]["subnet"] == "10.0.0.1"

    def test_whitespace_stripped(self):
        content = "subnet,label\n  10.0.0.1  ,  web server  \n"
        rows, err = _parse_csv_rows(content)
        assert rows[0]["subnet"] == "10.0.0.1"
        assert rows[0]["label"] == "web server"

    def test_row_numbers_start_at_2(self):
        content = "subnet,label\n10.0.0.1,web\n10.0.0.2,db\n"
        rows, _ = _parse_csv_rows(content)
        assert rows[0]["row"] == 2
        assert rows[1]["row"] == 3

    def test_empty_content(self):
        rows, err = _parse_csv_rows("subnet,label\n")
        assert err is None
        assert rows == []

    def test_extra_columns_ignored(self):
        content = "subnet,label,notes,priority\n10.0.0.1,web,unused,high\n"
        rows, err = _parse_csv_rows(content)
        assert err is None
        assert len(rows) == 1
        assert rows[0]["subnet"] == "10.0.0.1"
