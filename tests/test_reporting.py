import datetime as dt
from pathlib import Path

import reporting


class TestSaveReport:
    def test_creates_file_with_header_and_lines(self, tmp_path, monkeypatch):
        monkeypatch.setattr(reporting, "REPORTS_DIR", str(tmp_path))
        path = reporting.save_report("test_tool", ["alpha", "beta", "123"])

        assert Path(path).exists()
        content = Path(path).read_text(encoding="utf-8")
        assert "test_tool report" in content
        assert "Generated:" in content
        assert "=" * 50 in content
        for line in ("alpha", "beta", "123"):
            assert f"{line}\n" in content

    def test_filename_has_timestamp(self, tmp_path, monkeypatch):
        monkeypatch.setattr(reporting, "REPORTS_DIR", str(tmp_path))
        path = reporting.save_report("lan_scan", ["row"])
        name = Path(path).name
        assert name.startswith("lan_scan_")
        assert name.endswith(".txt")
        stamp = name[len("lan_scan_"):-4]
        dt.datetime.strptime(stamp, "%Y%m%d-%H%M%S-%f")

    def test_collision_creates_unique_files(self, tmp_path, monkeypatch):
        class FrozenDateTime(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return dt.datetime(2026, 9, 18, 14, 30, 0, 123456)

        monkeypatch.setattr(reporting, "REPORTS_DIR", str(tmp_path))
        monkeypatch.setattr(reporting, "datetime", FrozenDateTime)

        p1 = reporting.save_report("collide", ["first"])
        p2 = reporting.save_report("collide", ["second"])

        assert p1 != p2
        assert Path(p1).name == "collide_20260918-143000-123456.txt"
        assert Path(p2).name == "collide_20260918-143000-123456_1.txt"
        assert Path(p1).exists()
        assert Path(p2).exists()
        assert "first" in Path(p1).read_text(encoding="utf-8")
        assert "second" in Path(p2).read_text(encoding="utf-8")

    def test_report_directory_is_created(self, tmp_path, monkeypatch):
        nested = tmp_path / "nested" / "sub"
        monkeypatch.setattr(reporting, "REPORTS_DIR", str(nested))
        path = reporting.save_report("tool", ["x"])
        assert nested.is_dir()
        assert Path(path).exists()

    def test_non_string_lines_are_stringified(self, tmp_path, monkeypatch):
        monkeypatch.setattr(reporting, "REPORTS_DIR", str(tmp_path))
        path = reporting.save_report("tool", [1, 2.5, None])
        content = Path(path).read_text(encoding="utf-8")
        assert "1\n" in content
        assert "2.5\n" in content
        assert "None\n" in content