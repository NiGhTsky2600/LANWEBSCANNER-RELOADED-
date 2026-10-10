import pytest

from modules import net_tools


class TestParsePortsValid:
    def test_single_port(self):
        assert net_tools.parse_ports("80") == [80]

    def test_list_of_ports(self):
        assert net_tools.parse_ports("22,80,443") == [22, 80, 443]

    def test_range(self):
        assert net_tools.parse_ports("8000-8002") == [8000, 8001, 8002]

    def test_mixed_list_and_range(self):
        assert net_tools.parse_ports("80-82,443") == [80, 81, 82, 443]

    def test_whitespace_tolerated(self):
        assert net_tools.parse_ports("80, 443") == [80, 443]
        assert net_tools.parse_ports(" 8000 - 8002 ") == [8000, 8001, 8002]

    def test_duplicates_deduplicated(self):
        assert net_tools.parse_ports("80,80,80-81") == [80, 81]

    def test_first_and_last_valid_ports(self):
        assert net_tools.parse_ports("1") == [1]
        assert net_tools.parse_ports("65535") == [65535]

    def test_empty_returns_common_ports(self):
        assert net_tools.parse_ports("") == net_tools.COMMON_PORTS
        assert net_tools.parse_ports("   ") == net_tools.COMMON_PORTS


class TestParsePortsInvalid:
    def test_non_numeric_raises(self):
        with pytest.raises(ValueError) as exc:
            net_tools.parse_ports("80,abc")
        assert "abc" in str(exc.value)

    def test_bare_garbage_raises(self):
        with pytest.raises(ValueError):
            net_tools.parse_ports("abc")

    def test_zero_rejected(self):
        with pytest.raises(ValueError):
            net_tools.parse_ports("0")
        with pytest.raises(ValueError):
            net_tools.parse_ports("0-80")

    def test_over_max_rejected(self):
        with pytest.raises(ValueError):
            net_tools.parse_ports("65536")
        with pytest.raises(ValueError):
            net_tools.parse_ports("65535-65536")

    def test_negative_rejected(self):
        with pytest.raises(ValueError):
            net_tools.parse_ports("-1")
        with pytest.raises(ValueError):
            net_tools.parse_ports("-5--1")

    def test_reversed_range_rejected(self):
        with pytest.raises(ValueError):
            net_tools.parse_ports("8000-7999")

    def test_trailing_comma_tolerated(self):
        assert net_tools.parse_ports("80,") == [80]

    def test_error_message_mentions_offender(self):
        with pytest.raises(ValueError) as exc:
            net_tools.parse_ports("80,70000")
        assert "70000" in str(exc.value)