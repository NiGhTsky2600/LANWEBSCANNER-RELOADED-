import json

import pytest
import requests

from modules import crt_lookup


class TestValidateDomain:
    def test_plain_domain_accepted(self):
        assert crt_lookup.validate_domain("example.com") == "example.com"

    def test_subdomain_accepted(self):
        assert (
            crt_lookup.validate_domain("dev.api.example.co.uk")
            == "dev.api.example.co.uk"
        )

    def test_normalized_to_lowercase(self):
        assert crt_lookup.validate_domain("Sub.Example.COM") == "sub.example.com"

    def test_whitespace_stripped(self):
        assert crt_lookup.validate_domain("  example.com  ") == "example.com"

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "http://example.com",
            "https://example.com/path",
            "example.com/path",
            "example.com?x=1",
            "user@example.com",
            "exa mple.com",
            "example",
            "-bad.example.com",
            "example..com",
            "exa_mple.com",
        ],
    )
    def test_malformed_or_unsafe_input_rejected(self, bad):
        with pytest.raises(ValueError):
            crt_lookup.validate_domain(bad)

    def test_error_message_is_descriptive(self):
        with pytest.raises(ValueError) as exc:
            crt_lookup.validate_domain("80,abc")
        assert "80,abc" in str(exc.value)
        with pytest.raises(ValueError) as exc:
            crt_lookup.validate_domain("http://example.com")
        assert "URL" in str(exc.value)


class _FakeResponse:
    def __init__(self, status_code, json_text=None, invalid_json=False):
        self.status_code = status_code
        self._json_text = json_text
        self._invalid_json = invalid_json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error")

    def json(self):
        if self._invalid_json:
            raise ValueError("Expecting value: line 1 column 1")
        return json.loads(self._json_text)


class TestGetSubdomains:
    def test_parses_dedupes_and_sorts(self, monkeypatch):
        payload = json.dumps(
            [
                {"name_value": "example.com\ndev.example.com\napi.example.com"},
                {"name_value": "dev.example.com"},
                {"name_value": "*.example.com"},
            ]
        )
        captured = {}

        def fake_get(url, params=None, timeout=None):
            captured["url"] = url
            captured["params"] = params
            return _FakeResponse(200, payload)

        monkeypatch.setattr(crt_lookup.requests, "get", fake_get)
        result = crt_lookup.get_subdomains("example.com")

        assert result == sorted(
            {"example.com", "dev.example.com", "api.example.com", "*.example.com"}
        )

    def test_uses_params_instead_of_string_interpolation(self, monkeypatch):
        captured = {}

        def fake_get(url, params=None, timeout=None):
            captured["url"] = url
            captured["params"] = params
            return _FakeResponse(200, "[]")

        monkeypatch.setattr(crt_lookup.requests, "get", fake_get)
        crt_lookup.get_subdomains("example.com")
        assert captured["url"] == "https://crt.sh/"
        assert captured["params"]["q"] == "example.com"
        assert captured["params"]["output"] == "json"

    def test_non_200_raises_http_error(self, monkeypatch):
        monkeypatch.setattr(
            crt_lookup.requests, "get", lambda *a, **k: _FakeResponse(500)
        )
        with pytest.raises(requests.HTTPError):
            crt_lookup.get_subdomains("example.com")

    def test_invalid_json_raises_clear_error(self, monkeypatch):
        monkeypatch.setattr(
            crt_lookup.requests,
            "get",
            lambda *a, **k: _FakeResponse(200, invalid_json=True),
        )
        with pytest.raises(RuntimeError) as exc:
            crt_lookup.get_subdomains("example.com")
        assert "not JSON" in str(exc.value)

    def test_invalid_domain_raises_before_request(self, monkeypatch):
        called = []

        def fake_get(*a, **k):
            called.append(True)
            return _FakeResponse(200, "[]")

        monkeypatch.setattr(crt_lookup.requests, "get", fake_get)
        with pytest.raises(ValueError):
            crt_lookup.get_subdomains("http://evil.example.com")
        assert called == []