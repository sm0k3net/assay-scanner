"""Target parsing / expansion tests."""
from __future__ import annotations

from app.core.targets import build_urls, parse_many, parse_target


def test_domain_ip_url():
    assert parse_target("example.com").kind == "domain"
    assert parse_target("EXAMPLE.com.").host == "example.com"
    assert parse_target("10.1.2.3").kind == "ip"
    assert parse_target("https://app.example.com:8443/login").scheme == "https"
    assert parse_target("https://app.example.com:8443/login").port == 8443
    assert not parse_target("not a target").valid


def test_cidr_expansion_capped():
    parsed = parse_target("10.0.0.0/29")
    assert parsed.valid and parsed.hosts == [f"10.0.0.{i}" for i in range(1, 7)]
    huge = parse_target("10.0.0.0/8", max_hosts=64)
    assert not huge.valid and "too large" in (huge.error or "")


def test_ip_range_forms():
    parsed = parse_target("192.168.1.10-12")
    assert parsed.valid and parsed.kind == "range"
    assert parsed.hosts == ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
    parsed = parse_target("10.0.0.1-10.0.0.3")
    assert parsed.valid and parsed.hosts == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_bulk_dedupe_and_comments():
    items = parse_many(["example.com\n# comment\n10.0.0.1,example.com", "10.0.0.0/30"])
    values = [i.value for i in items]
    assert values.count("example.com") == 1
    assert "10.0.0.1" in values and "10.0.0.0/30" in values


def test_blocked_metadata_address():
    assert not parse_target("169.254.169.254").valid
    assert not parse_target("0.0.0.0").valid


def test_build_urls_from_services():
    urls = build_urls("app.example.com", [
        {"port": 80, "service": "http"}, {"port": 443, "service": "https"},
        {"port": 22, "service": "ssh"},
    ])
    assert urls == ["http://app.example.com:80/", "https://app.example.com:443/"]
