import ipaddress

import pytest

from noiselens import classify_visit, normalize_trusted_preview_cidrs


def test_whatsapp_user_agent_is_unverified_without_trusted_source_cidr():
    result = classify_visit({"User-Agent": "WhatsApp/2.24.5 i"}, source_ip="203.0.113.10")
    assert result["classification"] == "Claimed Preview Bot (Unverified)"
    assert result["confidence"] == 55
    assert "WhatsApp link preview" in result["indicators"]
    assert "No trusted source CIDRs are configured for this provider" in result["indicators"]


def test_facebook_external_hit_is_unverified_when_source_range_does_not_match():
    result = classify_visit(
        {"User-Agent": "facebookexternalhit/1.1"},
        source_ip="198.51.100.20",
        trusted_preview_cidrs={"facebook": (ipaddress.ip_network("192.0.2.0/24"),)},
    )
    assert result["classification"] == "Claimed Preview Bot (Unverified)"
    assert result["confidence"] == 50


def test_prefetch_header_without_browser_signature_is_unverified():
    result = classify_visit(
        {"User-Agent": "curl/8.5.0", "Purpose": "prefetch"},
        source_ip="203.0.113.10",
    )
    assert result["classification"] == "Claimed Preview Bot (Unverified)"
    assert result["confidence"] == 45


def test_whatsapp_preview_is_verified_only_when_source_matches_provider_cidr():
    result = classify_visit(
        {"User-Agent": "WhatsApp/2.24.5 i"},
        source_ip="192.0.2.17",
        trusted_preview_cidrs={"whatsapp": (ipaddress.ip_network("192.0.2.0/24"),)},
    )
    assert result["classification"] == "Preview Bot"
    assert result["confidence"] == 97
    assert "Source IP matched an operator-configured trusted CIDR for this provider" in result["indicators"]


def test_provider_claim_from_another_providers_range_remains_unverified():
    result = classify_visit(
        {"User-Agent": "WhatsApp/2.24.5 i"},
        source_ip="198.51.100.10",
        trusted_preview_cidrs={
            "whatsapp": (ipaddress.ip_network("192.0.2.0/24"),),
            "telegram": (ipaddress.ip_network("198.51.100.0/24"),),
        },
    )
    assert result["classification"] == "Claimed Preview Bot (Unverified)"
    assert "Source IP matched configured ranges for a different preview provider" in result["indicators"]


def test_known_security_scanner_is_scanner():
    result = classify_visit({"User-Agent": "Mozilla/5.0 Nmap Scripting Engine"})
    assert result["classification"] == "Scanner"
    assert result["confidence"] == 97
    assert any("Nmap" in item for item in result["indicators"])


def test_explicit_scanner_header_is_scanner():
    result = classify_visit(
        {"User-Agent": "CustomAgent/1.0", "X-Nuclei": "true"}
    )
    assert result["classification"] == "Scanner"
    assert result["confidence"] == 90


def test_browser_user_agent_and_headers_are_browser():
    result = classify_visit(
        {
            "User-Agent": "Mozilla/5.0 Chrome/123.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
        },
        method="GET",
    )
    assert result["classification"] == "Browser"
    assert result["confidence"] == 98
    assert len(result["indicators"]) >= 5


def test_unrecognized_command_line_client_is_unknown_not_scanner():
    result = classify_visit({"User-Agent": "curl/8.5.0", "Accept": "*/*"})
    assert result["classification"] == "Unknown"
    assert 0 <= result["confidence"] <= 100


def test_missing_headers_are_unknown():
    result = classify_visit({}, method="GET")
    assert result["classification"] == "Unknown"
    assert result["confidence"] == 10


def test_raw_header_values_are_not_returned_in_indicators_or_reason():
    secret_value = "private-user-value-123"
    result = classify_visit(
        {
            "User-Agent": f"CustomClient/{secret_value}",
            "X-Custom-Header": secret_value,
        }
    )
    rendered = result["reason"] + " " + " ".join(result["indicators"])
    assert secret_value not in rendered


def test_untrusted_header_control_characters_do_not_break_classifier():
    result = classify_visit(
        {
            "User-Agent": "Unknown\r\nInjected: header",
            "Accept": "text/html\nInjected: value",
        }
    )
    assert result["classification"] in {"Browser", "Unknown"}
    assert 0 <= result["confidence"] <= 100


def test_trusted_cidr_configuration_normalizes_ipv4_and_ipv6():
    configured = normalize_trusted_preview_cidrs({
        "whatsapp": "192.0.2.0/24, 2001:db8::/32",
        "telegram": ["198.51.100.7/32"],
    })
    assert len(configured["whatsapp"]) == 2
    assert str(configured["telegram"][0]) == "198.51.100.7/32"


def test_trusted_cidr_configuration_rejects_unknown_provider():
    with pytest.raises(ValueError, match="Unsupported preview bot provider"):
        normalize_trusted_preview_cidrs({"other": "192.0.2.0/24"})


def test_trusted_cidr_configuration_rejects_invalid_network():
    with pytest.raises(ValueError, match="Invalid trusted preview CIDR"):
        normalize_trusted_preview_cidrs({"whatsapp": "not-a-cidr"})


def test_trusted_cidr_configuration_rejects_default_route():
    with pytest.raises(ValueError, match="default route"):
        normalize_trusted_preview_cidrs({"whatsapp": "0.0.0.0/0"})
