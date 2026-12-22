"""NoiseLens heuristic HTTP visit classifier with source-trust assessment.

User-Agent and HTTP headers are claims, not proof of client identity. Known
preview signatures are only classified as a trusted ``Preview Bot`` when the
request's socket peer address matches an operator-configured, provider-specific
CIDR allowlist. Otherwise they are retained as
``Claimed Preview Bot (Unverified)``.

All network-range handling uses Python's standard library. No online ASN or
reputation service is queried by this module.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import Any


PREVIEW_BOT_PROVIDER_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("whatsapp", "WhatsApp link preview", re.compile(r"\bwhatsapp\b", re.I)),
    ("telegram", "Telegram link preview", re.compile(r"\btelegrambot\b", re.I)),
    ("slack", "Slack link preview", re.compile(r"\bslackbot\b", re.I)),
    ("facebook", "Facebook link preview", re.compile(r"facebookexternalhit|\bfacebot\b", re.I)),
    ("x_twitter", "X/Twitter link preview", re.compile(r"twitterbot", re.I)),
    ("linkedin", "LinkedIn link preview", re.compile(r"linkedinbot", re.I)),
    ("discord", "Discord link preview", re.compile(r"discordbot", re.I)),
    ("skype", "Skype link preview", re.compile(r"skypeuripreview", re.I)),
    ("pinterest", "Pinterest link preview", re.compile(r"pinterestbot", re.I)),
)

# Compatibility constant for integrations that imported the earlier pair form.
PREVIEW_BOT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, pattern) for _provider, label, pattern in PREVIEW_BOT_PROVIDER_PATTERNS
)

SUPPORTED_PREVIEW_PROVIDERS = frozenset(
    provider for provider, _label, _pattern in PREVIEW_BOT_PROVIDER_PATTERNS
)

SCANNER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Nuclei scanner signature", re.compile(r"\bnuclei\b", re.I)),
    ("Nmap script scanner signature", re.compile(r"\bnmap\b", re.I)),
    ("ZGrab scanner signature", re.compile(r"\bzgrab(?:2)?\b", re.I)),
    ("Masscan scanner signature", re.compile(r"\bmasscan\b", re.I)),
    ("Nessus scanner signature", re.compile(r"\bnessus\b", re.I)),
    ("OpenVAS scanner signature", re.compile(r"\bopenvas\b|\bgvm\b", re.I)),
    ("Nikto scanner signature", re.compile(r"\bnikto\b", re.I)),
    ("SQLMap scanner signature", re.compile(r"\bsqlmap\b", re.I)),
    ("Burp Suite scanner signature", re.compile(r"\bburp(?:suite)?\b", re.I)),
    ("Acunetix scanner signature", re.compile(r"\bacunetix\b", re.I)),
    ("Qualys scanner signature", re.compile(r"\bqualys\b", re.I)),
    ("Censys scanner signature", re.compile(r"\bcensys\b", re.I)),
    ("Shodan scanner signature", re.compile(r"\bshodan\b", re.I)),
    ("Gobuster directory scanner signature", re.compile(r"\bgobuster\b", re.I)),
    ("Feroxbuster directory scanner signature", re.compile(r"\bferoxbuster\b", re.I)),
    ("DirBuster directory scanner signature", re.compile(r"\bdirbuster\b", re.I)),
    ("WPScan scanner signature", re.compile(r"\bwpscan\b", re.I)),
)

BROWSER_PATTERN = re.compile(
    r"(?:Mozilla/5\.0|Chrome/|Chromium/|Firefox/|Safari/|Edg/|OPR/|MSIE |Trident/)",
    re.I,
)


def normalize_trusted_preview_cidrs(
    raw: Mapping[str, Any] | None,
) -> dict[str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]]:
    """Validate and normalize provider-specific trusted CIDR configuration.

    Values may be comma-separated strings, a single CIDR, or a sequence of
    CIDR strings. Unknown providers and invalid networks are rejected at app
    startup instead of silently weakening source verification.
    """
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("Preview bot trusted CIDRs must be a provider-to-CIDR mapping.")

    normalized: dict[str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = {}
    for provider_value, values in raw.items():
        provider = str(provider_value).strip().lower()
        if provider not in SUPPORTED_PREVIEW_PROVIDERS:
            raise ValueError(f"Unsupported preview bot provider in CIDR configuration: {provider!r}.")
        if values is None or values == "":
            normalized[provider] = ()
            continue
        if isinstance(values, str):
            candidates: Sequence[Any] = tuple(part.strip() for part in values.split(",") if part.strip())
        elif isinstance(values, Sequence) and not isinstance(values, (bytes, bytearray)):
            candidates = values
        else:
            raise ValueError(f"CIDR values for provider {provider!r} must be a string or sequence.")

        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for candidate in candidates:
            try:
                network = ipaddress.ip_network(str(candidate).strip(), strict=False)
                if network.prefixlen == 0:
                    raise ValueError("a default route (/0) is not a safe provider allowlist")
                networks.append(network)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid trusted preview CIDR for provider {provider!r}: {candidate!r} ({exc})."
                ) from exc
        # Stable de-duplication keeps settings predictable.
        unique = {str(network): network for network in networks}
        normalized[provider] = tuple(unique[key] for key in sorted(unique))
    return normalized


def _header_map(headers: Mapping[str, Any] | None) -> dict[str, str]:
    normalized: dict[str, str] = {}
    if not headers:
        return normalized
    try:
        items = headers.items()
    except AttributeError:
        return normalized
    for key, value in items:
        name = str(key).strip().lower()
        if not name:
            continue
        # Do not retain arbitrary raw values in the analysis output.
        normalized[name] = str(value or "").replace("\r", " ").replace("\n", " ")[:1024]
    return normalized


def _source_matches_provider(
    source_ip: str | None,
    provider: str,
    trusted_cidrs: Mapping[str, Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]],
) -> tuple[bool, bool, bool]:
    """Return (source_ip_valid, provider_match, different_provider_match)."""
    if not source_ip:
        return False, False, False
    try:
        address = ipaddress.ip_address(str(source_ip).strip())
    except ValueError:
        return False, False, False

    provider_networks = trusted_cidrs.get(provider, ())
    provider_match = any(
        address.version == network.version and address in network
        for network in provider_networks
    )
    different_provider_match = False
    if not provider_match:
        for other_provider, networks in trusted_cidrs.items():
            if other_provider == provider:
                continue
            if any(address.version == network.version and address in network for network in networks):
                different_provider_match = True
                break
    return True, provider_match, different_provider_match


def _classify_claimed_preview(
    provider: str,
    label: str,
    source_ip: str | None,
    trusted_cidrs: Mapping[str, Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]],
) -> dict[str, Any]:
    indicators = [label, f"Preview provider claim: {provider}"]
    source_valid, provider_match, different_provider_match = _source_matches_provider(
        source_ip, provider, trusted_cidrs
    )

    if source_valid and provider_match:
        indicators.append("Source IP matched an operator-configured trusted CIDR for this provider")
        return {
            "classification": "Preview Bot",
            "reason": (
                f"The User-Agent claims {provider}; the socket peer address also matches "
                "an operator-configured trusted CIDR for that provider. This is a source-range "
                "corroboration, not cryptographic client authentication."
            ),
            "confidence": 97,
            "indicators": indicators,
        }

    if not source_valid:
        indicators.append("Source IP unavailable or invalid; provider source could not be checked")
        reason_detail = "the source IP was unavailable or invalid"
        confidence = 40
    elif different_provider_match:
        indicators.append("Source IP matched configured ranges for a different preview provider")
        reason_detail = "the source IP matched a configured range for a different provider"
        confidence = 45
    elif trusted_cidrs.get(provider):
        indicators.append("Source IP did not match this provider's configured trusted CIDRs")
        reason_detail = "the source IP did not match this provider's configured trusted CIDRs"
        confidence = 50
    else:
        indicators.append("No trusted source CIDRs are configured for this provider")
        reason_detail = "no trusted source CIDRs are configured for this provider"
        confidence = 55

    return {
        "classification": "Claimed Preview Bot (Unverified)",
        "reason": (
            f"The User-Agent claims to be a {provider} link-preview client, but {reason_detail}. "
            "Treat this as an unverified claim; the User-Agent can be spoofed."
        ),
        "confidence": confidence,
        "indicators": indicators,
    }


def classify_visit(
    headers: Mapping[str, Any] | None = None,
    method: str = "GET",
    *,
    source_ip: str | None = None,
    trusted_preview_cidrs: Mapping[
        str, Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]
    ] | None = None,
) -> dict[str, Any]:
    """Classify a request while distinguishing preview claims from trusted sources.

    ``source_ip`` must be the socket peer address supplied by the web server.
    Do not pass an untrusted X-Forwarded-For value. ``trusted_preview_cidrs``
    should contain provider-specific networks maintained by the operator.

    Confidence is a heuristic rule-strength score, not a probability.
    """
    normalized = _header_map(headers)
    user_agent = normalized.get("user-agent", "")[:512]
    method_upper = str(method or "GET").upper()[:10]
    indicators: list[str] = []
    trusted = trusted_preview_cidrs or {}

    for provider, label, pattern in PREVIEW_BOT_PROVIDER_PATTERNS:
        if pattern.search(user_agent):
            return _classify_claimed_preview(provider, label, source_ip, trusted)

    purpose_values = " ".join(
        normalized.get(key, "")
        for key in ("purpose", "sec-purpose", "x-purpose", "x-preview")
    ).lower()
    preview_header = any(term in purpose_values for term in ("preview", "prefetch"))
    if preview_header and not BROWSER_PATTERN.search(user_agent):
        indicators.append("Preview/prefetch HTTP header present")
        indicators.append("No provider identity or source-network verification is available")
        return {
            "classification": "Claimed Preview Bot (Unverified)",
            "reason": (
                "A preview or prefetch header is present without a recognizable browser signature, "
                "but no provider identity or trusted source range can be verified."
            ),
            "confidence": 45,
            "indicators": indicators,
        }

    scanner_header_names = ("x-scanner", "x-burp-scanner", "x-nuclei", "x-scan-id")
    for header_name in scanner_header_names:
        if normalized.get(header_name):
            indicators.append(f"Explicit {header_name} header present")

    for label, pattern in SCANNER_PATTERNS:
        if pattern.search(user_agent):
            indicators.append(label)
            return {
                "classification": "Scanner",
                "reason": f"The User-Agent contains a recognizable security-scanner signature ({label}).",
                "confidence": 97,
                "indicators": indicators,
            }

    if indicators:
        return {
            "classification": "Scanner",
            "reason": "The request contains an explicit scanner-identification header.",
            "confidence": 90,
            "indicators": indicators,
        }

    browser_match = bool(BROWSER_PATTERN.search(user_agent))
    if browser_match:
        indicators.append("Recognizable browser User-Agent family")

    accept = normalized.get("accept", "").lower()
    accept_language = normalized.get("accept-language", "")
    sec_fetch_mode = normalized.get("sec-fetch-mode", "").lower()
    sec_fetch_dest = normalized.get("sec-fetch-dest", "").lower()
    sec_fetch_site = normalized.get("sec-fetch-site", "").lower()
    sec_fetch_user = normalized.get("sec-fetch-user", "").lower()

    browser_header_score = 0
    if accept_language:
        browser_header_score += 1
        indicators.append("Accept-Language header present")
    if "text/html" in accept:
        browser_header_score += 1
        indicators.append("Accept header requests HTML")
    if sec_fetch_mode:
        browser_header_score += 1
        indicators.append("Sec-Fetch-Mode header present")
    if sec_fetch_dest in {"document", "iframe", "frame"}:
        browser_header_score += 1
        indicators.append("Sec-Fetch-Dest indicates a document context")
    if sec_fetch_site:
        browser_header_score += 1
        indicators.append("Sec-Fetch-Site header present")
    if sec_fetch_user == "?1":
        browser_header_score += 1
        indicators.append("Sec-Fetch-User indicates user activation")

    if browser_match:
        confidence = min(98, 68 + browser_header_score * 5)
        if method_upper == "GET":
            indicators.append("GET request method")
            confidence = min(98, confidence + 2)
        if browser_header_score >= 2:
            reason = "A browser-like User-Agent is supported by navigation and/or language headers."
        elif browser_header_score == 1:
            reason = "A browser-like User-Agent is supported by one additional browser request header."
        else:
            reason = "The User-Agent resembles a browser, but corroborating browser headers are limited."
        return {
            "classification": "Browser",
            "reason": reason,
            "confidence": confidence,
            "indicators": indicators,
        }

    if browser_header_score >= 3 and ("text/html" in accept or sec_fetch_mode == "navigate"):
        indicators.append("Multiple browser navigation headers present without a recognizable browser User-Agent")
        return {
            "classification": "Browser",
            "reason": "Several browser navigation headers are present, although the User-Agent is missing or unrecognized.",
            "confidence": 78,
            "indicators": indicators,
        }

    if user_agent:
        indicators.append("User-Agent present but not matched to a known browser, preview bot, or scanner")
    else:
        indicators.append("User-Agent missing")
    if method_upper not in {"GET", "HEAD"}:
        indicators.append(f"Uncommon tracking method: {method_upper}")

    reason = "The available request headers do not provide enough reliable signals for a more specific classification."
    return {
        "classification": "Unknown",
        "reason": reason,
        "confidence": 25 if user_agent else 10,
        "indicators": indicators,
    }
