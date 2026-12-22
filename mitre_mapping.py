"""Contextual MITRE ATT&CK references for observable TrapTrace events.

These are investigative references, not proof of adversary activity. In
particular, ordinary browser traffic is not itself evidence of command and
control. T1083 is deliberately not assigned to document-open events because it
means File and Directory Discovery, which this product does not observe.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

DOCX_BEACON_INDICATOR = "TrapTrace DOCX remote-image beacon"
FIRE_DRILL_INDICATOR = "TrapTrace Fire Drill synthetic event"


def derive_mitre_tags(
    classification: str,
    indicators: Iterable[Any] | None = None,
) -> list[dict[str, str]]:
    """Return conservative, clearly contextual ATT&CK references."""
    normalized = [str(item) for item in (indicators or []) if isinstance(item, str)]

    if any(FIRE_DRILL_INDICATOR in item for item in normalized):
        return []

    if any(DOCX_BEACON_INDICATOR in item for item in normalized):
        return [
            {
                "id": "T1071.001",
                "name": "Web Protocols",
                "context": (
                    "An HTTP(S) remote-image fetch was observed. This is a protocol-level "
                    "reference only, not evidence of command-and-control activity."
                ),
            }
        ]

    if classification == "Scanner":
        return [
            {
                "id": "T1595",
                "name": "Active Scanning",
                "context": "NoiseLens matched a scanner signature; verify the source and context.",
            }
        ]

    # Ordinary browser traffic is not an adversary technique. Keep its
    # explanatory context separately via event_mitre_note(), but return no tag.
    if classification == "Browser":
        return []

    return []


def _event_indicators(event: dict[str, Any]) -> list[str]:
    indicators = event.get("noise_indicators")
    if indicators is None:
        import json

        raw = event.get("noise_indicators_json", "[]")
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else []
        except (TypeError, ValueError):
            parsed = []
        indicators = parsed if isinstance(parsed, list) else []
    return [item for item in indicators if isinstance(item, str)]


def event_mitre_tags(event: dict[str, Any]) -> list[dict[str, str]]:
    indicators = _event_indicators(event)
    return derive_mitre_tags(str(event.get("noise_classification") or "Unknown"), indicators)


def event_mitre_note(event: dict[str, Any]) -> str:
    """Return explanatory text when useful without inventing an ATT&CK tag."""
    indicators = _event_indicators(event)
    if any(FIRE_DRILL_INDICATOR in item for item in indicators):
        return "Synthetic Fire Drill event; no adversary technique is inferred."
    classification = str(event.get("noise_classification") or "Unknown")
    if classification == "Claimed Preview Bot (Unverified)":
        return (
            "The request claims preview-crawler behavior, but its source was not "
            "corroborated against a provider-specific trusted CIDR. No MITRE ATT&CK "
            "technique is inferred from this claim alone."
        )
    if classification == "Browser":
        return (
            "Ordinary HTTP(S) browser traffic observed. No MITRE ATT&CK technique "
            "is assigned; normal web browsing alone is not evidence of command-and-control."
        )
    return ""


