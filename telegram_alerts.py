"""Minimal, best-effort Telegram delivery for TrapTrace notifications."""
from __future__ import annotations

from typing import Any

import requests

from mitre_mapping import FIRE_DRILL_INDICATOR, event_mitre_note, event_mitre_tags


def _plain(value: Any, limit: int = 240) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.replace("\x00", " ").split())
    return text[:limit]


def build_telegram_message(event: dict[str, Any]) -> str:
    """Build a plain-text alert; never include the bot token or full headers."""
    token_name = _plain(event.get("token_name") or "Unnamed token", 100)
    classification = _plain(event.get("noise_classification") or "Unknown", 40)
    reason = _plain(event.get("noise_reason") or "No classification reason", 500)
    timestamp = _plain(event.get("occurred_at") or "Unknown time", 40)
    ip_address = _plain(event.get("ip_address") or "not stored", 64)
    confidence = event.get("noise_confidence", 0)
    try:
        confidence = max(0, min(100, int(confidence)))
    except (TypeError, ValueError):
        confidence = 0

    indicators_raw = event.get("noise_indicators_json", "[]")
    tags = event_mitre_tags(event)
    tag_lines = [f"{item['id']} — {item['name']}" for item in tags]
    is_fire_drill = False
    try:
        import json

        indicators = json.loads(indicators_raw) if isinstance(indicators_raw, str) else []
        if isinstance(indicators, list):
            is_fire_drill = any(
                isinstance(item, str) and FIRE_DRILL_INDICATOR in item
                for item in indicators
            )
    except (TypeError, ValueError):
        pass

    source_label = "FIRE DRILL · SYNTHETIC EVENT" if is_fire_drill else "New canary event"
    note = event_mitre_note(event)
    if tag_lines:
        mitre_section = "\nATT&CK reference (contextual): " + ", ".join(tag_lines)
    elif note:
        mitre_section = "\nATT&CK context: " + note
    else:
        mitre_section = "\nATT&CK reference: no direct mapping inferred"

    return (
        f"TrapTrace | {source_label}\n"
        f"Token: {token_name}\n"
        f"Class: {classification} ({confidence}% rule confidence)\n"
        f"Time (UTC): {timestamp}\n"
        f"Source: {ip_address}\n"
        f"Reason: {reason}\n"
        f"Event: #{int(event.get('event_id') or 0)}"
        f"{mitre_section}\n"
        "ATT&CK tags are heuristic references, not proof of adversary behavior."
    )[:3900]


def deliver_telegram_message(
    bot_token: str,
    chat_id: str,
    message: str,
    timeout: tuple[float, float] = (2.0, 3.0),
) -> tuple[bool, str]:
    """Send a plain-text message; return sanitized status without leaking secrets."""
    if not bot_token or not chat_id:
        return False, "Telegram credentials are not configured."

    endpoint = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        response = requests.post(
            endpoint,
            json={"chat_id": chat_id, "text": message, "disable_web_page_preview": True},
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.Timeout:
        return False, "Telegram request timed out."
    except requests.RequestException:
        # Do not persist exception strings: they may contain the request URL/token.
        return False, "Telegram network request failed."

    if response.status_code != 200:
        return False, f"Telegram API returned HTTP {response.status_code}."
    try:
        result = response.json()
    except ValueError:
        return False, "Telegram API returned an invalid response."
    if not isinstance(result, dict) or result.get("ok") is not True:
        return False, "Telegram API did not confirm message delivery."
    return True, "Delivered."
