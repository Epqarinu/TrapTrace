from mitre_mapping import (
    DOCX_BEACON_INDICATOR,
    FIRE_DRILL_INDICATOR,
    derive_mitre_tags,
    event_mitre_note,
    event_mitre_tags,
)


def test_scanner_events_receive_contextual_t1595_reference():
    tags = derive_mitre_tags("Scanner", ["Nuclei signature matched"])
    assert [tag["id"] for tag in tags] == ["T1595"]
    assert "verify" in tags[0]["context"].lower()


def test_browser_events_receive_no_attack_tag_but_keep_plain_language_context():
    event = {
        "noise_classification": "Browser",
        "noise_indicators": ["Accept header", "Sec-Fetch-Mode"],
    }
    assert derive_mitre_tags("Browser", event["noise_indicators"]) == []
    assert event_mitre_tags(event) == []
    note = event_mitre_note(event).lower()
    assert "no mitre att&ck technique is assigned" in note
    assert "not evidence" in note
    assert "command-and-control" in note


def test_docx_beacon_is_web_protocol_not_file_discovery():
    tags = derive_mitre_tags("Unknown", [DOCX_BEACON_INDICATOR])
    assert [tag["id"] for tag in tags] == ["T1071.001"]
    assert all(tag["id"] != "T1083" for tag in tags)


def test_fire_drill_has_no_adversary_technique_mapping():
    assert derive_mitre_tags("Browser", [FIRE_DRILL_INDICATOR]) == []


def test_event_mitre_tags_can_parse_database_indicator_json():
    event = {
        "noise_classification": "Scanner",
        "noise_indicators_json": '["masscan signature"]',
    }
    assert event_mitre_tags(event)[0]["id"] == "T1595"


def test_browser_telegram_message_keeps_note_without_mitre_technique_tag():
    from telegram_alerts import build_telegram_message

    message = build_telegram_message({
        "event_id": 11,
        "token_name": "Browser observation",
        "noise_classification": "Browser",
        "noise_reason": "Normal browser indicators matched.",
        "noise_confidence": 80,
        "noise_indicators_json": '["Accept header", "Sec-Fetch-Mode"]',
        "occurred_at": "2026-12-22T00:00:00Z",
        "ip_address": "192.0.2.0",
    })
    assert "T1071.001" not in message
    assert "No MITRE ATT&CK technique is assigned" in message
    assert "not evidence of command-and-control" in message


def test_unverified_preview_claim_has_no_attack_tag_and_explains_trust_gap():
    event = {
        "noise_classification": "Claimed Preview Bot (Unverified)",
        "noise_indicators": ["WhatsApp link preview", "No trusted source CIDRs are configured"],
    }
    assert event_mitre_tags(event) == []
    note = event_mitre_note(event).lower()
    assert "not corroborated" in note
    assert "no mitre att&ck technique" in note
