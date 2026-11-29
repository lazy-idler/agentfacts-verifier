"""Unit tests for MIT NANDA AgentFacts validation."""

from datetime import datetime, timezone

from agentfacts_verifier.nanda import validate_agentfacts


def _valid_doc() -> dict:
    return {
        "id": "did:web:example.com:agent1",
        "agent_name": "urn:agent:example:assistant",
        "label": "Example Assistant",
        "description": "Grounded assistant for unit testing.",
        "version": "1.0.0",
        "provider": {
            "name": "Example Org",
            "url": "https://example.com",
            "did": "did:web:example.com",
        },
        "endpoints": {
            "static": ["https://example.com/agent.network.json"],
        },
        "capabilities": {
            "modalities": ["text", "json"],
            "authentication": {"methods": ["none", "byok"]},
        },
        "skills": [
            {
                "id": "qa",
                "description": "Answers questions.",
                "inputModes": ["text"],
                "outputModes": ["text"],
                "latencyBudgetMs": 500,
                "maxTokens": 1024,
            }
        ],
    }


def test_valid_agentfacts_passes_cleanly() -> None:
    findings = validate_agentfacts(_valid_doc())
    assert findings == []


def test_missing_required_fields_triggers_nanda001() -> None:
    doc = _valid_doc()
    del doc["version"]
    findings = validate_agentfacts(doc)
    assert any(f.rule_id == "NANDA001" for f in findings)


def test_insecure_http_non_loopback_triggers_nanda005() -> None:
    doc = _valid_doc()
    doc["endpoints"]["static"] = ["http://public.example.com/agent"]
    findings = validate_agentfacts(doc)
    assert any(f.rule_id == "NANDA005" for f in findings)


def test_loopback_http_allowed_for_local_dev() -> None:
    doc = _valid_doc()
    doc["endpoints"]["static"] = ["http://127.0.0.1:8080/agent"]
    findings = validate_agentfacts(doc)
    assert not any(f.rule_id == "NANDA005" for f in findings)


def test_expired_certification_flagged() -> None:
    doc = _valid_doc()
    doc["certification"] = {
        "level": "audited",
        "issuer": "Auditor",
        "issuanceDate": "2024-01-01T00:00:00Z",
        "expirationDate": "2025-01-01T00:00:00Z",
    }
    now = datetime(2026, 11, 29, tzinfo=timezone.utc)
    findings = validate_agentfacts(doc, now=now)
    assert any(f.rule_id == "NANDA015" for f in findings)


def test_invalid_telemetry_sampling_range_flagged() -> None:
    doc = _valid_doc()
    doc["telemetry"] = {"enabled": True, "sampling": 1.5}
    findings = validate_agentfacts(doc)
    assert any(f.rule_id == "NANDA013" for f in findings)
