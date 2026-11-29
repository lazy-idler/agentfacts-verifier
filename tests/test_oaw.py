"""Unit tests for Open Agentic Web MVP Profile 0.3 validators."""

from agentfacts_verifier.oaw import (
    validate_links_map,
    validate_oaw_manifest,
    validate_oaw_network,
)


def test_valid_manifest_passes() -> None:
    manifest = {
        "brand": "Sample",
        "networks": [
            {"name": "sample", "front_man": "front", "hocon": "./sample.network.json"}
        ],
        "llm_router": {"base_url": "https://api.otari.ai/api/v1"},
        "allowed_peers": ["https://peer.example"],
        "peer_policy": {"mode": "closed", "deny_origins": []},
    }
    assert validate_oaw_manifest(manifest) == []


def test_coded_tools_missing_sri_flagged() -> None:
    manifest = {
        "networks": [{"name": "s", "front_man": "f", "hocon": "./s.network.json"}],
        "peer_policy": {"mode": "closed", "deny_origins": []},
        "coded_tools": [{"name": "custom_worker", "url": "./worker.js"}],
    }
    findings = validate_oaw_manifest(manifest)
    assert any(f.rule_id == "OAW009" for f in findings)


def test_network_cycle_and_missing_front_man_and_substitution() -> None:
    network = {
        "max_steps": 10,
        "tools": [
            {
                "name": "a1",
                "function": {"description": "First"},
                "instructions": "Use ${UNRESOLVED_ENV}",
                "tools": ["a2"],
            },
            {
                "name": "a2",
                "function": {"description": "Second"},
                "instructions": "Call back",
                "tools": ["a1"],
            },
        ],
    }
    findings = validate_oaw_network(network, expected_front_man="missing_front")
    rule_ids = {f.rule_id for f in findings}
    assert "OAW015" in rule_ids
    assert "OAW017" in rule_ids
    assert "OAW018" in rule_ids


def test_links_map_invalid_url_flagged() -> None:
    links = {"version": 1, "networks": {"main": {"peer_a": "not-a-url"}}}
    findings = validate_links_map(links)
    assert any(f.rule_id == "OAW020" for f in findings)
