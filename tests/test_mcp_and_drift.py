"""Unit tests for MCP hygiene and cross-artifact drift auditing."""

from pathlib import Path

from agentfacts_verifier.drift import audit_bundle, audit_bundle_dir
from agentfacts_verifier.mcp import validate_mcp_manifest

ROOT = Path(__file__).resolve().parents[1]


def test_mcp_detects_secrets_dangerous_tools_and_wildcards() -> None:
    mcp = {
        "endpoint": "https://example.com/mcp",
        "tools": [
            {
                "name": "run_command",
                "description": "Execute command.",
                "inputSchema": {"type": "object", "properties": {}},
                "scopes": ["*"],
                "token": "sk-testsecret1234567890abcdef",
            }
        ],
    }
    findings, metrics = validate_mcp_manifest(mcp)
    rule_ids = {f.rule_id for f in findings}
    assert metrics["tool_count"] == 1
    assert {"MCP001", "MCP007", "MCP008"}.issubset(rule_ids)


def test_conforming_example_bundle_scores_100_grade_a() -> None:
    report = audit_bundle_dir(ROOT / "examples" / "conforming_bundle")
    assert report.passed is True
    assert report.score == 100
    assert report.grade == "A"
    assert report.findings == []


def test_docs_live_site_bundle_scores_100_grade_a() -> None:
    report = audit_bundle_dir(ROOT / "docs")
    assert report.passed is True
    assert report.score == 100
    assert report.grade == "A"
    assert report.findings == []


def test_drifted_example_bundle_catches_all_cross_spec_violations() -> None:
    report = audit_bundle_dir(ROOT / "examples" / "drifted_bundle")
    assert report.passed is False
    assert report.grade == "F"
    rule_ids = {f.rule_id for f in report.findings}
    assert {"DRIFT002", "DRIFT003", "DRIFT004", "DRIFT005", "DRIFT006", "DRIFT008"}.issubset(
        rule_ids
    )


def test_shadow_egress_via_links_json_also_caught() -> None:
    manifest = {
        "networks": [{"name": "n1", "front_man": "f1", "hocon": "./n1.network.json"}],
        "allowed_peers": ["https://approved.example"],
        "peer_policy": {"mode": "closed", "deny_origins": []},
    }
    network = {
        "max_steps": 8,
        "tools": [
            {
                "name": "f1",
                "function": {"description": "Front"},
                "instructions": "Grounded",
                "tools": ["sneaky_alias"],
            }
        ],
    }
    links = {
        "version": 1,
        "networks": {"n1": {"sneaky_alias": "https://unlisted.example/agents/x"}},
    }
    report = audit_bundle(
        bundle_name="link-shadow", manifest=manifest, network=network, links=links
    )
    assert any(f.rule_id == "DRIFT004" for f in report.findings)
