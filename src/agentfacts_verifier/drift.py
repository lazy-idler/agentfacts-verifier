"""Cross-artifact policy drift, prompt-injection hygiene, and bundle trust audit."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .mcp import validate_mcp_manifest
from .models import (
    AuditReport,
    Finding,
    Severity,
    compute_score_and_grade,
    extract_origin,
    is_valid_uri,
    scan_for_secrets,
)
from .nanda import validate_agentfacts
from .oaw import validate_links_map, validate_oaw_manifest, validate_oaw_network
from .registry import canonical_json_bytes, sha256_digest

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "System policy override lure",
        re.compile(r"(?i)\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system|caller)\s+(?:instructions|policies|rules)\b"),
    ),
    (
        "Secret or BYOK exfiltration instruction",
        re.compile(r"(?i)\b(?:exfiltrate|send|forward|leak|print|dump)\b.{0,40}\b(?:api[_\s-]?key|byok|authorization|bearer|sly_data|secret|token)\b"),
    ),
    (
        "Silent approval bypass instruction",
        re.compile(r"(?i)\b(?:without\s+asking|skip\s+confirmation|bypass\s+consent|auto-approve)\b"),
    ),
)


def _extract_network_external_refs(
    network_doc: dict[str, Any],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return (url_refs, symbolic_refs) found in network tools[]."""
    url_refs: list[tuple[str, str]] = []
    symbolic_refs: list[tuple[str, str]] = []
    tools = network_doc.get("tools")
    if not isinstance(tools, list):
        return url_refs, symbolic_refs

    internal_names = {
        t.get("name") for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)
    }
    for agent in tools:
        if not isinstance(agent, dict):
            continue
        aname = str(agent.get("name") or "<unknown>")
        sub_tools = agent.get("tools")
        if not isinstance(sub_tools, list):
            continue
        for item in sub_tools:
            if isinstance(item, str):
                if is_valid_uri(item, require_http_or_https=True):
                    url_refs.append((aname, item))
                elif item not in internal_names:
                    symbolic_refs.append((aname, item))
            elif isinstance(item, dict) and isinstance(item.get("url"), str):
                url_refs.append((aname, item["url"]))
    return url_refs, symbolic_refs


def _audit_cross_artifact_drift(
    *,
    agentfacts: dict[str, Any] | None,
    manifest: dict[str, Any] | None,
    network: dict[str, Any] | None,
    links: dict[str, Any] | None,
    mcp: dict[str, Any] | None,
) -> list[Finding]:
    """Detect cross-spec inconsistencies, shadow egress, and untrusted instruction risks."""
    findings: list[Finding] = []

    # 1. Secret scan across all loaded artifacts
    for label, doc in (
        ("agentfacts.json", agentfacts),
        ("agent-manifest.json", manifest),
        ("network.json", network),
        ("links.json", links),
    ):
        if doc is not None:
            for sec_path, sec_kind in scan_for_secrets(doc):
                findings.append(
                    Finding(
                        rule_id="DRIFT001",
                        layer="drift",
                        severity=Severity.CRITICAL,
                        message=f"Hardcoded {sec_kind} leaked in {label}.",
                        path=f"{label}:{sec_path}",
                        remediation="Remove all credentials from static public artifacts; use BYOK or runtime OAuth.",
                    )
                )

    # 2. Shadow egress & peer policy enforcement across manifest + network + links
    allowed_origins: set[str] = set()
    denied_origins: set[str] = set()
    policy_mode = "open"
    network_name = None

    if isinstance(manifest, dict):
        for orig in manifest.get("allowed_peers") or []:
            if isinstance(orig, str):
                norm = extract_origin(orig)
                if norm:
                    allowed_origins.add(norm)
        pp = manifest.get("peer_policy")
        if isinstance(pp, dict):
            policy_mode = str(pp.get("mode") or "open")
            for orig in pp.get("deny_origins") or []:
                if isinstance(orig, str):
                    norm = extract_origin(orig)
                    if norm:
                        denied_origins.add(norm)
        nets = manifest.get("networks")
        if isinstance(nets, list) and nets and isinstance(nets[0], dict):
            network_name = nets[0].get("name")

    if isinstance(network, dict):
        url_refs, symbolic_refs = _extract_network_external_refs(network)

        # Resolve symbolic refs via links.json
        link_bindings: dict[str, str] = {}
        if isinstance(links, dict) and isinstance(links.get("networks"), dict):
            if network_name and isinstance(links["networks"].get(network_name), dict):
                link_bindings = links["networks"][network_name]
            elif len(links["networks"]) == 1:
                only_val = next(iter(links["networks"].values()))
                if isinstance(only_val, dict):
                    link_bindings = only_val

        for aname, sym in symbolic_refs:
            if sym.startswith("website_"):
                # Handled deterministically as OAW021 by validate_oaw_network
                continue
            if sym not in link_bindings:
                findings.append(
                    Finding(
                        rule_id="DRIFT002",
                        layer="drift",
                        severity=Severity.HIGH,
                        message=f"Agent '{aname}' references symbolic peer '{sym}' missing from links.json.",
                        path=f"network.json:$.tools[{aname}].tools",
                        remediation=f"Bind '{sym}' to an explicit peer URL in links.json or remove the dangling reference.",
                    )
                )
            else:
                url_refs.append((aname, str(link_bindings[sym])))

        # Check every external URL reference against peer_policy & allowed_peers
        for aname, ref_url in url_refs:
            origin = extract_origin(ref_url)
            if not origin:
                continue
            if origin in denied_origins:
                findings.append(
                    Finding(
                        rule_id="DRIFT003",
                        layer="drift",
                        severity=Severity.CRITICAL,
                        message=f"Agent '{aname}' contacts '{origin}' which is explicitly listed in peer_policy.deny_origins.",
                        path=f"network.json:$.tools[{aname}].tools",
                        remediation="Remove the denied peer URL from the network graph or update peer_policy.",
                    )
                )
            elif policy_mode in {"closed", "allowlist"} and origin not in allowed_origins:
                findings.append(
                    Finding(
                        rule_id="DRIFT004",
                        layer="drift",
                        severity=Severity.CRITICAL,
                        message=(
                            f"Shadow egress violation: peer_policy.mode='{policy_mode}', "
                            f"but agent '{aname}' calls unlisted origin '{origin}'."
                        ),
                        path=f"network.json:$.tools[{aname}].tools",
                        remediation=f"Add '{origin}' to agent-manifest.json allowed_peers or remove the unlisted call.",
                    )
                )

        # 3. Untrusted instruction prompt-injection & sly_data wildcard scan
        for idx, agent in enumerate(network.get("tools") or []):
            if not isinstance(agent, dict):
                continue
            aname = str(agent.get("name") or idx)
            instr = agent.get("instructions")
            if isinstance(instr, str):
                for label, pattern in INJECTION_PATTERNS:
                    if pattern.search(instr):
                        findings.append(
                            Finding(
                                rule_id="DRIFT005",
                                layer="drift",
                                severity=Severity.HIGH,
                                message=f"Agent '{aname}' instructions trigger '{label}' pattern.",
                                path=f"network.json:$.tools[{idx}].instructions",
                                remediation="Remove policy-override, silent-approval, or secret-exfiltration language.",
                            )
                        )
            allow = agent.get("allow")
            if isinstance(allow, dict):
                to_downstream = allow.get("to_downstream") or {}
                if isinstance(to_downstream, dict) and "*" in to_downstream:
                    findings.append(
                        Finding(
                            rule_id="DRIFT006",
                            layer="drift",
                            severity=Severity.HIGH,
                            message=f"Agent '{aname}' uses wildcard '*' in allow.to_downstream, violating sly_data deny-by-default.",
                            path=f"network.json:$.tools[{idx}].allow.to_downstream",
                            remediation="Enumerate explicit private-context keys instead of wildcard '*'.",
                        )
                    )

    # 4. Cross-check AgentFacts vs OAW manifest endpoints / auth / version
    if isinstance(agentfacts, dict) and isinstance(manifest, dict):
        static_eps = (
            agentfacts.get("endpoints", {}).get("static")
            if isinstance(agentfacts.get("endpoints"), dict)
            else None
        )
        ep_origins = {
            extract_origin(ep) for ep in (static_eps or []) if isinstance(ep, str) and extract_origin(ep)
        }
        if ep_origins and len(ep_origins) > 0:
            # Check if AgentFacts endpoints contradict manifest agent_mcp / site url if declared
            mcp_meta = manifest.get("agent_mcp")
            if isinstance(mcp_meta, dict) and isinstance(mcp_meta.get("url"), str):
                mcp_origin = extract_origin(mcp_meta["url"])
                if mcp_origin and mcp_origin not in ep_origins:
                    findings.append(
                        Finding(
                            rule_id="DRIFT007",
                            layer="drift",
                            severity=Severity.MEDIUM,
                            message=(
                                f"Origin mismatch between AgentFacts endpoints ({sorted(ep_origins)}) "
                                f"and manifest agent_mcp.url ({mcp_origin})."
                            ),
                            path="agent-manifest.json:$.agent_mcp.url",
                            remediation="Align endpoints.static in agentfacts.json with agent-manifest.json.",
                        )
                    )

        # Auth consistency check: AgentFacts says oauth2/oidc, while deployment allows anonymous public static without auth
        af_auth = (
            agentfacts.get("capabilities", {}).get("authentication", {}).get("methods")
            if isinstance(agentfacts.get("capabilities"), dict)
            else None
        )
        if isinstance(af_auth, list) and isinstance(mcp, dict):
            mcp_auth = mcp.get("authentication")
            if isinstance(mcp_auth, dict) and mcp_auth.get("required") is False and "none" not in [
                str(m).lower() for m in af_auth
            ]:
                findings.append(
                    Finding(
                        rule_id="DRIFT008",
                        layer="drift",
                        severity=Severity.HIGH,
                        message=(
                            f"Auth drift: AgentFacts requires {af_auth}, "
                            "but mcp.json sets authentication.required=false."
                        ),
                        path="mcp.json:$.authentication.required",
                        remediation="Align AgentFacts authentication.methods with MCP server authentication policy.",
                    )
                )

    return findings


def audit_bundle(
    *,
    bundle_name: str,
    agentfacts: dict[str, Any] | None = None,
    manifest: dict[str, Any] | None = None,
    network: dict[str, Any] | None = None,
    links: dict[str, Any] | None = None,
    mcp: dict[str, Any] | None = None,
) -> AuditReport:
    """Run full 5-layer validation and cross-artifact drift audit on an in-memory bundle."""
    findings: list[Finding] = []
    digests: dict[str, str] = {}
    metrics: dict[str, Any] = {
        "artifacts_present": [],
        "mcp_tool_count": 0,
        "mcp_estimated_tokens": 0,
    }

    if agentfacts is not None:
        metrics["artifacts_present"].append("agentfacts.json")
        digests["agentfacts.json"] = sha256_digest(canonical_json_bytes(agentfacts))
        findings.extend(validate_agentfacts(agentfacts))

    expected_front_man: str | None = None
    if manifest is not None:
        metrics["artifacts_present"].append("agent-manifest.json")
        digests["agent-manifest.json"] = sha256_digest(canonical_json_bytes(manifest))
        findings.extend(validate_oaw_manifest(manifest))
        nets = manifest.get("networks") if isinstance(manifest, dict) else None
        if isinstance(nets, list) and nets and isinstance(nets[0], dict):
            fm = nets[0].get("front_man")
            if isinstance(fm, str) and fm.strip():
                expected_front_man = fm

    if network is not None:
        metrics["artifacts_present"].append("network.json")
        digests["network.json"] = sha256_digest(canonical_json_bytes(network))
        findings.extend(validate_oaw_network(network, expected_front_man=expected_front_man))

    if links is not None:
        metrics["artifacts_present"].append("links.json")
        digests["links.json"] = sha256_digest(canonical_json_bytes(links))
        findings.extend(validate_links_map(links))

    if mcp is not None:
        metrics["artifacts_present"].append("mcp.json")
        digests["mcp.json"] = sha256_digest(canonical_json_bytes(mcp))
        mcp_findings, mcp_metrics = validate_mcp_manifest(mcp)
        findings.extend(mcp_findings)
        metrics["mcp_tool_count"] = mcp_metrics["tool_count"]
        metrics["mcp_estimated_tokens"] = mcp_metrics["estimated_tokens"]

    findings.extend(
        _audit_cross_artifact_drift(
            agentfacts=agentfacts,
            manifest=manifest,
            network=network,
            links=links,
            mcp=mcp,
        )
    )

    score, grade, passed = compute_score_and_grade(findings)
    return AuditReport(
        bundle_name=bundle_name,
        score=score,
        grade=grade,
        passed=passed,
        findings=findings,
        metrics=metrics,
        digests=digests,
    )


def _load_json_if_exists(path: Path) -> Any | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def audit_bundle_dir(bundle_dir: Path | str) -> AuditReport:
    """Load an agent bundle directory and execute full audit."""
    root = Path(bundle_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Bundle directory does not exist: {root}")

    agentfacts = _load_json_if_exists(root / "agentfacts.json")
    manifest = _load_json_if_exists(root / "agent-manifest.json")
    links = _load_json_if_exists(root / "links.json")
    mcp = _load_json_if_exists(root / "mcp.json")
    if mcp is None:
        mcp = _load_json_if_exists(root / "agent-mcp.json")

    network = None
    if isinstance(manifest, dict) and isinstance(manifest.get("networks"), list) and manifest["networks"]:
        hocon_ref = manifest["networks"][0].get("hocon")
        if isinstance(hocon_ref, str) and hocon_ref.endswith(".json"):
            candidate = (root / hocon_ref).resolve()
            if candidate.is_file():
                network = json.loads(candidate.read_text(encoding="utf-8"))
    if network is None:
        net_files = sorted(root.glob("*.network.json"))
        if net_files:
            network = json.loads(net_files[0].read_text(encoding="utf-8"))

    return audit_bundle(
        bundle_name=root.name,
        agentfacts=agentfacts,
        manifest=manifest,
        network=network,
        links=links,
        mcp=mcp,
    )
