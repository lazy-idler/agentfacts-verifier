"""Cognizant Open Agentic Web MVP Profile 0.3 manifest, network, and links validators."""

from __future__ import annotations

import re
from typing import Any

from .models import Finding, Severity, is_loopback_origin, is_valid_uri

UNRESOLVED_SUBSTITUTION_RE = re.compile(r"\$\{[A-Za-z0-9_.-]+\}")
LOCAL_INCLUDE_RE = re.compile(r"(?m)^\s*include\s+[\"']")


def validate_oaw_manifest(doc: Any) -> list[Finding]:
    """Validate an Open Agentic Web MVP 0.3 agent-manifest.json document."""
    findings: list[Finding] = []
    if not isinstance(doc, dict):
        return [
            Finding(
                rule_id="OAW000",
                layer="oaw",
                severity=Severity.CRITICAL,
                message="agent-manifest.json must be a JSON object.",
                path="$",
                remediation="Provide a top-level JSON object with 'networks' array.",
            )
        ]

    networks = doc.get("networks")
    if not isinstance(networks, list) or len(networks) == 0:
        findings.append(
            Finding(
                rule_id="OAW001",
                layer="oaw",
                severity=Severity.CRITICAL,
                message="'networks' must be a non-empty array of published agent networks.",
                path="$.networks",
                remediation="Add at least one network entry with name, front_man, and hocon.",
            )
        )
    else:
        seen_names: set[str] = set()
        for idx, net in enumerate(networks):
            npath = f"$.networks[{idx}]"
            if not isinstance(net, dict):
                findings.append(
                    Finding(
                        rule_id="OAW001",
                        layer="oaw",
                        severity=Severity.CRITICAL,
                        message="Each entry in 'networks' must be an object.",
                        path=npath,
                        remediation="Define network entry with name, front_man, hocon.",
                    )
                )
                continue
            name = net.get("name")
            if not isinstance(name, str) or not name.strip():
                findings.append(
                    Finding(
                        rule_id="OAW002",
                        layer="oaw",
                        severity=Severity.CRITICAL,
                        message="Network entry missing required 'name'.",
                        path=f"{npath}.name",
                        remediation="Set a stable network name matching the URL path segment.",
                    )
                )
            elif name in seen_names:
                findings.append(
                    Finding(
                        rule_id="OAW002",
                        layer="oaw",
                        severity=Severity.HIGH,
                        message=f"Duplicate network name '{name}' in agent-manifest.json.",
                        path=f"{npath}.name",
                        remediation="Ensure each network name is unique per manifest.",
                    )
                )
            else:
                seen_names.add(name)

            for req_key in ("front_man", "hocon"):
                val = net.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    findings.append(
                        Finding(
                            rule_id="OAW003",
                            layer="oaw",
                            severity=Severity.CRITICAL,
                            message=f"Network '{name or idx}' missing required '{req_key}'.",
                            path=f"{npath}.{req_key}",
                            remediation=f"Provide '{req_key}' in the manifest network entry.",
                        )
                    )

    llm_router = doc.get("llm_router")
    if isinstance(llm_router, dict):
        for url_key in ("base_url", "byok_router"):
            rurl = llm_router.get(url_key)
            if isinstance(rurl, str) and rurl.strip():
                if not is_valid_uri(rurl, require_http_or_https=True):
                    findings.append(
                        Finding(
                            rule_id="OAW004",
                            layer="oaw",
                            severity=Severity.HIGH,
                            message=f"'llm_router.{url_key}' is not a valid HTTP(S) URI.",
                            path=f"$.llm_router.{url_key}",
                            remediation="Set a valid https:// OpenAI-compatible router URL.",
                        )
                    )
                elif rurl.startswith("http://") and not is_loopback_origin(rurl):
                    findings.append(
                        Finding(
                            rule_id="OAW005",
                            layer="oaw",
                            severity=Severity.HIGH,
                            message=f"'llm_router.{url_key}' uses non-loopback HTTP ({rurl}).",
                            path=f"$.llm_router.{url_key}",
                            remediation="Enforce HTTPS for production inference routers to protect BYOK keys.",
                        )
                    )

    peer_policy = doc.get("peer_policy")
    allowed_peers = doc.get("allowed_peers")
    if peer_policy is None:
        findings.append(
            Finding(
                rule_id="OAW006",
                layer="oaw",
                severity=Severity.MEDIUM,
                message="Missing 'peer_policy' metadata; explicit peer origin policy is recommended.",
                path="$.peer_policy",
                remediation="Declare peer_policy ({mode: 'closed'|'open'|'prompt', deny_origins: []}).",
            )
        )
    elif isinstance(peer_policy, dict):
        mode = peer_policy.get("mode")
        if mode not in {"closed", "open", "prompt", "allowlist"}:
            findings.append(
                Finding(
                    rule_id="OAW006",
                    layer="oaw",
                    severity=Severity.MEDIUM,
                    message=f"Unrecognized peer_policy.mode '{mode}'.",
                    path="$.peer_policy.mode",
                    remediation="Use 'closed', 'allowlist', 'prompt', or 'open'.",
                )
            )
        if mode == "open":
            findings.append(
                Finding(
                    rule_id="OAW007",
                    layer="oaw",
                    severity=Severity.MEDIUM,
                    message="peer_policy.mode is 'open'; callers should enforce explicit consent per origin.",
                    path="$.peer_policy.mode",
                    remediation="Prefer 'closed' with explicit allowed_peers where feasible.",
                )
            )

    if isinstance(allowed_peers, list):
        for idx, origin in enumerate(allowed_peers):
            if not is_valid_uri(origin, require_http_or_https=True):
                findings.append(
                    Finding(
                        rule_id="OAW008",
                        layer="oaw",
                        severity=Severity.MEDIUM,
                        message=f"allowed_peers[{idx}] ('{origin}') is not a valid HTTP(S) origin.",
                        path=f"$.allowed_peers[{idx}]",
                        remediation="Use full origin URLs like https://peer.example.",
                    )
                )

    coded_tools = doc.get("coded_tools")
    if isinstance(coded_tools, list):
        for idx, tool in enumerate(coded_tools):
            if isinstance(tool, dict) and not tool.get("sri") and not tool.get("integrity"):
                findings.append(
                    Finding(
                        rule_id="OAW009",
                        layer="oaw",
                        severity=Severity.HIGH,
                        message=f"Optional coded_tools[{idx}] lacks an SRI integrity digest ('sri' or 'integrity').",
                        path=f"$.coded_tools[{idx}]",
                        remediation="Include a sha256-/sha384- SRI digest for untrusted Web Worker execution.",
                    )
                )

    return findings


def _detect_graph_cycles(edges: dict[str, list[str]]) -> list[list[str]]:
    """Detect directed cycles in internal agent call graph via DFS."""
    cycles: list[list[str]] = []
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in edges.get(node, ()):
            if nxt not in edges:
                continue
            st = state.get(nxt, 0)
            if st == 1:
                idx = stack.index(nxt)
                cycles.append(stack[idx:] + [nxt])
            elif st == 0:
                dfs(nxt)
        stack.pop()
        state[node] = 2

    for node in edges:
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def validate_oaw_network(
    doc: Any, *, expected_front_man: str | None = None
) -> list[Finding]:
    """Validate a resolved Open Agentic Web .network.json definition."""
    findings: list[Finding] = []
    if not isinstance(doc, dict):
        return [
            Finding(
                rule_id="OAW010",
                layer="oaw",
                severity=Severity.CRITICAL,
                message="Resolved network definition must be a JSON object.",
                path="$",
                remediation="Serialize the resolved Neuro SAN network as a JSON object.",
            )
        ]

    tools = doc.get("tools")
    if not isinstance(tools, list) or len(tools) == 0:
        findings.append(
            Finding(
                rule_id="OAW011",
                layer="oaw",
                severity=Severity.CRITICAL,
                message="Network definition missing non-empty 'tools' array.",
                path="$.tools",
                remediation="Define at least one agent entry in tools[].",
            )
        )
        return findings

    max_steps = doc.get("max_steps")
    if max_steps is None:
        findings.append(
            Finding(
                rule_id="OAW012",
                layer="oaw",
                severity=Severity.MEDIUM,
                message="Missing 'max_steps' execution bound in network definition.",
                path="$.max_steps",
                remediation="Set a finite positive integer for max_steps (e.g., 12) per MVP 0.3 Section 3.1.",
            )
        )
    elif not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps <= 0 or max_steps > 50:
        findings.append(
            Finding(
                rule_id="OAW012",
                layer="oaw",
                severity=Severity.HIGH,
                message=f"'max_steps' ({max_steps}) must be a bounded integer in [1, 50].",
                path="$.max_steps",
                remediation="Set max_steps to a reasonable positive integer <= 50.",
            )
        )

    agent_names: list[str] = []
    seen_names: set[str] = set()
    internal_edges: dict[str, list[str]] = {}

    for idx, agent in enumerate(tools):
        apath = f"$.tools[{idx}]"
        if not isinstance(agent, dict):
            findings.append(
                Finding(
                    rule_id="OAW011",
                    layer="oaw",
                    severity=Severity.CRITICAL,
                    message="Agent entry in tools[] must be an object.",
                    path=apath,
                    remediation="Define agent with name, function, instructions, tools.",
                )
            )
            continue

        aname = agent.get("name")
        if not isinstance(aname, str) or not aname.strip():
            findings.append(
                Finding(
                    rule_id="OAW013",
                    layer="oaw",
                    severity=Severity.CRITICAL,
                    message="Agent entry missing 'name'.",
                    path=f"{apath}.name",
                    remediation="Give every agent in tools[] a unique name.",
                )
            )
            continue

        if aname in seen_names:
            findings.append(
                Finding(
                    rule_id="OAW013",
                    layer="oaw",
                    severity=Severity.CRITICAL,
                    message=f"Duplicate agent name '{aname}' in network.",
                    path=f"{apath}.name",
                    remediation="Rename duplicate agent so all names in tools[] are unique.",
                )
            )
        seen_names.add(aname)
        agent_names.append(aname)

        fn = agent.get("function")
        if not isinstance(fn, dict) or not isinstance(fn.get("description"), str) or not fn["description"].strip():
            findings.append(
                Finding(
                    rule_id="OAW014",
                    layer="oaw",
                    severity=Severity.MEDIUM,
                    message=f"Agent '{aname}' missing function.description.",
                    path=f"{apath}.function.description",
                    remediation="Provide a clear function.description for callable capability discovery.",
                )
            )

        instr = agent.get("instructions")
        if isinstance(instr, str):
            if UNRESOLVED_SUBSTITUTION_RE.search(instr) or LOCAL_INCLUDE_RE.search(instr):
                findings.append(
                    Finding(
                        rule_id="OAW015",
                        layer="oaw",
                        severity=Severity.HIGH,
                        message=f"Agent '{aname}' instructions contain unresolved substitution/include syntax.",
                        path=f"{apath}.instructions",
                        remediation="Expand all build-time HOCON includes and ${...} substitutions before publishing.",
                    )
                )

        # Check allow rules for sly_data private context
        allow = agent.get("allow")
        if allow is not None and not isinstance(allow, dict):
            findings.append(
                Finding(
                    rule_id="OAW016",
                    layer="oaw",
                    severity=Severity.MEDIUM,
                    message=f"Agent '{aname}' has non-object 'allow' private-context rule.",
                    path=f"{apath}.allow",
                    remediation="Use structured allow rules for explicit sly_data field forwarding.",
                )
            )

        sub_tools = agent.get("tools") or []
        for t in sub_tools:
            if isinstance(t, str) and t.startswith("website_"):
                findings.append(
                    Finding(
                        rule_id="OAW021",
                        layer="oaw",
                        severity=Severity.CRITICAL,
                        message=(
                            f"Agent '{aname}' references runtime-injected tool '{t}' directly in tools[]; "
                            "official validation.gen.mjs rejects website_* inside network tools[]."
                        ),
                        path=f"{apath}.tools",
                        remediation=f"Remove '{t}' from tools[] and declare '{t.removeprefix('website_')}' in agent-manifest.json actions.agentTools.",
                    )
                )
        internal_edges[aname] = [t for t in sub_tools if isinstance(t, str)]

    if expected_front_man and expected_front_man not in seen_names:
        findings.append(
            Finding(
                rule_id="OAW017",
                layer="oaw",
                severity=Severity.CRITICAL,
                message=f"Manifest front_man '{expected_front_man}' is not defined in network tools[].",
                path="$.tools",
                remediation=f"Add an agent named '{expected_front_man}' or fix front_man in agent-manifest.json.",
            )
        )

    for cycle in _detect_graph_cycles(internal_edges):
        findings.append(
            Finding(
                rule_id="OAW018",
                layer="oaw",
                severity=Severity.HIGH,
                message=f"Circular internal agent delegation cycle detected: {' -> '.join(cycle)}.",
                path="$.tools",
                remediation="Break the cycle in internal agent tool references.",
            )
        )

    return findings


def validate_links_map(doc: Any) -> list[Finding]:
    """Validate an Open Agentic Web links.json peer-network link map."""
    findings: list[Finding] = []
    if not isinstance(doc, dict):
        return [
            Finding(
                rule_id="OAW019",
                layer="oaw",
                severity=Severity.HIGH,
                message="links.json must be a JSON object.",
                path="$",
                remediation="Provide {version: 1, networks: {...}}.",
            )
        ]

    if doc.get("version") != 1:
        findings.append(
            Finding(
                rule_id="OAW019",
                layer="oaw",
                severity=Severity.LOW,
                message="links.json should declare version: 1.",
                path="$.version",
                remediation="Set version to 1 per MVP Profile 0.3 Section 3.3.",
            )
        )

    networks = doc.get("networks")
    if not isinstance(networks, dict):
        findings.append(
            Finding(
                rule_id="OAW019",
                layer="oaw",
                severity=Severity.HIGH,
                message="links.json missing 'networks' mapping.",
                path="$.networks",
                remediation="Map each local network name to symbolic->URL peer bindings.",
            )
        )
        return findings

    for net_name, bindings in networks.items():
        if not isinstance(bindings, dict):
            findings.append(
                Finding(
                    rule_id="OAW019",
                    layer="oaw",
                    severity=Severity.MEDIUM,
                    message=f"links.json networks['{net_name}'] must be an object.",
                    path=f"$.networks.{net_name}",
                    remediation="Map symbolic reference strings to concrete HTTP(S) peer URLs.",
                )
            )
            continue
        for alias, target_url in bindings.items():
            if not is_valid_uri(target_url, require_http_or_https=True):
                findings.append(
                    Finding(
                        rule_id="OAW020",
                        layer="oaw",
                        severity=Severity.HIGH,
                        message=f"Peer link '{net_name}.{alias}' points to invalid URL '{target_url}'.",
                        path=f"$.networks.{net_name}.{alias}",
                        remediation="Point symbolic peer binding to a valid https:// peer-network URL.",
                    )
                )
    return findings
