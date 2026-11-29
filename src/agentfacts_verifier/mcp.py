"""MCP server manifest and tool descriptor hygiene validator."""

from __future__ import annotations

import json
import re
from typing import Any

from .models import Finding, Severity, is_loopback_origin, is_valid_uri, scan_for_secrets

DANGEROUS_TOOL_NAME_RE = re.compile(
    r"(?i)(?:^|_|-)(?:exec|shell|bash|powershell|cmd|eval|run_command|delete_all|drop_table|transfer_funds)(?:$|_|-)"
)
WILDCARD_SCOPE_RE = re.compile(r"(?:^\*$|\*:\*|:?\*$)")


def estimate_tool_tokens(tool: dict[str, Any]) -> int:
    """Roughly estimate prompt-context token footprint (~4 chars per token) of an MCP tool."""
    serialized = json.dumps(tool, ensure_ascii=False, sort_keys=True)
    return max(1, (len(serialized) + 3) // 4)


def validate_mcp_manifest(doc: Any) -> tuple[list[Finding], dict[str, Any]]:
    """Validate MCP server/tools manifest and compute token-cost & permission metrics."""
    findings: list[Finding] = []
    metrics: dict[str, Any] = {"tool_count": 0, "estimated_tokens": 0}

    if not isinstance(doc, dict):
        return (
            [
                Finding(
                    rule_id="MCP000",
                    layer="mcp",
                    severity=Severity.CRITICAL,
                    message="MCP manifest must be a JSON object.",
                    path="$",
                    remediation="Provide a valid MCP JSON manifest.",
                )
            ],
            metrics,
        )

    # Check hardcoded secrets anywhere inside MCP manifest
    for sec_path, sec_label in scan_for_secrets(doc):
        findings.append(
            Finding(
                rule_id="MCP001",
                layer="mcp",
                severity=Severity.CRITICAL,
                message=f"Potential hardcoded credential ({sec_label}) detected in MCP manifest.",
                path=sec_path,
                remediation="Remove raw secrets; inject credentials dynamically via env or runtime OAuth.",
            )
        )

    # Check server URLs if present (supports both mcpServers map and endpoint/url fields)
    servers = doc.get("mcpServers")
    if isinstance(servers, dict):
        for sname, sdef in servers.items():
            if not isinstance(sdef, dict):
                continue
            surl = sdef.get("url")
            if isinstance(surl, str):
                if not is_valid_uri(surl, require_http_or_https=True):
                    findings.append(
                        Finding(
                            rule_id="MCP002",
                            layer="mcp",
                            severity=Severity.HIGH,
                            message=f"MCP server '{sname}' has invalid URL '{surl}'.",
                            path=f"$.mcpServers.{sname}.url",
                            remediation="Set a valid https:// MCP endpoint URL.",
                        )
                    )
                elif surl.startswith("http://") and not is_loopback_origin(surl):
                    findings.append(
                        Finding(
                            rule_id="MCP002",
                            layer="mcp",
                            severity=Severity.HIGH,
                            message=f"MCP server '{sname}' uses insecure non-loopback HTTP ({surl}).",
                            path=f"$.mcpServers.{sname}.url",
                            remediation="Use HTTPS for remote MCP endpoints.",
                        )
                    )

    endpoint_url = doc.get("endpoint") or doc.get("url")
    if isinstance(endpoint_url, str) and endpoint_url.strip():
        if not is_valid_uri(endpoint_url, require_http_or_https=True):
            findings.append(
                Finding(
                    rule_id="MCP002",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message=f"MCP endpoint '{endpoint_url}' is not a valid HTTP(S) URI.",
                    path="$.endpoint",
                    remediation="Use a valid https:// MCP endpoint URL.",
                )
            )
        elif endpoint_url.startswith("http://") and not is_loopback_origin(endpoint_url):
            findings.append(
                Finding(
                    rule_id="MCP002",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message=f"MCP endpoint '{endpoint_url}' uses insecure non-loopback HTTP.",
                    path="$.endpoint",
                    remediation="Use HTTPS for remote MCP servers.",
                )
            )

    tools = doc.get("tools")
    if tools is None:
        return findings, metrics
    if not isinstance(tools, list):
        findings.append(
            Finding(
                rule_id="MCP003",
                layer="mcp",
                severity=Severity.HIGH,
                message="MCP 'tools' field must be an array.",
                path="$.tools",
                remediation="Represent MCP tools as an array of {name, description, inputSchema}.",
            )
        )
        return findings, metrics

    total_tokens = 0
    seen_names: set[str] = set()
    for idx, tool in enumerate(tools):
        tpath = f"$.tools[{idx}]"
        if not isinstance(tool, dict):
            findings.append(
                Finding(
                    rule_id="MCP003",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message="Each MCP tool entry must be an object.",
                    path=tpath,
                    remediation="Define tool with name, description, and inputSchema.",
                )
            )
            continue

        total_tokens += estimate_tool_tokens(tool)
        tname = tool.get("name")
        if not isinstance(tname, str) or not tname.strip():
            findings.append(
                Finding(
                    rule_id="MCP003",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message="MCP tool missing required 'name'.",
                    path=f"{tpath}.name",
                    remediation="Provide a unique string tool name.",
                )
            )
            continue

        if tname in seen_names:
            findings.append(
                Finding(
                    rule_id="MCP004",
                    layer="mcp",
                    severity=Severity.MEDIUM,
                    message=f"Duplicate MCP tool name '{tname}'.",
                    path=f"{tpath}.name",
                    remediation="Ensure every tool name in tools[] is unique.",
                )
            )
        seen_names.add(tname)

        desc = tool.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 8:
            findings.append(
                Finding(
                    rule_id="MCP005",
                    layer="mcp",
                    severity=Severity.MEDIUM,
                    message=f"MCP tool '{tname}' lacks a clear description (>= 8 chars).",
                    path=f"{tpath}.description",
                    remediation="Add an explicit, grounded tool description for safe model routing.",
                )
            )

        schema = tool.get("inputSchema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            findings.append(
                Finding(
                    rule_id="MCP006",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message=f"MCP tool '{tname}' missing valid JSON Schema object 'inputSchema'.",
                    path=f"{tpath}.inputSchema",
                    remediation="Define inputSchema with {\"type\": \"object\", \"properties\": {...}}.",
                )
            )

        annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        requires_confirm = bool(
            tool.get("requiresConfirmation")
            or annotations.get("confirmationRequired")
            or annotations.get("readOnlyHint") is True
        )
        if DANGEROUS_TOOL_NAME_RE.search(tname) and not requires_confirm:
            findings.append(
                Finding(
                    rule_id="MCP007",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message=f"High-risk MCP tool '{tname}' lacks readOnlyHint or explicit confirmation gate.",
                    path=f"{tpath}",
                    remediation="Mark destructive/exec tools with confirmationRequired=true or restrict scope.",
                )
            )

        scopes = tool.get("scopes")
        if isinstance(scopes, list) and any(
            isinstance(s, str) and WILDCARD_SCOPE_RE.search(s.strip()) for s in scopes
        ):
            findings.append(
                Finding(
                    rule_id="MCP008",
                    layer="mcp",
                    severity=Severity.HIGH,
                    message=f"MCP tool '{tname}' requests wildcard permission scope.",
                    path=f"{tpath}.scopes",
                    remediation="Replace wildcard scopes with least-privilege explicit scopes.",
                )
            )

    if total_tokens > 6000:
        findings.append(
            Finding(
                rule_id="MCP009",
                layer="mcp",
                severity=Severity.LOW,
                message=f"MCP tool catalog consumes ~{total_tokens} tokens (> 6,000), risking context bloat.",
                path="$.tools",
                remediation="Trim oversized descriptions or split specialized tools behind scoped sub-servers.",
            )
        )

    metrics["tool_count"] = len(seen_names)
    metrics["estimated_tokens"] = total_tokens
    return findings, metrics
