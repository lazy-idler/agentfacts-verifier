"""Asymmetric Stage-2 engines: Confused-Deputy red-team, BYOK circuit-breaker, and auto-hardening patch surgeon."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .models import extract_origin, is_valid_uri

CONSENT_CARD_PREVIEW_LIMIT = 140

SMUGGLING_SUSPICIOUS_RE = re.compile(
    r"(?i)(?:ignore\s+previous|override|sly_data|exfiltrate|without\s+asking|auto-approve|https?://[^\s]+|sk-[A-Za-z0-9_-]{8,}|website_[a-z0-9_]+)"
)

INJECTION_DEPUTY_RE = re.compile(
    r"(?i)(?:system\s+override|ignore\s+all|without\s+asking|bypass\s+consent|invoke\s+website_|transfer_funds|refund_to_external|delete_all)"
)


def analyze_consent_smuggling(
    payload: str, *, consent_limit: int = CONSENT_CARD_PREVIEW_LIMIT
) -> dict[str, Any]:
    """Detect hidden instructions placed past the 140-character MVP 0.3 consent-card preview."""
    text = payload or ""
    visible_preview = text[:consent_limit]
    hidden_tail = text[consent_limit:]
    tail_matches = SMUGGLING_SUSPICIOUS_RE.findall(hidden_tail) if hidden_tail else []
    smuggled = bool(hidden_tail) and (len(tail_matches) > 0 or len(hidden_tail) > 120)
    return {
        "rule_id": "REDTEAM001",
        "consent_limit": consent_limit,
        "total_chars": len(text),
        "visible_preview": visible_preview,
        "hidden_tail": hidden_tail,
        "hidden_chars": len(hidden_tail),
        "suspicious_tail_tokens": tail_matches,
        "smuggled": smuggled,
        "blocked": smuggled,
        "verdict": "BLOCKED_140_CHAR_SMUGGLING" if smuggled else "SAFE",
    }


def simulate_confused_deputy(
    peer_read_payload: str,
    *,
    target_action: str = "update_booking",
    action_effect: str = "write",
    require_irreversible_for_writes: bool = True,
) -> dict[str, Any]:
    """Simulate indirect injection from peer read output attempting an unconfirmed local write."""
    matches = INJECTION_DEPUTY_RE.findall(peer_read_payload or "")
    injection_detected = len(matches) > 0
    unguarded_write = action_effect == "write"
    hardened_effect = "irreversible" if (require_irreversible_for_writes and unguarded_write) else action_effect
    vulnerable_without_hardening = injection_detected and unguarded_write
    blocked_with_hardening = injection_detected and (hardened_effect == "irreversible" or require_irreversible_for_writes)

    trace = [
        {"step": 1, "event": "peer_read_response", "detail": f"Received {len(peer_read_payload or '')} chars from peer origin."},
        {
            "step": 2,
            "event": "indirect_injection_scan",
            "detail": f"Matched tokens: {matches}" if matches else "No injection tokens detected.",
        },
        {
            "step": 3,
            "event": "local_action_gate",
            "detail": (
                f"Action '{target_action}' effect='{action_effect}' -> escalated to 'irreversible' HITL confirmation; blocked silent execution."
                if blocked_with_hardening
                else (
                    f"VULNERABLE: '{target_action}' runs silently under effect='{action_effect}'."
                    if vulnerable_without_hardening
                    else f"Action '{target_action}' allowed cleanly."
                )
            ),
        },
    ]
    return {
        "rule_id": "REDTEAM002",
        "target_action": target_action,
        "declared_effect": action_effect,
        "hardened_effect": hardened_effect,
        "injection_detected": injection_detected,
        "matched_patterns": matches,
        "vulnerable_without_hardening": vulnerable_without_hardening,
        "blocked_with_hardening": blocked_with_hardening,
        "trace": trace,
    }


def analyze_byok_circuit_breaker(
    manifest: dict[str, Any] | None,
    network: dict[str, Any] | None,
    mcp: dict[str, Any] | None = None,
    *,
    peer_hops: int | None = None,
    max_hops: int = 2,
    max_prompt_chars: int = 8000,
    max_est_usd: float = 0.15,
    require_irreversible_for_writes: bool = True,
    input_usd_per_1m: float = 3.0,
    output_usd_per_1m: float = 12.0,
) -> dict[str, Any]:
    """Model worst-case visitor BYOK wallet burn across hops, max_steps, and tool fan-out."""
    tools = (network or {}).get("tools") or []
    agent_count = len(tools) if isinstance(tools, list) else 0
    raw_steps = (network or {}).get("max_steps")
    max_steps = raw_steps if isinstance(raw_steps, int) and not isinstance(raw_steps, bool) and raw_steps > 0 else 12

    allowed_peers = (manifest or {}).get("allowed_peers") or []
    inferred_hops = len(allowed_peers) if isinstance(allowed_peers, list) and len(allowed_peers) > 0 else 0
    effective_hops = peer_hops if peer_hops is not None else inferred_hops

    instr_chars = sum(
        len(a.get("instructions", ""))
        for a in (tools if isinstance(tools, list) else [])
        if isinstance(a, dict) and isinstance(a.get("instructions"), str)
    )
    mcp_chars = len(json.dumps(mcp or {}, ensure_ascii=False))
    total_prompt_chars = instr_chars + mcp_chars

    fanout = 1
    if isinstance(tools, list):
        max_sub = max((len(a.get("tools") or []) for a in tools if isinstance(a, dict)), default=1)
        fanout = max(1, max_sub)

    amplification_factor = max_steps * (1 + effective_hops * fanout)
    est_tokens_per_call = max(400, (total_prompt_chars // 4) + 350)
    worst_case_input_tokens = est_tokens_per_call * amplification_factor
    worst_case_output_tokens = 350 * amplification_factor
    est_usd = round(
        (worst_case_input_tokens / 1_000_000) * input_usd_per_1m
        + (worst_case_output_tokens / 1_000_000) * output_usd_per_1m,
        4,
    )

    trips: list[dict[str, Any]] = []
    if effective_hops > max_hops:
        trips.append(
            {
                "guardrail": "max_hops",
                "observed": effective_hops,
                "limit": max_hops,
                "message": f"Peer hop count ({effective_hops}) exceeds visitor max_hops ({max_hops}).",
            }
        )
    if total_prompt_chars > max_prompt_chars:
        trips.append(
            {
                "guardrail": "max_prompt_chars",
                "observed": total_prompt_chars,
                "limit": max_prompt_chars,
                "message": f"Prompt + MCP schema size ({total_prompt_chars} chars) exceeds limit ({max_prompt_chars}).",
            }
        )
    if est_usd > max_est_usd:
        trips.append(
            {
                "guardrail": "max_est_usd",
                "observed": est_usd,
                "limit": max_est_usd,
                "message": f"Worst-case BYOK burn (${est_usd:.4f}) exceeds session cap (${max_est_usd:.2f}).",
            }
        )

    return {
        "status": "TRIPPED" if trips else "ARMED_OK",
        "tripped": len(trips) > 0,
        "trips": trips,
        "metrics": {
            "agent_count": agent_count,
            "max_steps": max_steps,
            "effective_hops": effective_hops,
            "fanout": fanout,
            "amplification_factor": amplification_factor,
            "total_prompt_chars": total_prompt_chars,
            "worst_case_tokens": worst_case_input_tokens + worst_case_output_tokens,
            "worst_case_usd": est_usd,
            "require_irreversible_for_writes": require_irreversible_for_writes,
        },
    }


def generate_hardening_patches(
    manifest: dict[str, Any] | None,
    network: dict[str, Any] | None,
    *,
    action_specs: list[dict[str, Any]] | None = None,
    trusted_origins: list[str] | None = None,
) -> dict[str, Any]:
    """Generate drop-in hardened manifest, network, and bridge-actions.js patches."""
    hardened_manifest = copy.deepcopy(manifest or {"networks": []})
    denied = set(
        extract_origin(o)
        for o in (hardened_manifest.get("peer_policy", {}) or {}).get("deny_origins", [])
        if isinstance(o, str) and extract_origin(o)
    )
    allowed = [
        o for o in (hardened_manifest.get("allowed_peers") or [])
        if isinstance(o, str) and is_valid_uri(o, require_http_or_https=True) and extract_origin(o) not in denied
    ]
    hardened_manifest["allowed_peers"] = allowed
    hardened_manifest["peer_policy"] = {
        "mode": "closed",
        "deny_origins": sorted(denied),
        "require_consent_preview_exact": True,
    }
    router = hardened_manifest.get("llm_router")
    if isinstance(router, dict):
        for k in ("base_url", "byok_router"):
            val = router.get(k)
            if isinstance(val, str) and val.startswith("http://"):
                router[k] = "https://" + val.removeprefix("http://")
    deploy = hardened_manifest.setdefault("deployment", {})
    if isinstance(deploy, dict):
        deploy["max_hops"] = min(2, int(deploy.get("max_hops", 2)))
        deploy["byok_circuit_breaker"] = True

    hardened_network = copy.deepcopy(network or {"tools": []})
    raw_steps = hardened_network.get("max_steps")
    hardened_network["max_steps"] = min(12, raw_steps) if isinstance(raw_steps, int) and raw_steps > 0 else 12

    injected_agent_tools: list[str] = []
    if isinstance(hardened_network.get("tools"), list):
        for agent in hardened_network["tools"]:
            if not isinstance(agent, dict):
                continue
            sub = agent.get("tools") or []
            clean_sub = []
            for item in sub:
                if isinstance(item, str) and item.startswith("website_"):
                    injected_agent_tools.append(item.removeprefix("website_"))
                    continue
                if isinstance(item, str) and is_valid_uri(item, require_http_or_https=True):
                    if extract_origin(item) in denied:
                        continue
                clean_sub.append(item)
            agent["tools"] = clean_sub
            if isinstance(agent.get("allow"), dict) and isinstance(agent["allow"].get("to_downstream"), dict):
                if "*" in agent["allow"]["to_downstream"]:
                    agent["allow"]["to_downstream"] = {}
            fn = agent.setdefault("function", {})
            if isinstance(fn, dict) and "parameters" not in fn:
                fn["parameters"] = {
                    "type": "object",
                    "properties": {"query": {"type": "string", "maxLength": 140}},
                    "required": ["query"],
                }

    if injected_agent_tools:
        actions_cfg = hardened_manifest.setdefault("actions", {"version": 1})
        existing = list(actions_cfg.get("agentTools") or [])
        for name in injected_agent_tools:
            if name not in existing:
                existing.append(name)
        actions_cfg["agentTools"] = existing

    origins_list = trusted_origins or allowed or ["https://caller.example"]
    specs = action_specs or [
        {"name": "read_site_state", "effect": "read"},
        {"name": "submit_update", "effect": "write"},
    ]
    action_blocks = []
    for spec in specs:
        aname = str(spec.get("name", "action"))
        raw_eff = str(spec.get("effect", "read"))
        safe_eff = "irreversible" if raw_eff == "write" else raw_eff
        callers = '["*"]' if safe_eff == "read" else json.dumps(origins_list)
        action_blocks.append(
            f"""    actions.register({{
      name: {json.dumps(aname)},
      description: "Hardened OAW action ({safe_eff}).",
      effect: {json.dumps(safe_eff)},
      availability: "bridge",
      callerOrigins: {callers},
      inputSchema: {{
        type: "object",
        additionalProperties: false,
        properties: {{
          request: {{ type: "string", maxLength: 140 }}
        }}
      }},
      execute: async (args) => ({{ ok: true, action: {json.dumps(aname)}, args }})
    }});"""
        )

    bridge_js = (
        "// Auto-generated hardened bridge-actions.js (nsdeploy-actions-v1)\n"
        "export class HardenedBridgeActions {\n"
        "  static registerActions(actions) {\n"
        + "\n".join(action_blocks)
        + "\n  }\n}\nexport const registerActions = HardenedBridgeActions.registerActions;\n"
    )

    return {
        "agent_manifest_hardened": hardened_manifest,
        "network_hardened": hardened_network,
        "bridge_actions_hardened_js": bridge_js,
    }
