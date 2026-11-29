"""Canonical JSON hashing, HMAC-SHA256 signing, static registry compiler, and scaffolding."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible value into deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_digest(data: bytes) -> str:
    """Return prefixed SHA-256 hex digest string."""
    return "sha256-" + hashlib.sha256(data).hexdigest()


def sign_payload_hmac(payload: Any, secret_key: str) -> str:
    """Compute an HMAC-SHA256 signature over canonical JSON bytes of payload."""
    mac = hmac.new(secret_key.encode("utf-8"), canonical_json_bytes(payload), hashlib.sha256)
    return "hmac-sha256-" + mac.hexdigest()


def verify_payload_hmac(payload: Any, signature: str, secret_key: str) -> bool:
    """Constant-time verify an HMAC-SHA256 signature for payload."""
    expected = sign_payload_hmac(payload, secret_key)
    return hmac.compare_digest(expected, signature)


def compile_registry(
    bundle_dirs: list[Path | str],
    *,
    signing_key: str | None = None,
    issuer: str = "lazy-idler/agentfacts-verifier",
) -> dict[str, Any]:
    """Audit multiple bundle directories and compile a hash-verified static registry directory."""
    # Local import avoids circular module initialization
    from .drift import audit_bundle_dir

    entries: list[dict[str, Any]] = []
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for bdir in bundle_dirs:
        root = Path(bdir)
        report = audit_bundle_dir(root)
        agentfacts_path = root / "agentfacts.json"
        agentfacts = (
            json.loads(agentfacts_path.read_text(encoding="utf-8"))
            if agentfacts_path.is_file()
            else {}
        )
        entry_core = {
            "bundle_name": report.bundle_name,
            "id": agentfacts.get("id", f"bundle:{report.bundle_name}"),
            "agent_name": agentfacts.get("agent_name", ""),
            "label": agentfacts.get("label", report.bundle_name),
            "version": agentfacts.get("version", "0.0.0"),
            "endpoints": agentfacts.get("endpoints", {}),
            "score": report.score,
            "grade": report.grade,
            "passed": report.passed,
            "digests": report.digests,
        }
        entry_hash = sha256_digest(canonical_json_bytes(entry_core))
        entry = {
            **entry_core,
            "integrity": {
                "algorithm": "sha256-canonical-json",
                "digest": entry_hash,
            },
        }
        if signing_key:
            entry["integrity"]["hmac_signature"] = sign_payload_hmac(entry_core, signing_key)
        entries.append(entry)

    registry_body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "issuer": issuer,
        "generated_at": generated_at,
        "count": len(entries),
        "entries": entries,
    }
    registry_digest = sha256_digest(canonical_json_bytes(registry_body))
    registry: dict[str, Any] = {
        **registry_body,
        "registry_integrity": {
            "algorithm": "sha256-canonical-json",
            "digest": registry_digest,
        },
    }
    if signing_key:
        registry["registry_integrity"]["hmac_signature"] = sign_payload_hmac(
            registry_body, signing_key
        )
    return registry


def verify_registry(
    registry: dict[str, Any], *, signing_key: str | None = None
) -> tuple[bool, list[str]]:
    """Verify top-level and per-entry SHA-256 digests and optional HMAC signatures."""
    errors: list[str] = []
    if not isinstance(registry, dict) or "entries" not in registry:
        return False, ["Invalid registry format: missing 'entries'."]

    reg_integrity = registry.get("registry_integrity")
    if not isinstance(reg_integrity, dict):
        errors.append("Missing 'registry_integrity' block.")
    else:
        body_without_sig = {k: v for k, v in registry.items() if k != "registry_integrity"}
        expected_reg_digest = sha256_digest(canonical_json_bytes(body_without_sig))
        if reg_integrity.get("digest") != expected_reg_digest:
            errors.append("Top-level registry_integrity.digest mismatch (tampered registry).")
        if signing_key:
            sig = reg_integrity.get("hmac_signature")
            if not isinstance(sig, str) or not verify_payload_hmac(
                body_without_sig, sig, signing_key
            ):
                errors.append("Top-level registry HMAC signature verification failed.")

    for idx, entry in enumerate(registry.get("entries") or []):
        if not isinstance(entry, dict):
            errors.append(f"Entry [{idx}] is not an object.")
            continue
        ent_int = entry.get("integrity")
        if not isinstance(ent_int, dict):
            errors.append(f"Entry [{idx}] missing 'integrity' block.")
            continue
        core = {k: v for k, v in entry.items() if k != "integrity"}
        expected_digest = sha256_digest(canonical_json_bytes(core))
        if ent_int.get("digest") != expected_digest:
            errors.append(
                f"Entry '{entry.get('bundle_name', idx)}' digest mismatch (tampered entry)."
            )
        if signing_key:
            esig = ent_int.get("hmac_signature")
            if not isinstance(esig, str) or not verify_payload_hmac(core, esig, signing_key):
                errors.append(
                    f"Entry '{entry.get('bundle_name', idx)}' HMAC signature invalid."
                )

    return len(errors) == 0, errors


def scaffold_bundle(target_dir: Path | str, *, slug: str, origin: str = "https://example.org") -> Path:
    """Create a clean, conforming starter bundle with NANDA AgentFacts + OAW MVP 0.3 + MCP."""
    root = Path(target_dir)
    root.mkdir(parents=True, exist_ok=True)
    clean_slug = slug.replace("-", "_")
    base = origin.rstrip("/")

    agentfacts = {
        "id": f"did:web:{base.split('://')[-1]}:{slug}",
        "agent_name": f"urn:agent:openweb:{slug}",
        "label": f"{slug} Assistant",
        "description": "Conforming Open Agentic Web and MIT NANDA starter agent bundle.",
        "version": "1.0.0",
        "documentationUrl": f"{base}/",
        "provider": {
            "name": "Open Agentic Web Builder",
            "url": base,
            "did": f"did:web:{base.split('://')[-1]}",
        },
        "endpoints": {
            "static": [f"{base}/{clean_slug}.network.json"]
        },
        "capabilities": {
            "modalities": ["text", "json"],
            "streaming": True,
            "authentication": {
                "methods": ["none", "byok"]
            },
        },
        "skills": [
            {
                "id": "primary-assist",
                "description": "Answers grounded visitor queries using declared read-only tools.",
                "inputModes": ["text"],
                "outputModes": ["text", "json"],
                "latencyBudgetMs": 1500,
            }
        ],
    }

    manifest = {
        "brand": f"{slug} Assistant",
        "networks": [
            {
                "name": clean_slug,
                "front_man": f"{clean_slug}_concierge",
                "hocon": f"./{clean_slug}.network.json",
                "description": "Conforming Open Agentic Web MVP 0.3 starter network.",
            }
        ],
        "llm_router": {
            "base_url": "https://api.otari.ai/api/v1",
            "byok_router": "https://api.otari.ai/api/v1",
        },
        "allowed_peers": [],
        "peer_policy": {
            "mode": "closed",
            "deny_origins": [],
        },
        "deployment": {
            "mode": "static",
            "direct_byok": True,
        },
    }

    network = {
        "metadata": {
            "description": f"{slug} portable agent network.",
        },
        "max_steps": 12,
        "tools": [
            {
                "name": f"{clean_slug}_concierge",
                "function": {
                    "description": "Front agent handling visitor queries and delegating to specialist."
                },
                "instructions": "Answer concisely using only grounded tool outputs.",
                "tools": [f"{clean_slug}_specialist"],
            },
            {
                "name": f"{clean_slug}_specialist",
                "function": {
                    "description": "Grounded read-only helper."
                },
                "instructions": "Provide factual structured responses without guessing.",
                "tools": [],
            },
        ],
    }

    links = {"version": 1, "networks": {clean_slug: {}}}
    mcp = {
        "endpoint": f"{base}/mcp",
        "authentication": {"required": False},
        "tools": [
            {
                "name": f"read_{clean_slug}_status",
                "description": "Read published capability metadata for this agent site.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"verbose": {"type": "boolean"}},
                },
                "annotations": {"readOnlyHint": True},
            }
        ],
    }

    (root / "agentfacts.json").write_text(json.dumps(agentfacts, indent=2) + "\n", encoding="utf-8")
    (root / "agent-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (root / f"{clean_slug}.network.json").write_text(json.dumps(network, indent=2) + "\n", encoding="utf-8")
    (root / "links.json").write_text(json.dumps(links, indent=2) + "\n", encoding="utf-8")
    (root / "mcp.json").write_text(json.dumps(mcp, indent=2) + "\n", encoding="utf-8")
    return root
