"""AgentFacts & Open Agentic Web Trust Verifier package."""

from .models import AuditReport, Finding, Severity
from .drift import audit_bundle, audit_bundle_dir
from .nanda import validate_agentfacts
from .oaw import validate_oaw_manifest, validate_oaw_network, validate_links_map
from .mcp import validate_mcp_manifest
from .registry import (
    canonical_json_bytes,
    sha256_digest,
    sign_payload_hmac,
    verify_payload_hmac,
    compile_registry,
    verify_registry,
)
from .hardening import (
    analyze_byok_circuit_breaker,
    analyze_consent_smuggling,
    generate_hardening_patches,
    simulate_confused_deputy,
)

__all__ = [
    "AuditReport",
    "Finding",
    "Severity",
    "audit_bundle",
    "audit_bundle_dir",
    "validate_agentfacts",
    "validate_oaw_manifest",
    "validate_oaw_network",
    "validate_links_map",
    "validate_mcp_manifest",
    "canonical_json_bytes",
    "sha256_digest",
    "sign_payload_hmac",
    "verify_payload_hmac",
    "compile_registry",
    "verify_registry",
    "analyze_consent_smuggling",
    "simulate_confused_deputy",
    "analyze_byok_circuit_breaker",
    "generate_hardening_patches",
]
__version__ = "0.2.0"
