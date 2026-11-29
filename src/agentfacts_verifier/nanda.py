"""MIT Media Lab NANDA AgentFacts schema and semantic trust validator."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .models import (
    Finding,
    Severity,
    is_loopback_origin,
    is_valid_uri,
    parse_iso_datetime,
)

REQUIRED_TOP_LEVEL: tuple[str, ...] = (
    "id",
    "agent_name",
    "label",
    "description",
    "version",
    "provider",
    "endpoints",
    "capabilities",
    "skills",
)


def _check_non_empty_str(
    data: dict[str, Any], key: str, findings: list[Finding], path: str = "$"
) -> bool:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        findings.append(
            Finding(
                rule_id="NANDA001",
                layer="nanda",
                severity=Severity.CRITICAL,
                message=f"Missing or empty required string field '{key}'.",
                path=f"{path}.{key}",
                remediation=f"Provide a non-empty string for '{key}' per agentfacts_schema.json.",
            )
        )
        return False
    return True


def _validate_provider(
    provider: Any, findings: list[Finding]
) -> None:
    if not isinstance(provider, dict):
        findings.append(
            Finding(
                rule_id="NANDA002",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="'provider' must be an object with 'name' and 'url'.",
                path="$.provider",
                remediation="Define provider as {name, url[, did]}.",
            )
        )
        return
    _check_non_empty_str(provider, "name", findings, "$.provider")
    url = provider.get("url")
    if not is_valid_uri(url, require_http_or_https=True):
        findings.append(
            Finding(
                rule_id="NANDA002",
                layer="nanda",
                severity=Severity.HIGH,
                message="'provider.url' must be a valid HTTP(S) URI.",
                path="$.provider.url",
                remediation="Set provider.url to a valid https:// URL.",
            )
        )
    did = provider.get("did")
    if did is not None and (not isinstance(did, str) or not did.startswith("did:")):
        findings.append(
            Finding(
                rule_id="NANDA003",
                layer="nanda",
                severity=Severity.MEDIUM,
                message="'provider.did' should use a W3C Decentralized Identifier (did:...).",
                path="$.provider.did",
                remediation="Use a valid DID such as did:web:example.com.",
            )
        )


def _validate_endpoints(
    endpoints: Any, findings: list[Finding]
) -> None:
    if not isinstance(endpoints, dict):
        findings.append(
            Finding(
                rule_id="NANDA004",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="'endpoints' must be an object containing a 'static' URI list.",
                path="$.endpoints",
                remediation="Define endpoints.static as a non-empty array of HTTPS URIs.",
            )
        )
        return
    static_list = endpoints.get("static")
    if not isinstance(static_list, list) or len(static_list) == 0:
        findings.append(
            Finding(
                rule_id="NANDA004",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="'endpoints.static' must be a non-empty array of URIs.",
                path="$.endpoints.static",
                remediation="Include at least one valid static endpoint URI.",
            )
        )
    else:
        for idx, ep in enumerate(static_list):
            if not is_valid_uri(ep, require_http_or_https=True):
                findings.append(
                    Finding(
                        rule_id="NANDA004",
                        layer="nanda",
                        severity=Severity.HIGH,
                        message=f"Static endpoint '{ep}' is not a valid HTTP(S) URI.",
                        path=f"$.endpoints.static[{idx}]",
                        remediation="Use a well-formed https:// endpoint URL.",
                    )
                )
            elif ep.startswith("http://") and not is_loopback_origin(ep):
                findings.append(
                    Finding(
                        rule_id="NANDA005",
                        layer="nanda",
                        severity=Severity.HIGH,
                        message=f"Non-loopback static endpoint '{ep}' uses insecure HTTP.",
                        path=f"$.endpoints.static[{idx}]",
                        remediation="Serve production agent endpoints over HTTPS.",
                    )
                )
    adaptive = endpoints.get("adaptive_resolver")
    if adaptive is not None:
        if not isinstance(adaptive, dict) or not is_valid_uri(
            adaptive.get("url"), require_http_or_https=True
        ):
            findings.append(
                Finding(
                    rule_id="NANDA006",
                    layer="nanda",
                    severity=Severity.MEDIUM,
                    message="'endpoints.adaptive_resolver.url' must be a valid HTTP(S) URI.",
                    path="$.endpoints.adaptive_resolver.url",
                    remediation="Provide a valid https:// adaptive resolver URL.",
                )
            )


def _validate_capabilities(
    capabilities: Any, findings: list[Finding]
) -> None:
    if not isinstance(capabilities, dict):
        findings.append(
            Finding(
                rule_id="NANDA007",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="'capabilities' must be an object with 'modalities' and 'authentication'.",
                path="$.capabilities",
                remediation="Declare capabilities.modalities and capabilities.authentication.",
            )
        )
        return
    modalities = capabilities.get("modalities")
    if not isinstance(modalities, list) or not all(isinstance(m, str) and m.strip() for m in modalities):
        findings.append(
            Finding(
                rule_id="NANDA007",
                layer="nanda",
                severity=Severity.HIGH,
                message="'capabilities.modalities' must be an array of strings.",
                path="$.capabilities.modalities",
                remediation="List supported modalities such as ['text', 'json'].",
            )
        )
    auth = capabilities.get("authentication")
    if not isinstance(auth, dict) or not isinstance(auth.get("methods"), list) or len(auth["methods"]) == 0:
        findings.append(
            Finding(
                rule_id="NANDA008",
                layer="nanda",
                severity=Severity.HIGH,
                message="'capabilities.authentication.methods' must be a non-empty array.",
                path="$.capabilities.authentication.methods",
                remediation="Specify supported auth methods (e.g., ['oidc'], ['byok'], or ['none']).",
            )
        )


def _validate_skills(skills: Any, findings: list[Finding]) -> None:
    if not isinstance(skills, list) or len(skills) == 0:
        findings.append(
            Finding(
                rule_id="NANDA009",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="'skills' must be a non-empty array with at least one skill.",
                path="$.skills",
                remediation="Add at least one skill object with id, description, inputModes, outputModes.",
            )
        )
        return
    seen_ids: set[str] = set()
    for idx, skill in enumerate(skills):
        spath = f"$.skills[{idx}]"
        if not isinstance(skill, dict):
            findings.append(
                Finding(
                    rule_id="NANDA009",
                    layer="nanda",
                    severity=Severity.CRITICAL,
                    message="Each skill entry must be an object.",
                    path=spath,
                    remediation="Replace non-object skill entry with a valid skill descriptor.",
                )
            )
            continue
        if _check_non_empty_str(skill, "id", findings, spath):
            sid = skill["id"]
            if sid in seen_ids:
                findings.append(
                    Finding(
                        rule_id="NANDA010",
                        layer="nanda",
                        severity=Severity.MEDIUM,
                        message=f"Duplicate skill id '{sid}'.",
                        path=f"{spath}.id",
                        remediation="Ensure every skill id in skills[] is unique.",
                    )
                )
            seen_ids.add(sid)
        _check_non_empty_str(skill, "description", findings, spath)
        for mode_field in ("inputModes", "outputModes"):
            modes = skill.get(mode_field)
            if not isinstance(modes, list) or len(modes) == 0:
                findings.append(
                    Finding(
                        rule_id="NANDA009",
                        layer="nanda",
                        severity=Severity.HIGH,
                        message=f"Skill missing non-empty '{mode_field}' array.",
                        path=f"{spath}.{mode_field}",
                        remediation=f"Provide at least one string in {mode_field}.",
                    )
                )
        latency = skill.get("latencyBudgetMs")
        if latency is not None and (not isinstance(latency, int) or isinstance(latency, bool) or latency < 0):
            findings.append(
                Finding(
                    rule_id="NANDA011",
                    layer="nanda",
                    severity=Severity.MEDIUM,
                    message="'latencyBudgetMs' must be a non-negative integer.",
                    path=f"{spath}.latencyBudgetMs",
                    remediation="Use an integer >= 0 for latencyBudgetMs.",
                )
            )
        max_tokens = skill.get("maxTokens")
        if max_tokens is not None and (not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens < 1):
            findings.append(
                Finding(
                    rule_id="NANDA011",
                    layer="nanda",
                    severity=Severity.MEDIUM,
                    message="'maxTokens' must be an integer >= 1.",
                    path=f"{spath}.maxTokens",
                    remediation="Use a positive integer for maxTokens.",
                )
            )


def _validate_optional_trust_blocks(
    doc: dict[str, Any], findings: list[Finding], now: datetime
) -> None:
    doc_url = doc.get("documentationUrl")
    if doc_url is not None and not is_valid_uri(doc_url, require_http_or_https=True):
        findings.append(
            Finding(
                rule_id="NANDA012",
                layer="nanda",
                severity=Severity.LOW,
                message="'documentationUrl' is not a valid HTTP(S) URI.",
                path="$.documentationUrl",
                remediation="Set documentationUrl to a valid https:// documentation page.",
            )
        )

    telemetry = doc.get("telemetry")
    if isinstance(telemetry, dict):
        sampling = telemetry.get("sampling")
        if sampling is not None and (
            isinstance(sampling, bool) or not isinstance(sampling, (int, float)) or not (0 <= sampling <= 1)
        ):
            findings.append(
                Finding(
                    rule_id="NANDA013",
                    layer="nanda",
                    severity=Severity.MEDIUM,
                    message="'telemetry.sampling' must be between 0 and 1.",
                    path="$.telemetry.sampling",
                    remediation="Set sampling rate in [0.0, 1.0].",
                )
            )
        metrics = telemetry.get("metrics")
        if isinstance(metrics, dict):
            err_rate = metrics.get("error_rate")
            if err_rate is not None and (
                isinstance(err_rate, bool) or not isinstance(err_rate, (int, float)) or not (0 <= err_rate <= 1)
            ):
                findings.append(
                    Finding(
                        rule_id="NANDA013",
                        layer="nanda",
                        severity=Severity.MEDIUM,
                        message="'telemetry.metrics.error_rate' must be between 0 and 1.",
                        path="$.telemetry.metrics.error_rate",
                        remediation="Set error_rate in [0.0, 1.0].",
                    )
                )

    cert = doc.get("certification")
    if isinstance(cert, dict):
        iss = parse_iso_datetime(cert.get("issuanceDate")) if cert.get("issuanceDate") else None
        exp = parse_iso_datetime(cert.get("expirationDate")) if cert.get("expirationDate") else None
        if cert.get("issuanceDate") and iss is None:
            findings.append(
                Finding(
                    rule_id="NANDA014",
                    layer="nanda",
                    severity=Severity.MEDIUM,
                    message="'certification.issuanceDate' is not a valid ISO-8601 date-time.",
                    path="$.certification.issuanceDate",
                    remediation="Use RFC 3339 timestamp, e.g., 2026-11-01T00:00:00Z.",
                )
            )
        if cert.get("expirationDate"):
            if exp is None:
                findings.append(
                    Finding(
                        rule_id="NANDA014",
                        layer="nanda",
                        severity=Severity.MEDIUM,
                        message="'certification.expirationDate' is not a valid ISO-8601 date-time.",
                        path="$.certification.expirationDate",
                        remediation="Use RFC 3339 timestamp, e.g., 2027-11-01T00:00:00Z.",
                    )
                )
            else:
                exp_utc = exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
                if exp_utc < now:
                    findings.append(
                        Finding(
                            rule_id="NANDA015",
                            layer="nanda",
                            severity=Severity.HIGH,
                            message="AgentFacts certification has expired.",
                            path="$.certification.expirationDate",
                            remediation="Renew certification or update expirationDate.",
                        )
                    )


def validate_agentfacts(doc: Any, *, now: datetime | None = None) -> list[Finding]:
    """Validate an MIT NANDA AgentFacts JSON document against schema and trust rules."""
    findings: list[Finding] = []
    if not isinstance(doc, dict):
        return [
            Finding(
                rule_id="NANDA000",
                layer="nanda",
                severity=Severity.CRITICAL,
                message="AgentFacts document must be a JSON object.",
                path="$",
                remediation="Provide a top-level JSON object conforming to agentfacts_schema.json.",
            )
        ]

    for key in ("id", "agent_name", "label", "description", "version"):
        _check_non_empty_str(doc, key, findings)

    agent_name = doc.get("agent_name")
    if isinstance(agent_name, str) and agent_name.strip() and not agent_name.startswith("urn:"):
        findings.append(
            Finding(
                rule_id="NANDA016",
                layer="nanda",
                severity=Severity.LOW,
                message="'agent_name' should use a URN identifier (e.g., urn:agent:org:name).",
                path="$.agent_name",
                remediation="Format agent_name as urn:agent:<org>:<slug>.",
            )
        )

    _validate_provider(doc.get("provider"), findings)
    _validate_endpoints(doc.get("endpoints"), findings)
    _validate_capabilities(doc.get("capabilities"), findings)
    _validate_skills(doc.get("skills"), findings)
    _validate_optional_trust_blocks(doc, findings, now or datetime.now(timezone.utc))

    return findings
