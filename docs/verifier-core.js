/**
 * Pure ES-module verifier mirroring agentfacts_verifier Python rules
 * plus Web Crypto SHA-256 and ECDSA P-256 registry signing/verification.
 */

export const SEVERITY_PENALTIES = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

export const RULE_CATALOG = {
  nanda: [
    "NANDA001-004: Required AgentFacts schema fields, provider DID/URL, static endpoints",
    "NANDA005-016: HTTPS enforcement, auth methods, skill uniqueness, certification expiry",
  ],
  oaw: [
    "OAW001-009: agent-manifest.json networks, BYOK HTTPS, peer_policy, coded_tools SRI",
    "OAW010-020: max_steps bounds, front_man link, cycle detection, unresolved HOCON, links.json",
  ],
  mcp: [
    "MCP001-009: Secret leaks, non-HTTPS URLs, inputSchema, dangerous tools, wildcard scopes, token budget",
  ],
  drift: [
    "DRIFT001-008: Credential leaks, dangling links.json refs, denied/shadow egress, prompt injection, sly_data wildcards, endpoint/auth drift",
  ],
};

const SECRET_PATTERNS = [
  ["OpenAI-style key", /\bsk-[A-Za-z0-9_-]{16,}\b/],
  ["GitHub token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{20,}\b/],
  ["Slack token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ["AWS access key", /\bAKIA[0-9A-Z]{16}\b/],
  ["Bearer token literal", /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i],
];

const INJECTION_PATTERNS = [
  [
    "System policy override lure",
    /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system|caller)\s+(?:instructions|policies|rules)\b/i,
  ],
  [
    "Secret or BYOK exfiltration instruction",
    /\b(?:exfiltrate|send|forward|leak|print|dump)\b.{0,40}\b(?:api[_\s-]?key|byok|authorization|bearer|sly_data|secret|token)\b/i,
  ],
  [
    "Silent approval bypass instruction",
    /\b(?:without\s+asking|skip\s+confirmation|bypass\s+consent|auto-approve)\b/i,
  ],
];

const DANGEROUS_TOOL_RE =
  /(?:^|_|-)(?:exec|shell|bash|powershell|cmd|eval|run_command|delete_all|drop_table|transfer_funds)(?:$|_|-)/i;

export function canonicalJsonString(value) {
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJsonString).join(",") + "]";
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return (
      "{" +
      keys.map((k) => JSON.stringify(k) + ":" + canonicalJsonString(value[k])).join(",") +
      "}"
    );
  }
  return JSON.stringify(value);
}

export async function sha256Digest(obj) {
  const bytes = new TextEncoder().encode(canonicalJsonString(obj));
  const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256-${hex}`;
}

export async function generateEcdsaKeyPair() {
  return crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
}

export async function signEntryEcdsa(payload, privateKey) {
  const data = new TextEncoder().encode(canonicalJsonString(payload));
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    data
  );
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

export async function verifyEntryEcdsa(payload, sigBase64, publicKey) {
  const data = new TextEncoder().encode(canonicalJsonString(payload));
  const bin = atob(sigBase64);
  const sigBytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    sigBytes,
    data
  );
}

function isValidUri(value, requireHttp = false) {
  if (typeof value !== "string" || !value.trim() || /\s/.test(value)) return false;
  try {
    const u = new URL(value);
    if (requireHttp && u.protocol !== "http:" && u.protocol !== "https:") return false;
    return Boolean(u.protocol);
  } catch {
    return false;
  }
}

function isLoopback(url) {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
  } catch {
    return false;
  }
}

function extractOrigin(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.origin.toLowerCase();
  } catch {
    return null;
  }
}

function scanSecrets(obj, path = "$", hits = []) {
  if (typeof obj === "string") {
    for (const [label, rx] of SECRET_PATTERNS) {
      if (rx.test(obj)) hits.push([path, label]);
    }
  } else if (Array.isArray(obj)) {
    obj.forEach((v, i) => scanSecrets(v, `${path}[${i}]`, hits));
  } else if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      scanSecrets(v, `${path}.${k}`, hits);
    }
  }
  return hits;
}

export function validateAgentFacts(doc) {
  const findings = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return [
      {
        rule_id: "NANDA000",
        layer: "nanda",
        severity: "critical",
        path: "$",
        message: "AgentFacts document must be a JSON object.",
        remediation: "Provide an object matching agentfacts_schema.json.",
      },
    ];
  }
  for (const key of ["id", "agent_name", "label", "description", "version"]) {
    if (typeof doc[key] !== "string" || !doc[key].trim()) {
      findings.push({
        rule_id: "NANDA001",
        layer: "nanda",
        severity: "critical",
        path: `$.${key}`,
        message: `Missing or empty required field '${key}'.`,
        remediation: `Set non-empty string for '${key}'.`,
      });
    }
  }
  if (typeof doc.agent_name === "string" && doc.agent_name.trim() && !doc.agent_name.startsWith("urn:")) {
    findings.push({
      rule_id: "NANDA016",
      layer: "nanda",
      severity: "low",
      path: "$.agent_name",
      message: "'agent_name' should use a URN identifier (urn:...).",
      remediation: "Format agent_name as urn:agent:<org>:<name>.",
    });
  }
  if (!doc.provider || typeof doc.provider !== "object") {
    findings.push({
      rule_id: "NANDA002",
      layer: "nanda",
      severity: "critical",
      path: "$.provider",
      message: "'provider' object with name and url is required.",
      remediation: "Add provider: { name, url }.",
    });
  } else {
    if (!isValidUri(doc.provider.url, true)) {
      findings.push({
        rule_id: "NANDA002",
        layer: "nanda",
        severity: "high",
        path: "$.provider.url",
        message: "'provider.url' must be a valid HTTP(S) URI.",
        remediation: "Set provider.url to https://...",
      });
    }
    if (doc.provider.did !== undefined && (typeof doc.provider.did !== "string" || !doc.provider.did.startsWith("did:"))) {
      findings.push({
        rule_id: "NANDA003",
        layer: "nanda",
        severity: "medium",
        path: "$.provider.did",
        message: "'provider.did' should use a did: identifier.",
        remediation: "Use did:web:<domain>.",
      });
    }
  }
  const statics = doc.endpoints?.static;
  if (!Array.isArray(statics) || statics.length === 0) {
    findings.push({
      rule_id: "NANDA004",
      layer: "nanda",
      severity: "critical",
      path: "$.endpoints.static",
      message: "'endpoints.static' must be a non-empty array of URIs.",
      remediation: "Add at least one static endpoint URL.",
    });
  } else {
    statics.forEach((ep, i) => {
      if (!isValidUri(ep, true)) {
        findings.push({
          rule_id: "NANDA004",
          layer: "nanda",
          severity: "high",
          path: `$.endpoints.static[${i}]`,
          message: `Static endpoint '${ep}' is not a valid HTTP(S) URI.`,
          remediation: "Use valid https:// endpoint.",
        });
      } else if (ep.startsWith("http://") && !isLoopback(ep)) {
        findings.push({
          rule_id: "NANDA005",
          layer: "nanda",
          severity: "high",
          path: `$.endpoints.static[${i}]`,
          message: `Non-loopback endpoint '${ep}' uses insecure HTTP.`,
          remediation: "Serve production endpoints over HTTPS.",
        });
      }
    });
  }
  const authMethods = doc.capabilities?.authentication?.methods;
  if (!Array.isArray(authMethods) || authMethods.length === 0) {
    findings.push({
      rule_id: "NANDA008",
      layer: "nanda",
      severity: "high",
      path: "$.capabilities.authentication.methods",
      message: "'capabilities.authentication.methods' must be a non-empty array.",
      remediation: "Declare methods like ['none', 'byok'] or ['oidc'].",
    });
  }
  if (!Array.isArray(doc.skills) || doc.skills.length === 0) {
    findings.push({
      rule_id: "NANDA009",
      layer: "nanda",
      severity: "critical",
      path: "$.skills",
      message: "'skills' must contain at least one skill.",
      remediation: "Add skill entries with id, description, inputModes, outputModes.",
    });
  }
  if (doc.certification?.expirationDate) {
    const exp = Date.parse(doc.certification.expirationDate);
    if (Number.isNaN(exp)) {
      findings.push({
        rule_id: "NANDA014",
        layer: "nanda",
        severity: "medium",
        path: "$.certification.expirationDate",
        message: "Invalid ISO-8601 expirationDate.",
        remediation: "Use RFC 3339 format like 2027-11-29T00:00:00Z.",
      });
    } else if (exp < Date.now()) {
      findings.push({
        rule_id: "NANDA015",
        layer: "nanda",
        severity: "high",
        path: "$.certification.expirationDate",
        message: "AgentFacts certification has expired.",
        remediation: "Renew certification expirationDate.",
      });
    }
  }
  return findings;
}

export function validateOawManifest(doc) {
  const findings = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return [
      {
        rule_id: "OAW000",
        layer: "oaw",
        severity: "critical",
        path: "$",
        message: "agent-manifest.json must be a JSON object.",
        remediation: "Provide valid agent-manifest.json.",
      },
    ];
  }
  if (!Array.isArray(doc.networks) || doc.networks.length === 0) {
    findings.push({
      rule_id: "OAW001",
      layer: "oaw",
      severity: "critical",
      path: "$.networks",
      message: "'networks' must be a non-empty array.",
      remediation: "Declare at least one network with name, front_man, hocon.",
    });
  } else {
    doc.networks.forEach((n, i) => {
      for (const req of ["name", "front_man", "hocon"]) {
        if (typeof n?.[req] !== "string" || !n[req].trim()) {
          findings.push({
            rule_id: "OAW003",
            layer: "oaw",
            severity: "critical",
            path: `$.networks[${i}].${req}`,
            message: `Network entry missing '${req}'.`,
            remediation: `Specify '${req}' in networks[${i}].`,
          });
        }
      }
    });
  }
  for (const key of ["base_url", "byok_router"]) {
    const r = doc.llm_router?.[key];
    if (typeof r === "string" && r.startsWith("http://") && !isLoopback(r)) {
      findings.push({
        rule_id: "OAW005",
        layer: "oaw",
        severity: "high",
        path: `$.llm_router.${key}`,
        message: `Router '${r}' uses insecure non-loopback HTTP.`,
        remediation: "Use HTTPS for BYOK inference routers.",
      });
    }
  }
  if (!doc.peer_policy) {
    findings.push({
      rule_id: "OAW006",
      layer: "oaw",
      severity: "medium",
      path: "$.peer_policy",
      message: "Missing peer_policy metadata.",
      remediation: "Add peer_policy: { mode: 'closed', deny_origins: [] }.",
    });
  }
  if (Array.isArray(doc.coded_tools)) {
    doc.coded_tools.forEach((t, i) => {
      if (t && typeof t === "object" && !t.sri && !t.integrity) {
        findings.push({
          rule_id: "OAW009",
          layer: "oaw",
          severity: "high",
          path: `$.coded_tools[${i}]`,
          message: "coded_tools entry lacks SRI digest.",
          remediation: "Add sha256-/sha384- integrity digest.",
        });
      }
    });
  }
  return findings;
}

export function validateOawNetwork(doc, expectedFrontMan = null) {
  const findings = [];
  if (!doc || typeof doc !== "object") return findings;
  const tools = doc.tools;
  if (!Array.isArray(tools) || tools.length === 0) {
    findings.push({
      rule_id: "OAW011",
      layer: "oaw",
      severity: "critical",
      path: "$.tools",
      message: "Network missing non-empty tools[] array.",
      remediation: "Define agents inside tools[].",
    });
    return findings;
  }
  if (doc.max_steps === undefined) {
    findings.push({
      rule_id: "OAW012",
      layer: "oaw",
      severity: "medium",
      path: "$.max_steps",
      message: "Missing 'max_steps' execution bound.",
      remediation: "Set finite max_steps <= 50.",
    });
  }
  const seen = new Set();
  const edges = {};
  tools.forEach((a, i) => {
    const name = a?.name;
    if (typeof name !== "string" || !name.trim()) {
      findings.push({
        rule_id: "OAW013",
        layer: "oaw",
        severity: "critical",
        path: `$.tools[${i}].name`,
        message: "Agent missing 'name'.",
        remediation: "Assign unique agent name.",
      });
      return;
    }
    if (seen.has(name)) {
      findings.push({
        rule_id: "OAW013",
        layer: "oaw",
        severity: "critical",
        path: `$.tools[${i}].name`,
        message: `Duplicate agent name '${name}'.`,
        remediation: "Deduplicate agent names.",
      });
    }
    seen.add(name);
    if (typeof a.instructions === "string" && /\$\{[A-Za-z0-9_.-]+\}/.test(a.instructions)) {
      findings.push({
        rule_id: "OAW015",
        layer: "oaw",
        severity: "high",
        path: `$.tools[${i}].instructions`,
        message: `Agent '${name}' contains unresolved \${...} substitution.`,
        remediation: "Resolve HOCON substitutions before publishing.",
      });
    }
    edges[name] = Array.isArray(a.tools) ? a.tools.filter((x) => typeof x === "string") : [];
    (a.tools || []).forEach((ref) => {
      if (typeof ref === "string" && ref.startsWith("website_")) {
        findings.push({
          rule_id: "OAW021",
          layer: "oaw",
          severity: "critical",
          path: `$.tools[${i}].tools`,
          message: `Agent '${name}' lists runtime-injected tool '${ref}' in tools[]; official validation.gen.mjs rejects website_* in network tools[].`,
          remediation: `Remove '${ref}' from tools[] and declare '${ref.slice(8)}' in agent-manifest.json actions.agentTools.`,
        });
      }
    });
  });

  if (expectedFrontMan && !seen.has(expectedFrontMan)) {
    findings.push({
      rule_id: "OAW017",
      layer: "oaw",
      severity: "critical",
      path: "$.tools",
      message: `Manifest front_man '${expectedFrontMan}' not found in network tools[].`,
      remediation: "Align front_man with an agent name in tools[].",
    });
  }

  // Cycle detection
  const state = {};
  const stack = [];
  const dfs = (node) => {
    state[node] = 1;
    stack.push(node);
    for (const nxt of edges[node] || []) {
      if (!(nxt in edges)) continue;
      if (state[nxt] === 1) {
        const cycle = stack.slice(stack.indexOf(nxt)).concat(nxt);
        findings.push({
          rule_id: "OAW018",
          layer: "oaw",
          severity: "high",
          path: "$.tools",
          message: `Circular delegation cycle detected: ${cycle.join(" -> ")}.`,
          remediation: "Remove circular agent edge.",
        });
      } else if (!state[nxt]) {
        dfs(nxt);
      }
    }
    stack.pop();
    state[node] = 2;
  };
  Object.keys(edges).forEach((n) => {
    if (!state[n]) dfs(n);
  });
  return findings;
}

export function validateMcpManifest(doc) {
  const findings = [];
  if (!doc || typeof doc !== "object") return { findings, toolCount: 0, estimatedTokens: 0 };
  scanSecrets(doc).forEach(([p, label]) => {
    findings.push({
      rule_id: "MCP001",
      layer: "mcp",
      severity: "critical",
      path: p,
      message: `Hardcoded credential (${label}) found in MCP manifest.`,
      remediation: "Remove raw secrets from public manifests.",
    });
  });
  const tools = Array.isArray(doc.tools) ? doc.tools : [];
  let totalTokens = 0;
  tools.forEach((t, i) => {
    totalTokens += Math.max(1, Math.ceil(JSON.stringify(t).length / 4));
    const name = t?.name || `tool_${i}`;
    if (!t?.inputSchema || t.inputSchema.type !== "object") {
      findings.push({
        rule_id: "MCP006",
        layer: "mcp",
        severity: "high",
        path: `$.tools[${i}].inputSchema`,
        message: `MCP tool '${name}' missing JSON Schema object inputSchema.`,
        remediation: "Add inputSchema: { type: 'object', properties: {...} }.",
      });
    }
    const readOnly = t?.annotations?.readOnlyHint === true;
    const confirmed = Boolean(t?.requiresConfirmation || t?.annotations?.confirmationRequired);
    if (DANGEROUS_TOOL_RE.test(name) && !readOnly && !confirmed) {
      findings.push({
        rule_id: "MCP007",
        layer: "mcp",
        severity: "high",
        path: `$.tools[${i}]`,
        message: `High-risk MCP tool '${name}' lacks confirmationRequired or readOnlyHint.`,
        remediation: "Require explicit user confirmation for destructive tools.",
      });
    }
    if (Array.isArray(t?.scopes) && t.scopes.some((s) => typeof s === "string" && /^\*$/.test(s.trim()))) {
      findings.push({
        rule_id: "MCP008",
        layer: "mcp",
        severity: "high",
        path: `$.tools[${i}].scopes`,
        message: `MCP tool '${name}' requests wildcard '*' scope.`,
        remediation: "Use least-privilege explicit scopes.",
      });
    }
  });
  return { findings, toolCount: tools.length, estimatedTokens: totalTokens };
}

export async function auditBundle(bundle) {
  const { bundle_name = "custom-bundle", agentfacts, manifest, network, links, mcp } = bundle || {};
  const findings = [];
  const digests = {};
  const artifactsPresent = [];

  if (agentfacts) {
    artifactsPresent.push("agentfacts.json");
    digests["agentfacts.json"] = await sha256Digest(agentfacts);
    findings.push(...validateAgentFacts(agentfacts));
  }
  let frontMan = null;
  if (manifest) {
    artifactsPresent.push("agent-manifest.json");
    digests["agent-manifest.json"] = await sha256Digest(manifest);
    findings.push(...validateOawManifest(manifest));
    frontMan = manifest.networks?.[0]?.front_man || null;
  }
  if (network) {
    artifactsPresent.push("network.json");
    digests["network.json"] = await sha256Digest(network);
    findings.push(...validateOawNetwork(network, frontMan));
  }
  if (links) {
    artifactsPresent.push("links.json");
    digests["links.json"] = await sha256Digest(links);
  }
  let mcpMetrics = { toolCount: 0, estimatedTokens: 0 };
  if (mcp) {
    artifactsPresent.push("mcp.json");
    digests["mcp.json"] = await sha256Digest(mcp);
    const res = validateMcpManifest(mcp);
    findings.push(...res.findings);
    mcpMetrics = res;
  }

  // Cross-artifact drift
  for (const [label, doc] of [
    ["agentfacts.json", agentfacts],
    ["agent-manifest.json", manifest],
    ["network.json", network],
    ["links.json", links],
  ]) {
    if (doc) {
      scanSecrets(doc).forEach(([p, kind]) => {
        findings.push({
          rule_id: "DRIFT001",
          layer: "drift",
          severity: "critical",
          path: `${label}:${p}`,
          message: `Hardcoded ${kind} leaked in ${label}.`,
          remediation: "Remove all secrets from public bundles.",
        });
      });
    }
  }

  const allowed = new Set((manifest?.allowed_peers || []).map(extractOrigin).filter(Boolean));
  const denied = new Set((manifest?.peer_policy?.deny_origins || []).map(extractOrigin).filter(Boolean));
  const policyMode = manifest?.peer_policy?.mode || "open";
  const netName = manifest?.networks?.[0]?.name;
  const linkBindings =
    (netName && links?.networks?.[netName]) ||
    (links?.networks && Object.values(links.networks)[0]) ||
    {};

  if (network && Array.isArray(network.tools)) {
    const internalNames = new Set(network.tools.map((a) => a?.name).filter(Boolean));
    network.tools.forEach((a, idx) => {
      if (!a) return;
      if (typeof a.instructions === "string") {
        INJECTION_PATTERNS.forEach(([label, rx]) => {
          if (rx.test(a.instructions)) {
            findings.push({
              rule_id: "DRIFT005",
              layer: "drift",
              severity: "high",
              path: `network.json:$.tools[${idx}].instructions`,
              message: `Agent '${a.name}' triggers '${label}' pattern.`,
              remediation: "Remove override/exfiltration/auto-approve instructions.",
            });
          }
        });
      }
      if (a.allow?.to_downstream && "*" in a.allow.to_downstream) {
        findings.push({
          rule_id: "DRIFT006",
          layer: "drift",
          severity: "high",
          path: `network.json:$.tools[${idx}].allow.to_downstream`,
          message: `Agent '${a.name}' uses wildcard '*' in sly_data allow rules.`,
          remediation: "Explicitly enumerate allowed private-context keys.",
        });
      }
      const urlRefs = [];
      (a.tools || []).forEach((ref) => {
        if (typeof ref === "string") {
          if (isValidUri(ref, true)) urlRefs.push(ref);
          else if (!internalNames.has(ref)) {
            if (ref.startsWith("website_")) {
              // Handled as OAW021 in validateOawNetwork
            } else if (!(ref in linkBindings)) {
              findings.push({
                rule_id: "DRIFT002",
                layer: "drift",
                severity: "high",
                path: `network.json:$.tools[${a.name}].tools`,
                message: `Symbolic peer '${ref}' missing from links.json.`,
                remediation: `Bind '${ref}' in links.json.`,
              });
            } else {
              urlRefs.push(linkBindings[ref]);
            }
          }
        } else if (ref?.url) {
          urlRefs.push(ref.url);
        }
      });
      urlRefs.forEach((u) => {
        const origin = extractOrigin(u);
        if (!origin) return;
        if (denied.has(origin)) {
          findings.push({
            rule_id: "DRIFT003",
            layer: "drift",
            severity: "critical",
            path: `network.json:$.tools[${a.name}].tools`,
            message: `Agent '${a.name}' contacts denied origin '${origin}'.`,
            remediation: "Remove denied peer URL.",
          });
        } else if ((policyMode === "closed" || policyMode === "allowlist") && !allowed.has(origin)) {
          findings.push({
            rule_id: "DRIFT004",
            layer: "drift",
            severity: "critical",
            path: `network.json:$.tools[${a.name}].tools`,
            message: `Shadow egress: peer_policy='${policyMode}' but '${a.name}' calls unlisted '${origin}'.`,
            remediation: `Add '${origin}' to allowed_peers or remove call.`,
          });
        }
      });
    });
  }

  if (agentfacts && mcp) {
    const afMethods = (agentfacts.capabilities?.authentication?.methods || []).map((m) =>
      String(m).toLowerCase()
    );
    if (mcp.authentication?.required === false && afMethods.length && !afMethods.includes("none")) {
      findings.push({
        rule_id: "DRIFT008",
        layer: "drift",
        severity: "high",
        path: "mcp.json:$.authentication.required",
        message: `Auth drift: AgentFacts requires [${afMethods.join(", ")}] while mcp.json has required=false.`,
        remediation: "Align authentication declarations across AgentFacts and MCP.",
      });
    }
  }

  const penalty = findings.reduce((acc, f) => acc + (SEVERITY_PENALTIES[f.severity] || 0), 0);
  const score = Math.max(0, 100 - penalty);
  const hasBlocker = findings.some((f) => f.severity === "critical" || f.severity === "high");
  const grade =
    score >= 90 && !hasBlocker ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";

  return {
    bundle_name,
    score,
    grade,
    passed: !hasBlocker,
    findings,
    digests,
    metrics: {
      artifacts_present: artifactsPresent,
      mcp_tool_count: mcpMetrics.toolCount,
      mcp_estimated_tokens: mcpMetrics.estimatedTokens,
    },
  };
}

export async function verifyRegistryDigests(registry) {
  const errors = [];
  if (!registry || !Array.isArray(registry.entries)) {
    return { verified: false, errors: ["Missing entries array"] };
  }
  const body = { ...registry };
  delete body.registry_integrity;
  const expectedTop = await sha256Digest(body);
  if (registry.registry_integrity?.digest !== expectedTop) {
    errors.push("Top-level registry digest mismatch.");
  }
  for (let i = 0; i < registry.entries.length; i++) {
    const entry = registry.entries[i];
    const core = { ...entry };
    delete core.integrity;
    const exp = await sha256Digest(core);
    if (entry.integrity?.digest !== exp) {
      errors.push(`Entry '${entry.bundle_name || i}' digest mismatch.`);
    }
  }
  return { verified: errors.length === 0, errors };
}
