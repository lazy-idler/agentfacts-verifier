import { auditBundle, verifyRegistryDigests, RULE_CATALOG } from "../verifier-core.js";

function parseJsonOrObj(val) {
  if (typeof val === "string" && val.trim()) return JSON.parse(val);
  return val;
}

/**
 * Exposes read-only verification tools across origins using the official
 * nsdeploy-actions-v1 MessageChannel bridge protocol.
 */
export class BridgeActions {
  static CALLERS = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_verifier_capabilities",
      description: "Return supported validation rule families across NANDA AgentFacts, OAW MVP 0.3, MCP, and Cross-Spec Drift. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: async () => ({ ok: true, rules: RULE_CATALOG }),
    });

    actions.register({
      name: "audit_bundle_json",
      description: "Audit a JSON bundle string containing agentfacts, manifest, network, links, and mcp objects. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["bundle_json"],
        properties: {
          bundle_json: {
            type: "string",
            description: "JSON string with optional keys: bundle_name, agentfacts, manifest, network, links, mcp.",
          },
        },
      },
      execute: async (args) => {
        const parsed = parseJsonOrObj(args?.bundle_json);
        return { ok: true, report: await auditBundle(parsed || {}) };
      },
    });

    actions.register({
      name: "verify_registry_json",
      description: "Verify SHA-256 canonical JSON digests in a static registry-directory.json string. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["registry_json"],
        properties: {
          registry_json: {
            type: "string",
            description: "JSON string of a compiled static registry-directory.json document.",
          },
        },
      },
      execute: async (args) => {
        const parsed = parseJsonOrObj(args?.registry_json);
        return { ok: true, verification: await verifyRegistryDigests(parsed) };
      },
    });
  }
}

export const registerActions = BridgeActions.registerActions;
