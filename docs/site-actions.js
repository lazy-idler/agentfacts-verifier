import { auditBundle, verifyRegistryDigests, RULE_CATALOG } from "./verifier-core.js";

function parseJsonOrObj(val) {
  if (typeof val === "string" && val.trim()) return JSON.parse(val);
  return val;
}

/**
 * Registers same-origin site actions with the official nsdeploy browser runtime.
 */
export class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_verifier_capabilities",
      description: "Return supported validation rule families across NANDA AgentFacts, OAW MVP 0.3, MCP, and Drift.",
      effect: "read",
      callerOrigins: ["*"],
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: async () => ({ ok: true, rules: RULE_CATALOG }),
    });

    actions.register({
      name: "audit_bundle_json",
      description: "Audit a JSON bundle string containing agentfacts, manifest, network, links, and mcp objects.",
      effect: "read",
      callerOrigins: ["*"],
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
      description: "Verify SHA-256 canonical JSON digests in a static registry-directory.json string.",
      effect: "read",
      callerOrigins: ["*"],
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

export const registerActions = SiteActions.registerActions;
