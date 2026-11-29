import { auditBundle, verifyRegistryDigests, RULE_CATALOG } from "./verifier-core.js";

/**
 * Registers deterministic read-only verification actions with an Open Agentic Web browser runtime.
 */
export class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_verifier_capabilities",
      description: "Return supported validation rule families across NANDA AgentFacts, OAW MVP 0.3, MCP, and Drift.",
      effect: "read",
      inputSchema: { type: "object", properties: {} },
      execute: async () => ({ ok: true, rules: RULE_CATALOG }),
    });

    actions.register({
      name: "audit_bundle_json",
      description: "Audit a bundle of AgentFacts, OAW manifest, network graph, links.json, and MCP manifest.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          bundle_name: { type: "string" },
          agentfacts: { type: "object" },
          manifest: { type: "object" },
          network: { type: "object" },
          links: { type: "object" },
          mcp: { type: "object" },
        },
      },
      execute: async (args) => ({ ok: true, report: await auditBundle(args || {}) }),
    });

    actions.register({
      name: "verify_registry_json",
      description: "Verify SHA-256 canonical JSON digests in a static registry-directory.json.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: { registry: { type: "object" } },
        required: ["registry"],
      },
      execute: async (args) => ({
        ok: true,
        verification: await verifyRegistryDigests(args?.registry),
      }),
    });
  }
}
