# AgentFacts & Open Agentic Web Trust Verifier

Cross-spec validator, shadow-egress drift auditor, and signed static registry compiler for **MIT Media Lab NANDA `AgentFacts`**, **Cognizant Open Agentic Web MVP Profile 0.3**, and **MCP server manifests**.

Built as an open-source MIT-licensed Python CLI and zero-key client-side Web Workbench that is itself a conforming, peer-callable Open Agentic Web site.

- Live Web Workbench: [https://lazy-idler.github.io/agentfacts-verifier/](https://lazy-idler.github.io/agentfacts-verifier/)
- Source Repository: [https://github.com/lazy-idler/agentfacts-verifier](https://github.com/lazy-idler/agentfacts-verifier)

## Why This Exists

Existing agent checkers inspect one JSON file in isolation. Real multi-agent sites ship five linked artifacts (`agentfacts.json`, `agent-manifest.json`, `<network>.network.json`, `links.json`, and `mcp.json`), creating silent cross-file contradictions:

1. Shadow egress occurs when `agent-manifest.json` sets `peer_policy.mode = "closed"`, yet `.network.json` or `links.json` calls an unlisted external origin.
2. Dangling peer links happen when a network references a symbolic peer name missing from `links.json`.
3. Auth and capability drift appears when `agentfacts.json` advertises `oauth2` or `oidc`, while `mcp.json` leaves `authentication.required = false`.
4. Private-context (`sly_data`) wildcards let an agent forward `*` downstream, breaking deny-by-default isolation.
5. Unbounded graphs and unresolved substitutions introduce cycles in `tools[]`, missing `max_steps`, unexpanded `${VAR}` HOCON placeholders, or missing SRI digests on `coded_tools`.

`agentfacts-verifier` audits all five artifacts together, scores compliance from `0` to `100`, detects tampering with canonical SHA-256 + HMAC-SHA256 / Web Crypto ECDSA P-256 signatures, and compiles static `registry-directory.json` catalogs.

## Architecture

```mermaid
flowchart LR
    A[agentfacts.json] --> V[5-Layer Verifier Engine]
    B[agent-manifest.json] --> V
    C[network.json] --> V
    D[links.json] --> V
    E[mcp.json] --> V
    V --> R1[Score 0-100 & Grade A-F]
    V --> R2[Cross-Spec Drift Findings]
    V --> R3[SHA-256 + HMAC / ECDSA P-256 Registry]
    R3 --> W[Static GitHub Pages Web UI & Action Bridge]
```

## Validation Rule Families

| Layer | Rule Range | What It Checks |
| --- | --- | --- |
| MIT NANDA AgentFacts | `NANDA001`–`NANDA016` | Required Draft-07 schema fields, URN `agent_name`, `did:` provider IDs, HTTPS endpoints, skill uniqueness, telemetry bounds, certification expiration |
| Open Agentic Web MVP 0.3 | `OAW001`–`OAW020` | `networks[]`, `front_man` target existence, `max_steps` bounds, DFS delegation cycle detection, unresolved `${VAR}` / `include`, `coded_tools` SRI integrity, `links.json` URIs |
| MCP Hygiene | `MCP001`–`MCP009` | Embedded credential patterns, non-loopback HTTP URLs, `inputSchema` objects, confirmation gates on execution tools, wildcard scopes, estimated token footprint |
| Cross-Artifact Drift | `DRIFT001`–`DRIFT008` | Public secret leaks, dangling `links.json` aliases, denied or unlisted peer origins, prompt-injection instruction lures, `sly_data` wildcards, endpoint/auth mismatches |

## Quickstart (Python CLI)

Requires Python 3.10 or newer with zero third-party runtime dependencies.

```bash
pip install -e .
```

Run a full 5-layer audit on the included bundles:

```bash
agentfacts-verifier audit examples/conforming_bundle
agentfacts-verifier audit examples/drifted_bundle
```

Compile and verify a signed static registry directory:

```bash
agentfacts-verifier compile-registry docs examples/conforming_bundle \
  --out docs/registry-directory.json \
  --signing-key "replace-with-local-secret"

agentfacts-verifier verify-registry docs/registry-directory.json \
  --signing-key "replace-with-local-secret"
```

Scaffold a new conforming starter bundle and serve it locally with CORS enabled:

```bash
agentfacts-verifier scaffold ./my_agent_site --slug my-agent --origin https://example.org
agentfacts-verifier serve --dir docs --port 8787
```

## Conforming Open Agentic Web Site (`docs/`)

The `docs/` directory runs a zero-key browser workbench and publishes all Open Agentic Web MVP Profile 0.3 artifacts at its root:

- [`docs/agentfacts.json`](docs/agentfacts.json) (MIT NANDA descriptor)
- [`docs/agent-manifest.json`](docs/agent-manifest.json) (OAW MVP 0.3 manifest)
- [`docs/agentfacts_verifier.network.json`](docs/agentfacts_verifier.network.json) (3-agent Neuro SAN network)
- [`docs/links.json`](docs/links.json) and [`docs/mcp.json`](docs/mcp.json)
- [`docs/site-actions.js`](docs/site-actions.js) and [`docs/bridge/action-bridge.html`](docs/bridge/action-bridge.html)
- [`docs/.well-known/agent-card.json`](docs/.well-known/agent-card.json) and [`docs/.well-known/nsdeploy.json`](docs/.well-known/nsdeploy.json)

## Verification Results

Observed local test and CLI output:

```text
$ pytest -v
18 passed in 0.14s

$ python -m agentfacts_verifier audit examples/conforming_bundle
[conforming_bundle] Score: 100/100 (Grade A) | Passed: True
Artifacts: agentfacts.json, agent-manifest.json, network.json, links.json, mcp.json
Findings -> critical=0 high=0 medium=0 low=0 info=0

$ python -m agentfacts_verifier audit examples/drifted_bundle
[drifted_bundle] Score: 0/100 (Grade F) | Passed: False
Artifacts: agentfacts.json, agent-manifest.json, network.json, links.json, mcp.json
Findings -> critical=2 high=11 medium=1 low=1 info=0
```

## License

MIT License. Copyright (c) 2026 lazy-idler.
