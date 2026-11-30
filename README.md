# AgentFacts & OAW Red-Team Surgeon (`v2.0`)

Stage-1-compliant **Open Agentic Web MVP 0.3** site, **Confused-Deputy & 140-Char Consent-Smuggling Sandbox**, **Visitor BYOK Wallet Circuit-Breaker**, and **1-Click Auto-Hardening Patch Surgeon** with full **MIT NANDA `AgentFacts`** and **MCP** cross-spec auditing.

- Live Web Workbench: [https://lazy-idler.github.io/agentfacts-verifier/](https://lazy-idler.github.io/agentfacts-verifier/)
- Source Repository: [https://github.com/lazy-idler/agentfacts-verifier](https://github.com/lazy-idler/agentfacts-verifier)

## What Changed in `v2.0`

1. Official Stage-1 browser runtime (`docs/runtime/`, Apache-2.0 via `cognizant-ai-labs/agentic-web`) boots directly in the page and connects `site-actions.js` tools alongside `nsdeploy-actions-v1` `MessageChannel` bridging in `docs/bridge/action-bridge.html`.
2. Strict `OAW021` network validation rejects runtime-injected `website_*` strings misplaced inside `.network.json` `tools[]` (matching `validation.gen.mjs` with zero false-positive bypasses).
3. Engine 1 simulates 140-char consent-card truncation smuggling (`REDTEAM001`) and indirect `read -> write` confused-deputy injection (`REDTEAM002`) with zero API key required.
4. Engine 2 models worst-case visitor BYOK wallet amplification (`max_steps * (1 + hops * fanout)`) and trips configurable `max_hops`, `max_prompt_chars`, and `max_est_usd` circuit breakers before inference burns funds.
5. Engine 3 exports drop-in hardened patches (`agent-manifest.hardened.json`, `network.hardened.json`, `bridge-actions.hardened.js`) that upgrade unguarded `write` actions to `irreversible`, remove `website_*` tools, strip `sly_data` wildcards, and lock down `peer_policy`.

## Architecture

```mermaid
flowchart LR
    B[5-Artifact Bundle] --> V[5-Layer Verifier: NANDA + OAW + MCP + Drift]
    V --> E1[Engine 1: 140-Char Smuggling & Confused-Deputy]
    V --> E2[Engine 2: BYOK Wallet Circuit-Breaker]
    V --> E3[Engine 3: 1-Click Auto-Hardening Surgeon]
    V --> R[Web Crypto ECDSA P-256 & HMAC Registry]
    RT[Official nsdeploy Runtime & MessageChannel Bridge] --> B
```

## Validation & Red-Team Rule Families

| Layer | Rule Range | What It Checks |
| --- | --- | --- |
| MIT NANDA AgentFacts | `NANDA001`–`NANDA016` | Required Draft-07 schema fields, URN `agent_name`, `did:` provider IDs, HTTPS endpoints, skill uniqueness, telemetry bounds, certification expiration |
| Open Agentic Web MVP 0.3 | `OAW001`–`OAW021` | `networks[]`, `front_man` target existence, `max_steps` bounds, DFS cycle detection, unresolved `${VAR}`/`include`, `coded_tools` SRI, `links.json`, strict `website_*` rejection (`OAW021`) |
| MCP Hygiene | `MCP001`–`MCP009` | Embedded credential patterns, non-loopback HTTP URLs, `inputSchema` objects, confirmation gates on execution tools, wildcard scopes, estimated token footprint |
| Cross-Artifact Drift | `DRIFT001`–`DRIFT008` | Public secret leaks, dangling `links.json` aliases, denied or unlisted peer origins, prompt-injection instruction lures, `sly_data` wildcards, endpoint/auth mismatches |
| Confused-Deputy Red-Team | `REDTEAM001`–`REDTEAM002` | Payload smuggling past 140-char consent-card preview and indirect `read -> write` action escalation |

## Quickstart (Python CLI)

Requires Python 3.10 or newer with zero third-party runtime dependencies.

```bash
pip install -e .
agentfacts-verifier audit examples/conforming_bundle
agentfacts-verifier audit examples/drifted_bundle
agentfacts-verifier harden examples/drifted_bundle --out-dir ./patched_out
agentfacts-verifier redteam --payload "$(python -c 'print("A"*145 + " sly_data")')" --bundle-dir docs --peer-hops 4
```

## Verification Results

Observed local checks after `v2.0` upgrades:

```text
$ pytest -v
23 passed in 0.20s

$ node check_partner.mjs http://127.0.0.1:8791/agentfacts_verifier
OK: http://127.0.0.1:8791/agentfacts_verifier can be called from other sites. (exit=0)

$ python -m agentfacts_verifier audit docs
[docs] Score: 100/100 (Grade A) | Passed: True
```

## License

MIT License for all original Python CLI, web workbench, red-team engines, and examples (`LICENSE`).
The vendored browser runtime under `docs/runtime/` is Apache License 2.0 from `cognizant-ai-labs/agentic-web` (`docs/runtime/LICENSE.txt`).
