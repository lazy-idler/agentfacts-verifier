# Devpost Submission Draft — Open Agentic Web Challenge

## Project Name
AgentFacts & OAW Trust Verifier

## Tagline (Elevator Pitch)
Catch shadow egress, dangling links, and auth drift across MIT NANDA AgentFacts, Open Agentic Web MVP 0.3, and MCP manifests in your browser or CI.

## Live Website URL
https://lazy-idler.github.io/agentfacts-verifier/

## Source Code Repository URL
https://github.com/lazy-idler/agentfacts-verifier

## Agent Network URL
https://lazy-idler.github.io/agentfacts-verifier/agentfacts_verifier.network.json

## Inspiration
Multi-agent websites on the Open Agentic Web combine separate metadata contracts: an MIT NANDA `agentfacts.json` passport, an Open Agentic Web `agent-manifest.json` and `.network.json` graph, `links.json` bindings, and `mcp.json` tool schemas. Checking each file alone misses cross-file contradictions. A manifest can declare `peer_policy.mode: "closed"` while a network tool silently contacts an unlisted origin through `links.json`, or `agentfacts.json` can advertise `oauth2` while `mcp.json` leaves authentication disabled. We built AgentFacts & OAW Trust Verifier to catch those cross-spec bugs deterministically before deployment.

## What It Does
1. Five-layer cross-spec audit validates `agentfacts.json` (NANDA Draft-07 schema), `agent-manifest.json`, resolved `.network.json` graphs, `links.json`, and `mcp.json` together across 30+ deterministic rules.
2. Cross-artifact drift and safety checks flag shadow egress to unlisted origins, denied peer calls, dangling symbolic links, delegation cycles, `sly_data` wildcards, hardcoded credentials, and prompt-injection instruction lures.
3. An interactive browser workbench renders an SVG topology of internal agents alongside approved vs. blocked external origins with zero API keys required.
4. Web Crypto ECDSA P-256 and Python HMAC-SHA256 signing verifies bundle digests locally, detects 1-field tampering immediately, and compiles static `registry-directory.json` catalogs.
5. A self-hosted Open Agentic Web site publishes `agent-manifest.json`, `agentfacts_verifier.network.json`, `site-actions.js`, `bridge/action-bridge.html`, and an optional BYOK concierge chat.

## How We Built It
- **Zero-Dependency Python Core (`src/agentfacts_verifier/`)**: Built pure Python 3.12 stdlib validators (`nanda.py`, `oaw.py`, `mcp.py`, `drift.py`), a canonical JSON SHA-256 + HMAC registry compiler (`registry.py`), and a CLI (`audit`, `validate-nanda`, `validate-oaw`, `compile-registry`, `verify-registry`, `scaffold`, `serve`).
- **Parity ES Module Browser Engine (`docs/verifier-core.js`)**: Implemented matching client-side validation, canonical JSON serialization, and Web Crypto API (`SHA-256` + `ECDSA P-256`) signing so visitors can audit remote CORS-enabled Open Agentic Web sites without sending keys or payloads to a server.
- **Self-Hosted Open Agentic Web Bundle (`docs/`)**: Published `agentfacts.json`, `agent-manifest.json`, `agentfacts_verifier.network.json`, `links.json`, `mcp.json`, `.well-known/agent-card.json`, and `bridge/action-bridge.html` on GitHub Pages.

## Challenges We Ran Into
Keeping canonical JSON hashing identical between Python (`json.dumps(..., sort_keys=True, separators=(",", ":"))`) and browser JavaScript (`canonicalJsonString`) required recursive key sorting so static `registry-directory.json` files compiled in Python verify byte-for-byte in Web Crypto. We added a cross-runtime parity check in Node.js alongside our `pytest` suite.

## Accomplishments That We Are Proud Of
- Exact parity between the Python CLI and browser ES module engine (both score the live `docs/` site `100/100` Grade `A` and catch all `15` findings on the intentionally flawed `examples/drifted_bundle`).
- Zero paid cloud dependencies, zero external runtime packages, and full MIT-licensed reusability.
- Passes `18` automated `pytest` unit tests and live static site self-auditing.

## What Is Next
- Automated GitHub Action workflow template that runs `agentfacts-verifier audit` on pull requests before deploying Open Agentic Web sites.
- Extended Neuro SAN HOCON parser support for pre-resolved `.hocon` source bundles.

## Built With
- Python 3.12 (Standard Library)
- JavaScript (ES Modules) & Web Crypto API (ECDSA P-256, SHA-256)
- HTML5 / CSS3 / SVG
- MIT Media Lab NANDA AgentFacts Schema
- Cognizant Open Agentic Web MVP Profile 0.3
- Model Context Protocol (MCP)

## 90-Second Demo Script (For YouTube Recording Under 2 Minutes)
1. **0:00–0:20 (Problem)**: Open `https://lazy-idler.github.io/agentfacts-verifier/`. Explain that single-file validators miss cross-file contradictions like shadow egress and auth drift.
2. **0:20–0:45 (Drifted Demo Catch)**: Click `Drifted (Shadow Egress & Leak)`. Show the Trust Score drop to `0/100 (Grade F)`, point to red shadow-egress edges in the SVG topology, and highlight `DRIFT003`/`DRIFT004`/`DRIFT006`/`DRIFT008` in the remediation table.
3. **0:45–1:10 (Conforming & Tamper Detection)**: Click `Self (Live Site)` to show `100/100 (Grade A)`. Click `Sign Bundle Card (ECDSA P-256)`, click `Verify Signature` (green), then click `Simulate 1-Byte Tamper` and `Verify Signature` (red tamper alert).
4. **1:10–1:30 (CLI + Concierge)**: Show `agentfacts-verifier audit` terminal output and run a deterministic `Trust Concierge` query in the browser with zero API key.
