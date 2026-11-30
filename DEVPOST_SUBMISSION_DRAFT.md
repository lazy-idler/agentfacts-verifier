# Devpost Submission Draft — Open Agentic Web Challenge (`v2.0`)

## Project Name
AgentFacts & OAW Red-Team Surgeon

## Tagline (Elevator Pitch)
Stage-1 compliant Open Agentic Web runtime paired with a 140-char consent-smuggling sandbox, BYOK wallet circuit-breaker, and 1-click hardening patch surgeon.

## Live Website URL
https://lazy-idler.github.io/agentfacts-verifier/

## Source Code Repository URL
https://github.com/lazy-idler/agentfacts-verifier

## Agent Network URL
https://lazy-idler.github.io/agentfacts-verifier/agentfacts_verifier.network.json

## Inspiration
Open Agentic Web MVP 0.3 documents two hard browser trust gaps: consent cards preview only the opening 140 characters while peers receive the entire prompt, and indirect prompt injection inside a peer `read` response can trigger unconfirmed local `write` actions. Visitors also risk burning their own BYOK key balance across unbounded multi-hop peer graphs. Existing ecosystem checkers stop at warning scores. We built AgentFacts & OAW Red-Team Surgeon to reproduce those browser-boundary failures at `$0` cost, protect visitor BYOK budgets, and generate drop-in hardened patches in one click.

## What It Does
1. Boots the official Apache-2.0 `nsdeploy` browser runtime (`docs/runtime/`) with `site-actions.js` and `nsdeploy-actions-v1` `MessageChannel` bridging (`docs/bridge/action-bridge.html`), passing `check_partner.mjs` with zero errors.
2. Audits `agentfacts.json`, `agent-manifest.json`, `.network.json`, `links.json`, and `mcp.json` together across 5 validation layers, strictly rejecting misplaced `website_*` strings (`OAW021`), shadow egress (`DRIFT004`), cycles (`OAW018`), and `sly_data` wildcards (`DRIFT006`).
3. Simulates 140-char consent-card smuggling (`REDTEAM001`) and indirect `read -> write` confused-deputy attacks (`REDTEAM002`) side-by-side with zero API key required.
4. Models worst-case visitor BYOK amplification (`max_steps * (1 + hops * fanout)`) and trips configurable `max_hops`, `max_prompt_chars`, and `max_est_usd` circuit breakers.
5. Generates ready-to-commit `bridge-actions.hardened.js`, `agent-manifest.hardened.json`, and `network.hardened.json` patches plus Web Crypto `ECDSA P-256` signed registry cards.

## How We Built It
- Pure Python 3.12 stdlib CLI and audit/hardening library (`src/agentfacts_verifier/`: `nanda.py`, `oaw.py`, `mcp.py`, `drift.py`, `registry.py`, `hardening.py`).
- Parity ES module browser workbench (`docs/verifier-core.js`, `docs/asymmetric-engines.js`) paired with the vendored Apache-2.0 `nsdeploy` runtime (`docs/runtime/`).
- Automated `pytest` suite (`23` unit tests) plus Node.js parity verification against official `validation.gen.mjs` and `check_partner.mjs`.

## Challenges We Ran Into
Enforcing `nsdeploy` `actions.js` schema strictness (`Object schema requires properties` and `additionalProperties: false`) required restructuring complex object tool inputs into validated JSON string parameters, and removing our earlier `website_*` whitelist uncovered how easy it is for static checkers to diverge from `validation.gen.mjs`.

## Accomplishments That We Are Proud Of
- Verified `exit=0` on Cognizant's official `check_partner.mjs` and zero errors on `validation.gen.mjs`.
- Exact Python CLI + browser JS parity (`100/100 Grade A` on live `docs/`, `0/100 Grade F` on `examples/drifted_bundle`), `23/23` `pytest` passes.
- Actionable output: instead of another passive linter, builders get copyable hardened code patches and visitors get a BYOK circuit breaker.

## What Is Next
- Automated GitHub Action workflow running `agentfacts-verifier audit` and `harden --check` on pull requests.
- Live cross-origin partner probing via headless `MessageChannel` bridge handshakes.

## Built With
- Python 3.12 (Standard Library)
- JavaScript (ES Modules) & Web Crypto API (ECDSA P-256, SHA-256)
- Cognizant `nsdeploy` Browser Runtime (Apache-2.0)
- MIT Media Lab NANDA AgentFacts Schema
- Cognizant Open Agentic Web MVP Profile 0.3
- Model Context Protocol (MCP)

## 90-Second Demo Script (For YouTube Recording Under 2 Minutes)
1. **0:00–0:20 (Problem + Live Runtime)**: Open `https://lazy-idler.github.io/agentfacts-verifier/`. Highlight the booted official `nsdeploy` runtime (`3 website actions connected`) and load `Drifted (Shadow Egress & Leak)` (`0/100 Grade F`, red SVG egress graph).
2. **0:20–0:45 (Engine 1 — 140-Char Smuggling & Confused-Deputy)**: Show the 140-char consent preview vs. hidden malicious tail past char 140, plus the flight recorder blocking unconfirmed `read -> write` escalation.
3. **0:45–1:05 (Engine 2 & 3 — BYOK Circuit-Breaker + Patch Surgeon)**: Click `Simulate Bloated 4-Hop Peer` to trip the BYOK wallet circuit breaker, then switch through the generated `bridge-actions.hardened.js` and `agent-manifest.hardened.json` patches.
4. **1:05–1:25 (ECDSA Tamper + Official Parity)**: Click `Self (Live Site)` (`100/100 Grade A`), sign and simulate a 1-byte tamper in Web Crypto `ECDSA P-256`, and show `23 passed` `pytest` + `check_partner.mjs exit=0`.
