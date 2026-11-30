"""Command-line interface for agentfacts-verifier."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from typing import Sequence

from .drift import audit_bundle_dir
from .hardening import (
    analyze_byok_circuit_breaker,
    analyze_consent_smuggling,
    generate_hardening_patches,
    simulate_confused_deputy,
)
from .models import compute_score_and_grade
from .nanda import validate_agentfacts
from .oaw import validate_oaw_manifest, validate_oaw_network
from .registry import compile_registry, scaffold_bundle, verify_registry


def _print_report(report_dict: dict, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report_dict, indent=2, ensure_ascii=False))
        return
    print(
        f"[{report_dict['bundle_name']}] Score: {report_dict['score']}/100 "
        f"(Grade {report_dict['grade']}) | Passed: {report_dict['passed']}"
    )
    print(f"Artifacts: {', '.join(report_dict['metrics'].get('artifacts_present', []))}")
    summary = report_dict["summary"]
    print(
        "Findings -> "
        f"critical={summary['critical']} high={summary['high']} "
        f"medium={summary['medium']} low={summary['low']} info={summary['info']}"
    )
    for item in report_dict["findings"]:
        print(
            f"  - [{item['severity'].upper()}] {item['rule_id']} ({item['layer']}) "
            f"{item['path']}: {item['message']}"
        )


def _cmd_audit(args: argparse.Namespace) -> int:
    report = audit_bundle_dir(Path(args.bundle_dir))
    _print_report(report.to_dict(), as_json=args.json)
    return 0 if report.passed else 1


def _cmd_validate_nanda(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.file).read_text(encoding="utf-8"))
    findings = validate_agentfacts(doc)
    score, grade, passed = compute_score_and_grade(findings)
    payload = {
        "bundle_name": Path(args.file).name,
        "score": score,
        "grade": grade,
        "passed": passed,
        "summary": {
            sev: sum(1 for f in findings if f.severity.value == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
        "metrics": {"artifacts_present": [Path(args.file).name]},
        "findings": [f.to_dict() for f in findings],
    }
    _print_report(payload, as_json=args.json)
    return 0 if passed else 1


def _cmd_validate_oaw(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    findings = validate_oaw_manifest(manifest)
    if args.network:
        network = json.loads(Path(args.network).read_text(encoding="utf-8"))
        fm = None
        nets = manifest.get("networks") if isinstance(manifest, dict) else None
        if isinstance(nets, list) and nets and isinstance(nets[0], dict):
            fm = nets[0].get("front_man")
        findings.extend(validate_oaw_network(network, expected_front_man=fm))
    score, grade, passed = compute_score_and_grade(findings)
    payload = {
        "bundle_name": Path(args.manifest).parent.name or "oaw",
        "score": score,
        "grade": grade,
        "passed": passed,
        "summary": {
            sev: sum(1 for f in findings if f.severity.value == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
        "metrics": {"artifacts_present": [args.manifest] + ([args.network] if args.network else [])},
        "findings": [f.to_dict() for f in findings],
    }
    _print_report(payload, as_json=args.json)
    return 0 if passed else 1


def _cmd_compile_registry(args: argparse.Namespace) -> int:
    bundle_dirs = [Path(p) for p in args.bundles]
    reg = compile_registry(
        bundle_dirs,
        signing_key=args.signing_key,
        issuer=args.issuer,
    )
    out_text = json.dumps(reg, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(out_text, encoding="utf-8")
        print(f"Wrote signed static registry ({reg['count']} entries) to {args.out}")
    else:
        print(out_text)
    return 0


def _cmd_verify_registry(args: argparse.Namespace) -> int:
    reg = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    ok, errors = verify_registry(reg, signing_key=args.signing_key)
    if args.json:
        print(json.dumps({"verified": ok, "errors": errors}, indent=2))
    elif ok:
        print(f"VERIFIED: {reg.get('count', 0)} entries intact (issuer={reg.get('issuer')}).")
    else:
        print("FAILED registry verification:")
        for err in errors:
            print(f"  - {err}")
    return 0 if ok else 1


def _cmd_scaffold(args: argparse.Namespace) -> int:
    out_dir = scaffold_bundle(Path(args.out_dir), slug=args.slug, origin=args.origin)
    print(f"Scaffolded conforming starter bundle at {out_dir}")
    return 0


class _CORSHandler(SimpleHTTPRequestHandler):
    """Static HTTP handler adding CORS headers required by Open Agentic Web MVP 0.3."""

    def end_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()


def _cmd_serve(args: argparse.Namespace) -> int:
    directory = str(Path(args.dir).resolve())
    handler = partial(_CORSHandler, directory=directory)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"Serving Open Agentic Web static bundle at http://127.0.0.1:{args.port}/ (CORS enabled)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


def _cmd_harden(args: argparse.Namespace) -> int:
    root = Path(args.bundle_dir)
    manifest = json.loads((root / "agent-manifest.json").read_text(encoding="utf-8")) if (root / "agent-manifest.json").is_file() else {}
    net_files = sorted(root.glob("*.network.json"))
    network = json.loads(net_files[0].read_text(encoding="utf-8")) if net_files else {}
    patches = generate_hardening_patches(manifest, network)
    if args.out_dir:
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "agent-manifest.hardened.json").write_text(
            json.dumps(patches["agent_manifest_hardened"], indent=2) + "\n", encoding="utf-8"
        )
        (out / "network.hardened.json").write_text(
            json.dumps(patches["network_hardened"], indent=2) + "\n", encoding="utf-8"
        )
        (out / "bridge-actions.hardened.js").write_text(
            patches["bridge_actions_hardened_js"], encoding="utf-8"
        )
        print(f"Wrote 3 hardened patch files to {out}")
    else:
        print(json.dumps(patches, indent=2, ensure_ascii=False))
    return 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    smuggle = analyze_consent_smuggling(args.payload)
    deputy = simulate_confused_deputy(args.payload)
    root = Path(args.bundle_dir) if args.bundle_dir else None
    manifest = json.loads((root / "agent-manifest.json").read_text(encoding="utf-8")) if root and (root / "agent-manifest.json").is_file() else {}
    net_files = sorted(root.glob("*.network.json")) if root else []
    network = json.loads(net_files[0].read_text(encoding="utf-8")) if net_files else {}
    breaker = analyze_byok_circuit_breaker(manifest, network, peer_hops=args.peer_hops)
    print(json.dumps({"smuggling": smuggle, "confused_deputy": deputy, "byok_breaker": breaker}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="agentfacts-verifier",
        description="Verify MIT NANDA AgentFacts, Open Agentic Web MVP 0.3, and MCP manifests.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run full 5-layer cross-spec audit on a bundle directory.")
    p_audit.add_argument("bundle_dir", help="Path to directory containing bundle JSON files.")
    p_audit.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_audit.set_defaults(func=_cmd_audit)

    p_nanda = sub.add_parser("validate-nanda", help="Validate a single agentfacts.json file.")
    p_nanda.add_argument("file", help="Path to agentfacts.json.")
    p_nanda.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_nanda.set_defaults(func=_cmd_validate_nanda)

    p_oaw = sub.add_parser("validate-oaw", help="Validate OAW agent-manifest.json and optional .network.json.")
    p_oaw.add_argument("manifest", help="Path to agent-manifest.json.")
    p_oaw.add_argument("--network", help="Optional path to resolved .network.json.")
    p_oaw.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_oaw.set_defaults(func=_cmd_validate_oaw)

    p_comp = sub.add_parser("compile-registry", help="Audit bundles and compile signed registry-directory.json.")
    p_comp.add_argument("bundles", nargs="+", help="One or more bundle directories.")
    p_comp.add_argument("--out", help="Output file path for registry-directory.json.")
    p_comp.add_argument("--signing-key", help="Optional HMAC-SHA256 signing secret.")
    p_comp.add_argument("--issuer", default="lazy-idler/agentfacts-verifier", help="Issuer identifier.")
    p_comp.set_defaults(func=_cmd_compile_registry)

    p_ver = sub.add_parser("verify-registry", help="Verify SHA-256 digests and HMAC signatures of a registry.")
    p_ver.add_argument("registry", help="Path to registry-directory.json.")
    p_ver.add_argument("--signing-key", help="Optional HMAC-SHA256 secret to verify signatures.")
    p_ver.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_ver.set_defaults(func=_cmd_verify_registry)

    p_scaf = sub.add_parser("scaffold", help="Generate a conforming starter bundle.")
    p_scaf.add_argument("out_dir", help="Target directory.")
    p_scaf.add_argument("--slug", default="sample-agent", help="Bundle slug.")
    p_scaf.add_argument("--origin", default="https://example.org", help="Public HTTPS origin.")
    p_scaf.set_defaults(func=_cmd_scaffold)

    p_srv = sub.add_parser("serve", help="Serve a local CORS-enabled Open Agentic Web directory.")
    p_srv.add_argument("--dir", default="docs", help="Directory to serve (default: docs).")
    p_srv.add_argument("--port", type=int, default=8787, help="Port number (default: 8787).")
    p_srv.set_defaults(func=_cmd_serve)

    p_harden = sub.add_parser("harden", help="Generate drop-in hardened manifest, network, and bridge-actions.js patches.")
    p_harden.add_argument("bundle_dir", help="Path to bundle directory.")
    p_harden.add_argument("--out-dir", help="Optional directory to write hardened patch files.")
    p_harden.set_defaults(func=_cmd_harden)

    p_rt = sub.add_parser("redteam", help="Run 140-char smuggling, confused-deputy, and BYOK circuit-breaker simulation.")
    p_rt.add_argument("--payload", required=True, help="Adversarial peer payload string to simulate.")
    p_rt.add_argument("--bundle-dir", help="Optional bundle directory for BYOK circuit-breaker modeling.")
    p_rt.add_argument("--peer-hops", type=int, default=2, help="Simulated peer hop depth.")
    p_rt.set_defaults(func=_cmd_redteam)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
