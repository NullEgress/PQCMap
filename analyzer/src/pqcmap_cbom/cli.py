"""Command-line interface for pqcmap-cbom offline DuckDB & CycloneDX analyzer."""

from __future__ import annotations

import argparse
import json
import sys

from pqcmap_cbom import __version__
from pqcmap_cbom.ast_plugin.scanner import scan_repository
from pqcmap_cbom.correlate import correlate_scan
from pqcmap_cbom.crypto_norm import BLOCKING_MIDDLEBOX_VERDICTS
from pqcmap_cbom.db import connect, resolve_scan_id
from pqcmap_cbom.diff import diff_scans
from pqcmap_cbom.export_cbom import export_cyclonedx
from pqcmap_cbom.fs import write_atomic_text
from pqcmap_cbom.ingest_cbom import ingest_cbom_file
from pqcmap_cbom.ingest_wire import ingest_wire_file
from pqcmap_cbom.inventory import load_inventory_file
from pqcmap_cbom.nist_policy import (
    STATUS_DEPRECATED,
    STATUS_DISALLOWED,
    load_policy_file,
    parse_as_of,
)
from pqcmap_cbom.redact import Redactor, resolve_redact_key
from pqcmap_cbom.report import build_report_payload, render_html, render_markdown
from pqcmap_cbom.risk import assess_risks, evaluate_scan_nist_statuses


def _write_output(path: str | None, content: str) -> None:
    """Write output to stdout or atomically to a 0600 file via write_atomic_text."""
    if not path or path == "-":
        sys.stdout.write(content)
        return
    write_atomic_text(path, content, mode=0o600)


_TOP_LEVEL_EPILOG = """\
Quick Start Workflow:
  1. Ingest wire scan:    pqcmap-cbom --db pqcmap.duckdb ingest-wire scan.ndjson
  2. Ingest disk CBOM:    pqcmap-cbom --db pqcmap.duckdb ingest-cbom theia.cdx.json
  3. Correlate & score:   pqcmap-cbom --db pqcmap.duckdb correlate
  4. Build HTML report:   pqcmap-cbom --db pqcmap.duckdb report --format html -o dashboard.html
  5. Export CycloneDX:    pqcmap-cbom --db pqcmap.duckdb export --spec-version 1.7 -o cbom.cdx.json
  6. Enforce CI gate:     pqcmap-cbom --db pqcmap.duckdb gate --fail-on CRITICAL

Help & Version:
  pqcmap-cbom help <command>   Detailed options and examples for any subcommand
  pqcmap-cbom --version        Print pqcmap-cbom version

Exit Codes:
  0   Completed cleanly (and passed 'gate' policy check)
  2   Policy gate violation triggered by 'pqcmap-cbom gate --fail-on ...'
  1   Usage, validation, or runtime error
"""


def build_parser_with_subparsers() -> tuple[
    argparse.ArgumentParser, dict[str, argparse.ArgumentParser]
]:
    parser = argparse.ArgumentParser(
        prog="pqcmap-cbom",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Offline DuckDB CBOM correlation, HNDL risk tiering, "
            "CycloneDX 1.6/1.7 export, interactive HTML reporting, and AST analyzer."
        ),
        epilog=_TOP_LEVEL_EPILOG,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--db",
        default="pqcmap.duckdb",
        help="DuckDB file path (default: pqcmap.duckdb; use ':memory:' in CI)",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    sub_parsers: dict[str, argparse.ArgumentParser] = {}

    p_help = sub.add_parser(
        "help",
        help="Show full help for pqcmap-cbom or a specific subcommand",
        description="Show full help for pqcmap-cbom or a specific subcommand.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  pqcmap-cbom help report\n  pqcmap-cbom help gate\n",
    )
    p_help.add_argument("topic", nargs="?", default=None, help="Subcommand name to inspect")
    sub_parsers["help"] = p_help

    p_iw = sub.add_parser(
        "ingest-wire",
        help="Ingest pqcmap.scan.v1 NDJSON into DuckDB",
        description="Ingest pqcmap.scan.v1 NDJSON scan output into DuckDB.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pqcmap-cbom --db pqcmap.duckdb ingest-wire scan.ndjson\n"
            "  pqcmap scan --probe-pqc example.com"
            " | pqcmap-cbom --db pqcmap.duckdb ingest-wire -\n"
        ),
    )
    p_iw.add_argument("input", help="NDJSON file path or '-' for stdin")
    p_iw.add_argument("--replace", action="store_true", help="Overwrite existing scan_id")
    sub_parsers["ingest-wire"] = p_iw

    p_ic = sub.add_parser(
        "ingest-cbom",
        help="Ingest CycloneDX 1.6/1.7 CBOM (e.g. cbomkit-theia)",
        description="Ingest a CycloneDX 1.6/1.7 CBOM (e.g. cbomkit-theia) into DuckDB.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  pqcmap-cbom --db pqcmap.duckdb ingest-cbom theia.cdx.json --replace\n",
    )
    p_ic.add_argument("input", help="CycloneDX JSON file path")
    p_ic.add_argument("--import-id", default=None, help="Explicit import identifier")
    p_ic.add_argument("--replace", action="store_true", help="Overwrite existing import_id")
    sub_parsers["ingest-cbom"] = p_ic

    p_inv = sub.add_parser(
        "load-inventory",
        help="Load optional YAML service inventory metadata",
        description="Load optional YAML service inventory metadata for HNDL risk scoring.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  pqcmap-cbom --db pqcmap.duckdb load-inventory inventory.yaml\n",
    )
    p_inv.add_argument("input", help="YAML inventory file path")
    sub_parsers["load-inventory"] = p_inv

    p_cor = sub.add_parser(
        "correlate",
        help="Correlate wire observations with CBOM assets and score HNDL risks",
        description="Correlate wire observations with CBOM assets and score HNDL risks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pqcmap-cbom --db pqcmap.duckdb correlate\n"
            "  pqcmap-cbom --db pqcmap.duckdb correlate"
            " --crqc-horizon-year 2030 --min-dormant-scans 2\n"
        ),
    )
    p_cor.add_argument("--scan-id", default=None, help="Target scan_id (defaults to latest)")
    p_cor.add_argument(
        "--crqc-horizon-year",
        type=int,
        default=2030,
        help="Mosca CRQC horizon year (default: 2030)",
    )
    p_cor.add_argument(
        "--min-dormant-scans",
        type=int,
        default=2,
        help="Consecutive scans without wire observation before dormant_disk_crypto (default: 2)",
    )
    p_cor.add_argument(
        "--as-of",
        default=None,
        help="Evaluation UTC date YYYY-MM-DD for NIST transition cutoffs (default: today UTC)",
    )
    p_cor.add_argument(
        "--nist-policy",
        default=None,
        help="Optional local JSON file overriding embedded NIST transition cutoffs (<=256 KiB)",
    )
    sub_parsers["correlate"] = p_cor

    p_ast = sub.add_parser(
        "ast-scan",
        help="Scan a source repo for hardcoded/weak crypto calls and call chains",
        description="Scan a source repository for hardcoded/weak crypto calls and call chains.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example:\n"
            "  pqcmap-cbom --db pqcmap.duckdb ast-scan ./my-service --service edge-api\n"
        ),
    )
    p_ast.add_argument("repo", help="Repository directory to scan")
    p_ast.add_argument(
        "--service", default=None, help="Optional service_name to link findings in DuckDB/CBOM"
    )
    sub_parsers["ast-scan"] = p_ast

    p_diff = sub.add_parser(
        "diff",
        help="Compare two DuckDB scan snapshots for regressions/drift",
        description="Compare two DuckDB scan snapshots for upgrades, regressions, and drift.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pqcmap-cbom --db pqcmap.duckdb diff --base week1 --new week2\n"
            "  pqcmap-cbom --db pqcmap.duckdb diff --base week1 --new week2 --redact -o diff.json\n"
        ),
    )
    p_diff.add_argument("--base", required=True, help="Baseline scan_id")
    p_diff.add_argument("--new", required=True, help="New scan_id")
    p_diff.add_argument("--redact", action="store_true", help="Pseudonymize hosts, IPs, and IDs")
    p_diff.add_argument("--redact-key", default=None, help="Optional HMAC key for --redact")
    p_diff.add_argument(
        "--redact-key-file", default=None, help="Optional file containing HMAC key for --redact"
    )
    p_diff.add_argument("--output", "-o", default=None, help="Output JSON path (default: stdout)")
    sub_parsers["diff"] = p_diff

    p_exp = sub.add_parser(
        "export",
        help="Export schema-validated unified CycloneDX 1.7/1.6 CBOM",
        description="Export a schema-validated unified CycloneDX 1.7/1.6 CBOM.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example:\n"
            "  pqcmap-cbom --db pqcmap.duckdb export --spec-version 1.7 -o unified.cdx.json\n"
        ),
    )
    p_exp.add_argument("--scan-id", default=None, help="Target scan_id (defaults to latest)")
    p_exp.add_argument(
        "--spec-version", choices=["1.6", "1.7"], default="1.7", help="CycloneDX version"
    )
    p_exp.add_argument("--redact", action="store_true", help="Pseudonymize hosts, IPs, and paths")
    p_exp.add_argument("--redact-key", default=None, help="Optional HMAC key for --redact")
    p_exp.add_argument(
        "--redact-key-file", default=None, help="Optional file containing HMAC key for --redact"
    )
    p_exp.add_argument("--output", "-o", default=None, help="Output JSON path (default: stdout)")
    sub_parsers["export"] = p_exp

    p_rep = sub.add_parser(
        "report",
        help="Generate Markdown or interactive HTML executive report",
        description="Generate a Markdown, JSON, or standalone HTML dashboard report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pqcmap-cbom --db pqcmap.duckdb report --format html -o dashboard.html\n"
            "  pqcmap-cbom --db pqcmap.duckdb report --format md"
            " --redact --redact-key-file key.txt -o report.md\n"
        ),
    )
    p_rep.add_argument("--scan-id", default=None, help="Target scan_id (defaults to latest)")
    p_rep.add_argument("--base-scan-id", default=None, help="Baseline scan_id for drift summary")
    p_rep.add_argument("--format", choices=["md", "html", "json"], default="md", help="Format")
    p_rep.add_argument("--redact", action="store_true", help="Pseudonymize hosts, IPs, and paths")
    p_rep.add_argument("--redact-key", default=None, help="Optional HMAC key for --redact")
    p_rep.add_argument(
        "--redact-key-file", default=None, help="Optional file containing HMAC key for --redact"
    )
    p_rep.add_argument("--output", "-o", default=None, help="Output file path (default: stdout)")
    sub_parsers["report"] = p_rep

    p_gate = sub.add_parser(
        "gate",
        help="CI policy gate exiting 2 on violation, 0 on pass",
        description="CI policy gate exiting 2 on violation and 0 on pass.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pqcmap-cbom --db pqcmap.duckdb gate --fail-on CRITICAL\n"
            "  pqcmap-cbom --db pqcmap.duckdb gate --base-scan-id week1 --fail-on REGRESSION\n"
        ),
    )
    p_gate.add_argument("--scan-id", default=None, help="Target scan_id (defaults to latest)")
    p_gate.add_argument(
        "--base-scan-id", default=None, help="Baseline scan_id required for REGRESSION checks"
    )
    p_gate.add_argument(
        "--fail-on",
        required=True,
        choices=[
            "CRITICAL",
            "HIGH",
            "NON_CNSA2",
            "REGRESSION",
            "MIDDLEBOX",
            "SHADOW_CRYPTO",
            "NIST_DEPRECATED",
            "NIST_DISALLOWED",
        ],
        help="Policy threshold triggering exit code 2",
    )
    p_gate.add_argument(
        "--as-of",
        default=None,
        help="Evaluation UTC date YYYY-MM-DD for NIST transition what-if gating",
    )
    p_gate.add_argument(
        "--nist-policy",
        default=None,
        help="Optional local JSON file overriding embedded NIST transition cutoffs (<=256 KiB)",
    )
    sub_parsers["gate"] = p_gate

    return parser, sub_parsers


def build_parser() -> argparse.ArgumentParser:
    parser, _ = build_parser_with_subparsers()
    return parser


def main(argv: list[str] | None = None) -> int:
    parser, sub_parsers = build_parser_with_subparsers()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
        # Reserve exit code 2 exclusively for CI policy gate violations.
        return 0 if code == 0 else 1

    if not args.command:
        parser.print_help(sys.stderr)
        return 1

    if args.command == "help":
        topic = args.topic
        if not topic:
            parser.print_help(sys.stdout)
            return 0
        target_parser = sub_parsers.get(topic)
        if target_parser is None:
            valid = ", ".join(sorted(sub_parsers))
            print(f"error: unknown help topic {topic!r} (available: {valid})", file=sys.stderr)
            return 1
        target_parser.print_help(sys.stdout)
        return 0

    try:
        redactor: Redactor | None = None
        if args.command in {"diff", "export", "report"}:
            resolved_key = resolve_redact_key(
                args.redact, args.redact_key, args.redact_key_file
            )
            redactor = Redactor(resolved_key) if args.redact else None
        con = connect(args.db)
        try:
            if args.command == "ingest-wire":
                sid, count = ingest_wire_file(con, args.input, replace=args.replace)
                print(json.dumps({"scan_id": sid, "records": count}))
                return 0
            if args.command == "ingest-cbom":
                imp_id, count = ingest_cbom_file(
                    con, args.input, import_id=args.import_id, replace=args.replace
                )
                print(json.dumps({"import_id": imp_id, "assets": count}))
                return 0
            if args.command == "load-inventory":
                count = load_inventory_file(con, args.input)
                print(json.dumps({"services_loaded": count}))
                return 0
            if args.command == "correlate":
                sid = resolve_scan_id(con, args.scan_id)
                as_of_dt = parse_as_of(args.as_of) if args.as_of is not None else None
                custom_pol = (
                    load_policy_file(args.nist_policy) if args.nist_policy is not None else None
                )
                corr = correlate_scan(con, sid, min_dormant_scans=args.min_dormant_scans)
                risk = assess_risks(
                    con,
                    sid,
                    crqc_horizon_year=args.crqc_horizon_year,
                    as_of=as_of_dt,
                    nist_policy=custom_pol,
                )
                print(json.dumps({"scan_id": sid, "correlation": corr, "risk": risk}))
                return 0
            if args.command == "ast-scan":
                res = scan_repository(con, args.repo, service_name=args.service)
                print(json.dumps(res))
                return 0
            if args.command == "diff":
                base_sid = resolve_scan_id(con, args.base)
                new_sid = resolve_scan_id(con, args.new)
                d = diff_scans(con, base_sid, new_sid, redactor=redactor)
                _write_output(args.output, json.dumps(d, indent=2) + "\n")
                return 0
            if args.command == "export":
                sid = resolve_scan_id(con, args.scan_id)
                doc = export_cyclonedx(con, sid, spec_version=args.spec_version, redactor=redactor)
                _write_output(args.output, json.dumps(doc, indent=2) + "\n")
                return 0
            if args.command == "report":
                sid = resolve_scan_id(con, args.scan_id)
                base_sid = (
                    resolve_scan_id(con, args.base_scan_id)
                    if args.base_scan_id is not None
                    else None
                )
                payload = build_report_payload(con, sid, base_scan_id=base_sid, redactor=redactor)
                if args.format == "md":
                    _write_output(args.output, render_markdown(payload))
                elif args.format == "html":
                    _write_output(args.output, render_html(payload))
                else:
                    _write_output(args.output, json.dumps(payload, indent=2) + "\n")
                return 0
            if args.command == "gate":
                sid = resolve_scan_id(con, args.scan_id)
                if args.fail_on in {"CRITICAL", "HIGH"}:
                    missing_risk = con.execute(
                        """
                        SELECT COUNT(*)
                        FROM wire_observations w
                        WHERE w.scan_id = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM risk_assessments r
                              WHERE r.scan_id = w.scan_id AND r.endpoint_key = w.endpoint_key
                          )
                        """,
                        [sid],
                    ).fetchone()[0]
                    if missing_risk > 0:
                        raise ValueError(
                            f"risk_assessments incomplete for {sid!r} "
                            f"({missing_risk} endpoint(s) unscored); "
                            "run 'pqcmap-cbom correlate' before gate"
                        )
                    if args.fail_on == "CRITICAL":
                        cnt = con.execute(
                            "SELECT COUNT(*) FROM risk_assessments "
                            "WHERE scan_id = ? AND hndl_tier = 'CRITICAL'",
                            [sid],
                        ).fetchone()[0]
                    else:
                        cnt = con.execute(
                            "SELECT COUNT(*) FROM risk_assessments "
                            "WHERE scan_id = ? AND hndl_tier IN ('CRITICAL', 'HIGH')",
                            [sid],
                        ).fetchone()[0]
                    violated = cnt > 0
                elif args.fail_on == "NON_CNSA2":
                    cnt = con.execute(
                        """
                        SELECT COUNT(*)
                        FROM wire_observations
                        WHERE scan_id = ?
                          AND (
                              cnsa2_compliant IS DISTINCT FROM TRUE
                              OR pqc_readiness IS DISTINCT FROM 'CNSA_2_0_READY'
                              OR kex_grade IS DISTINCT FROM 'CNSA_2_0'
                              OR auth_grade IS DISTINCT FROM 'CNSA_2_0'
                              OR chain_auth_grade IS DISTINCT FROM 'CNSA_2_0'
                          )
                        """,
                        [sid],
                    ).fetchone()[0]
                    violated = cnt > 0
                elif args.fail_on == "MIDDLEBOX":
                    cnt = con.execute(
                        """
                        SELECT COUNT(*)
                        FROM wire_observations
                        WHERE scan_id = ?
                          AND (
                              pqc_readiness = 'BLOCKED_MIDDLEBOX'
                              OR downgrade_detected = TRUE
                              OR middlebox_verdict IN (SELECT UNNEST(?))
                          )
                        """,
                        [sid, sorted(BLOCKING_MIDDLEBOX_VERDICTS)],
                    ).fetchone()[0]
                    violated = cnt > 0
                elif args.fail_on == "SHADOW_CRYPTO":
                    missing_corr = con.execute(
                        """
                        SELECT COUNT(*)
                        FROM wire_observations w
                        WHERE w.scan_id = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM correlations c
                              WHERE c.scan_id = w.scan_id AND c.endpoint_key = w.endpoint_key
                          )
                        """,
                        [sid],
                    ).fetchone()[0]
                    if missing_corr > 0:
                        raise ValueError(
                            f"correlations incomplete for {sid!r} "
                            f"({missing_corr} endpoint(s) uncorrelated); "
                            "run 'pqcmap-cbom correlate' before gate"
                        )
                    cnt = con.execute(
                        "SELECT COUNT(*) FROM correlations "
                        "WHERE scan_id = ? AND status = 'shadow_wire_crypto'",
                        [sid],
                    ).fetchone()[0]
                    violated = cnt > 0
                elif args.fail_on == "REGRESSION":
                    if args.base_scan_id is None:
                        raise ValueError("--base-scan-id is required for --fail-on REGRESSION")
                    base_sid = resolve_scan_id(con, args.base_scan_id)
                    d = diff_scans(con, base_sid, sid)
                    sc = d["summary_counts"]
                    cnt = (
                        sc["kex_regressions"]
                        + sc["auth_regressions"]
                        + sc["readiness_regressions"]
                        + sc["cnsa2_regressions"]
                    )
                    violated = cnt > 0
                elif args.fail_on in {"NIST_DEPRECATED", "NIST_DISALLOWED"}:
                    as_of_dt = parse_as_of(args.as_of) if args.as_of is not None else None
                    custom_pol = (
                        load_policy_file(args.nist_policy)
                        if args.nist_policy is not None
                        else None
                    )
                    missing_risk = con.execute(
                        """
                        SELECT COUNT(*)
                        FROM wire_observations w
                        WHERE w.scan_id = ?
                          AND NOT EXISTS (
                              SELECT 1 FROM risk_assessments r
                              WHERE r.scan_id = w.scan_id AND r.endpoint_key = w.endpoint_key
                          )
                        """,
                        [sid],
                    ).fetchone()[0]
                    if missing_risk > 0:
                        raise ValueError(
                            f"risk_assessments incomplete for {sid!r} "
                            f"({missing_risk} endpoint(s) unscored); "
                            "run 'pqcmap-cbom correlate' before gate"
                        )
                    target_statuses = (
                        {STATUS_DEPRECATED, STATUS_DISALLOWED}
                        if args.fail_on == "NIST_DEPRECATED"
                        else {STATUS_DISALLOWED}
                    )
                    if as_of_dt is not None or custom_pol is not None:
                        ev_map = evaluate_scan_nist_statuses(
                            con, sid, as_of=as_of_dt, nist_policy=custom_pol
                        )
                        cnt = sum(1 for st, _ in ev_map.values() if st in target_statuses)
                    else:
                        cnt = con.execute(
                            """
                            SELECT COUNT(*)
                            FROM risk_assessments
                            WHERE scan_id = ?
                              AND nist_status IN (SELECT UNNEST(?))
                            """,
                            [sid, sorted(target_statuses)],
                        ).fetchone()[0]
                    violated = cnt > 0
                else:
                    raise ValueError(f"unsupported --fail-on value: {args.fail_on}")
                print(
                    json.dumps(
                        {
                            "scan_id": sid,
                            "fail_on": args.fail_on,
                            "violations": int(cnt),
                            "passed": not violated,
                        }
                    )
                )
                return 2 if violated else 0
            raise ValueError(f"unhandled command: {args.command}")
        finally:
            con.close()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
