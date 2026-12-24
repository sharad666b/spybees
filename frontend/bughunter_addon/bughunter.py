"""BugHunter CLI entry point.

Invocations:
    python -m bughunter_addon.bughunter health
    python -m bughunter_addon.bughunter stats [--target x] [--limit N] [--min-severity s]
    python -m bughunter_addon.bughunter analyze [--target x] [--limit N] [--min-severity s]
    python -m bughunter_addon.bughunter triage <target-or-dirname>
    python -m bughunter_addon.bughunter chat
"""
from __future__ import annotations

import argparse
import json
import sys

from . import analyzer, llm, prompts
from .config import DEFAULT_MAX_REPORTS, DEFAULT_MIN_SEVERITY
from .ingest import iter_reports, collect_summary


def _print_md_and_save(result: dict, label: str) -> None:
    md = analyzer.render_markdown(result)
    print(md)
    path = analyzer.write_markdown(result, label)
    print(f"[bughunter] written: {path}")


def cmd_health(args: argparse.Namespace) -> int:
    result = analyzer.health()
    result["mode"] = "health"
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_md_and_save(result, "health")
    return 0 if result.get("reachable") else 2


def cmd_stats(args: argparse.Namespace) -> int:
    reports = list(
        iter_reports(
            target_filter=args.target,
            limit=args.limit,
            min_severity=args.min_severity,
        )
    )
    s = collect_summary(reports)
    out = {
        "mode": "stats",
        "reports_considered": len(reports),
        "filter": args.target,
        **s,
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"[bughunter] reports considered: {len(reports)}")
        print(f"[bughunter] total findings:     {s['findings']}")
        print(f"[bughunter] true positive:      {s['true_positive']}")
        print(f"[bughunter] false positive:     {s['false_positive']}")
        print(f"[bughunter] unverified:         {s['unverified']}")
        print("[bughunter] by severity:")
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in s["by_severity"]:
                print(f"    {sev:>8}: {s['by_severity'][sev]}")
        print("[bughunter] top modules:")
        for mod, n in sorted(
            s["by_module"].items(), key=lambda kv: kv[1], reverse=True
        )[:10]:
            print(f"    {mod:>22}: {n}")
        print("[bughunter] top targets:")
        for t, n in s["by_target_top20"][:10]:
            print(f"    {t[:60]:<60}: {n}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    result = analyzer.analyze_portfolio(
        target_filter=args.target,
        limit=args.limit,
        min_severity=args.min_severity,
    )
    label = args.target or "portfolio"
    if args.json:
        print(json.dumps(result, indent=2))
        # Still write the markdown for later reading.
        analyzer.write_markdown(result, label)
    else:
        _print_md_and_save(result, label)
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    result = analyzer.triage_report(args.target)
    if args.json:
        print(json.dumps(result, indent=2))
        if "error" not in result:
            analyzer.write_markdown(result, args.target)
    else:
        if result.get("error"):
            print(f"[bughunter] error: {result['error']}", file=sys.stderr)
            return 2
        _print_md_and_save(result, args.target)
    return 0


def cmd_chat(args: argparse.Namespace) -> int:
    if not llm.is_reachable():
        print(
            f"[bughunter] LLM not reachable at {llm.LLM_BASE_URL}",
            file=sys.stderr,
        )
        return 2
    print(
        "[bughunter] chat with Foundation-Sec-8B — type 'exit' to quit.\n"
        "            Context is NOT persisted between turns.\n"
    )
    while True:
        try:
            msg = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not msg:
            continue
        if msg.lower() in ("exit", "quit", ":q"):
            return 0
        try:
            resp = llm.generate(
                prompts.prompt_free_chat(msg),
                system=prompts.SYSTEM_BUG_HUNTER,
                num_predict=1500,
                temperature=0.3,
            )
            print(f"\nbughunter> {resp.final}\n")
        except llm.LLMError as e:
            print(f"[bughunter] LLM error: {e}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bughunter",
        description="AI-assisted bug hunter add-on for Spybees / HexaVault.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("health", help="Check Foundation-Sec-8B endpoint reachability.")
    h.add_argument("--json", action="store_true")
    h.set_defaults(func=cmd_health)

    def _add_filter_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", help="Substring filter on target / report dir.")
        sp.add_argument(
            "--limit", type=int, default=DEFAULT_MAX_REPORTS,
            help=f"Max reports to scan (default {DEFAULT_MAX_REPORTS}).",
        )
        sp.add_argument(
            "--min-severity", default=DEFAULT_MIN_SEVERITY,
            choices=("info", "low", "medium", "high", "critical"),
            help=f"Drop findings below this severity (default {DEFAULT_MIN_SEVERITY}).",
        )
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("stats", help="No-LLM summary of existing Spybees reports.")
    _add_filter_opts(s)
    s.set_defaults(func=cmd_stats)

    a = sub.add_parser(
        "analyze",
        help="Mine existing Spybees reports and ask Foundation-Sec-8B for a brief.",
    )
    _add_filter_opts(a)
    a.set_defaults(func=cmd_analyze)

    t = sub.add_parser("triage", help="Re-triage a single Spybees report with the LLM.")
    t.add_argument("target", help="Target substring or report directory name.")
    t.add_argument("--json", action="store_true")
    t.set_defaults(func=cmd_triage)

    c = sub.add_parser("chat", help="Interactive chat with the LLM.")
    c.set_defaults(func=cmd_chat)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
