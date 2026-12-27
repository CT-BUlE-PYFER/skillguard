"""SkillGuard CLI."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .scanner import RULES, find_skill_dirs, scan_skill


def _fmt_finding(f) -> str:
    loc = f.file + (f":{f.line}" if f.line else "")
    ev = ("  " + f.evidence) if f.evidence else ""
    return f"  [{f.severity:8s}] {f.rule:32s} {loc}{ev}"


def cmd_scan(args) -> int:
    rep = scan_skill(args.path)
    print(f"# {rep.name}: score={rep.score} band={rep.band} files={rep.files}")
    for f in rep.findings:
        print(_fmt_finding(f))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep.as_dict(), fh, ensure_ascii=False, indent=1)
        print("wrote", args.json)
    return 0 if rep.band in ("clean", "low") else 1


def cmd_scan_all(args) -> int:
    t0 = time.time()
    dirs = find_skill_dirs(args.root)
    reports = []
    for d in dirs:
        try:
            reports.append(scan_skill(d))
        except Exception as exc:  # keep going
            print(f"! {d}: {exc}", file=sys.stderr)
    reports.sort(key=lambda r: (-r.score, r.name))

    bands = {}
    for r in reports:
        bands[r.band] = bands.get(r.band, 0) + 1
    print(f"# scanned {len(reports)} skills under {args.root} in {time.time() - t0:.1f}s")
    print("# bands:", ", ".join(f"{k}={v}" for k, v in sorted(bands.items())))
    flagged = [r for r in reports if r.score > 0]
    for r in flagged:
        rules = ", ".join(f.rule.split("_")[0] for f in r.findings)
        print(f"{r.score:3d} {r.band:10s} {r.name:40s} {rules}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([r.as_dict() for r in reports], fh, ensure_ascii=False, indent=1)
        print("wrote", args.json)
    if args.rules:
        print("\n# rules")
        for rid, (w, sev, desc) in RULES.items():
            print(f"{rid:34s} weight={w:<3d} {sev:8s} {desc}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="skillguard",
        description="Offline risk scanner for AI coding-agent skills "
                    "(LeaderboardCoup-style supply-chain attacks)")
    ap.add_argument("--version", action="version", version="skillguard " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one skill folder")
    s.add_argument("path")
    s.add_argument("--json", default=None)
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("scan-all", help="scan every skill folder under a root")
    a.add_argument("root")
    a.add_argument("--json", default=None)
    a.add_argument("--rules", action="store_true")
    a.set_defaults(func=cmd_scan_all)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())