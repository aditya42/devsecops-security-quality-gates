"""Run from the repository root using Python 3.11 or newer."""
import argparse
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from .adapters import Invalid, check, decode
from .collect import collect, source_id
from .demo import simulate
from .engine import EXITS
from .history import audit
from .report import write_reports


def run(args):
    mode = args.mode
    destination = Path("build") / mode / "public"
    if mode == "audit":
        db = Path("build") / args.scope / "history.sqlite3"
        check(db.is_file(), "Missing history database")
        records = audit(db, args.scope)
        check(records, "Empty history")
        print("Verified", len(records), "records. Audit head", records[-1]["audit_sha256"])
        return 0
    for name in ["index.html", "decision.json", "junit.xml", "results.sarif"]:
        (destination / name).unlink(missing_ok=True)
    if mode == "demo":
        records = simulate()
        check([r["verdict"] for r in records] ==
              ["BLOCK", "ACCEPTED", "BLOCK", "INCOMPLETE", "PASS", "BLOCK"], "Unexpected demo result")
    else:
        policy = decode(Path("config/policy.json").read_bytes())
        if mode == "release":
            check(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_EVENT_NAME") in
                  {"push", "workflow_dispatch"} and os.getenv("GITHUB_REF") == "refs/heads/main",
                  "Full release evaluation requires the main-branch workflow")
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            check(revision == os.getenv("GITHUB_SHA"), "Checkout differs from the workflow revision")
            subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", "config", "gate", "sample", "scripts"],
                           check=True, stdout=subprocess.DEVNULL)
        else:
            revision = source_id()
        result = collect(mode, revision, policy, args.codeql)
        records = audit(destination.parent / "history.sqlite3", mode, result)
    write_reports(records, destination)
    for row in records if mode == "demo" else records[-1:]:
        print(f"{mode.upper():8} {row['verdict']:11} {row.get('label', '')}  Findings {len(row['findings'])}")
        for err in row["errors"] + row["reasons"]:
            print("  " + err)
    print("Report", destination / "index.html")
    if mode != "release":
        print("This mode cannot authorize a release.")
    return 0 if mode == "demo" else EXITS[records[-1]["verdict"]]


def main():
    parser = argparse.ArgumentParser(description="Run the sample security quality gates")
    parser.add_argument("mode", choices=("demo", "local", "release", "audit"))
    parser.add_argument("--codeql", type=Path, help="CodeQL output directory from the hosted workflow")
    parser.add_argument("--scope", choices=("local", "release"), default="local")
    args = parser.parse_args()
    try:
        return run(args)
    except (Invalid, OSError, sqlite3.DatabaseError, subprocess.SubprocessError, ValueError) as exc:
        print("INCOMPLETE", str(exc) if isinstance(exc, Invalid) else type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
