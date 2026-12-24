"""Cross-repository qualification. Demo results never authorize release."""
from pathlib import Path
import sys
import os

from gate.adapters import decode, check, encode
from gate.banking import GENERATOR, decide, export, restore_snapshot
from gate.demo import simulate, example_policy
from gate.engine import now_utc
from gate.history import audit

root = Path("build/banking")
public = root / "public"
public.mkdir(parents=True, exist_ok=True)
mode, generator, revision = sys.argv[1:]
check(generator == GENERATOR, "Unreviewed generator revision")
bank = decode((root / "bank.json").read_bytes())
if mode == "demo":
    result = simulate()[0]
    policy = example_policy()
    result_revision = result["revision"]
elif mode == "release":
    check(os.getenv("GITHUB_REF") == "refs/heads/main" and os.getenv("GITHUB_SHA") == revision
          and os.getenv("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch"), "Protected branch required")
    if os.getenv("BANK_REVIEW_SNAPSHOT"):
        restore_snapshot(root / "reviews.sqlite3", os.environ["BANK_REVIEW_SNAPSHOT"].encode())
    result = audit(Path("build/release/history.sqlite3"), "release")[-1]
    policy = decode(Path("config/policy.json").read_bytes())
    result_revision = revision
else:
    raise SystemExit(2)
decision = decide(root / "reviews.sqlite3", "github-actions", result,
                  policy, bank, result_revision, now_utc())
report = export([decision])[0]
report.update(scope=mode, workflow_revision=revision)
(public / "banking.json").write_bytes(encode(report))
print(mode, decision["verdict"], decision["hash"])
check(decision["verdict"] == ("BLOCK" if mode == "demo" else "GO"), "Banking gate failed")
