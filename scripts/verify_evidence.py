"""Recompute the packaged local evidence chain and compare it with the checked-in sample."""
from pathlib import Path
import json
import re
from xml.etree import ElementTree

from gate.adapters import check, digest, encode
from gate.collect import source_id
from gate.report import sarif


def verify():
    base = Path("docs/evidence")
    page = (base / "local.html").read_text(encoding="utf-8")
    match = re.search(r'<script id="data" type="application/json">(.*?)</script>', page, re.S)
    check(match is not None, "No embedded evidence")
    snapshot = json.loads(match.group(1))
    latest = json.loads((base / "local.json").read_text())
    check(snapshot and snapshot[-1] == latest, "Local snapshot mismatch")
    head = "0" * 64
    for index, row in enumerate(snapshot, 1):
        body = {k: v for k, v in row.items() if k != "audit_sha256"}
        check(body["run"] == index and body["previous_sha256"] == head, "Broken chain")
        check(body["scope"] == "local" and body["eligible"] is False, "Unexpected scope")
        head = digest(head.encode() + encode(body))
        check(head == row["audit_sha256"], "History digest mismatch")
    check(source_id() == latest["revision"], "Sample changed since snapshot")
    policy = json.loads(Path("config/policy.json").read_bytes())
    check(digest(encode(policy)) == latest["policy_sha256"], "Policy changed since snapshot")
    check(sarif(latest) == json.loads((base / "local.sarif").read_bytes()), "SARIF mismatch")
    suite = ElementTree.parse(base / "local.junit.xml").getroot()
    check(int(suite.attrib["tests"]) == len(latest["checks"]) + 1, "JUnit count mismatch")
    print(f"Verified {len(snapshot)} local records, sample, policy, SARIF and JUnit test count.")
    print("Audit head", head)


if __name__ == "__main__":
    verify()
