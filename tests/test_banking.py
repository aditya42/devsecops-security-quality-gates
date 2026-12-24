import json
import sqlite3
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from gate.adapters import encode, parse, Invalid
from gate.banking import REFERENCE, restore_snapshot, review, decide, authenticate, export, history
from gate.demo import examples, bundle, example_policy
from gate.engine import assess, now_utc
from gate.history import audit


class Banking(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "approval.db"
        self.at = now_utc()
        self.rev = "a"*40
        reports = examples()
        reports["gitleaks"] = []
        reports["trivy"]["Results"][0]["Vulnerabilities"] = []
        finding = parse("codeql", encode(reports["codeql"]))[0]
        self.grant = dict(fingerprint=finding["fingerprint"], ticket="BANK-22",
                          owner="fixture-owner", approver="security-reviewer",
                          reason="Review synthetic customer record migration",
                          approved_at=self.at.isoformat(),
                          expires_at=(self.at+timedelta(hours=1)).isoformat())
        self.policy = dict(example_policy(), exceptions=[self.grant])
        bundle(self.base, reports, self.rev, self.at)
        scan = assess(self.base, "release", self.rev, self.policy, self.at)
        self.result = audit(self.base / "scanner.db", "release", scan)[-1]
        self.assertEqual(self.result["verdict"], "ACCEPTED")

    def act(self, action, who="security-reviewer"):
        return review(self.path, action, who, self.grant, self.policy, self.at)

    def evaluate(self, **changes):
        args = dict(result=self.result, policy=self.policy, bank=REFERENCE,
                    revision=self.rev, now=self.at)
        return decide(self.path, "ci", **(args | changes))

    def test_separation(self):
        users = {"reader": {"role":"auditor", "token":"a"*40}}
        self.assertEqual(authenticate("history", users, "a"*40), "reader")
        for operation in ["approve","revoke","request","decide"]:
            self.assertRaises(Invalid, authenticate, operation, users, "a"*40)
        self.assertRaises(Invalid, authenticate, "history", users, "wrong")
        self.assertRaises(Invalid, self.act, "approve")
        self.act("request","fixture-owner")
        self.assertRaises(Invalid, self.act, "approve", "fixture-owner")
        self.act("reject")
        self.assertRaises(Invalid, self.act, "approve")
        self.assertEqual(self.evaluate()["verdict"], "BLOCK")

    def test_decision_chain(self):
        self.assertEqual(self.evaluate()["verdict"], "BLOCK")
        self.act("request","fixture-owner")
        approval = self.act("approve")
        granted = self.evaluate()
        self.assertEqual(granted["verdict"], "GO")
        self.assertEqual(granted["approvals"], [approval["hash"]])
        self.assertEqual(granted["scanner"], self.result["audit_sha256"])
        self.act("revoke")
        self.assertEqual(self.evaluate()["verdict"], "BLOCK")
        with history(self.path) as (_, rows):
            public = json.dumps(export(rows))
            for value in ["security-reviewer","fixture-owner","BANK-22",self.grant["reason"]]:
                self.assertNotIn(value, public)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE events SET body='{}' WHERE seq=1")
        self.assertRaises(Invalid, self.evaluate)

    def test_missing_stale_or_modified(self):
        self.act("request","fixture-owner")
        self.act("approve")
        for diff in [dict(scope="demo"), dict(verdict="INCOMPLETE"), dict(eligible=False)]:
            self.assertEqual(self.evaluate(result=self.result | diff)["verdict"],"BLOCK")
        self.assertEqual(self.evaluate(now=self.at+timedelta(hours=1))["verdict"],"BLOCK")
        self.assertEqual(self.evaluate(now=self.at+timedelta(days=1))["verdict"],"BLOCK")
        self.assertRaises(Invalid, self.evaluate, bank=REFERENCE | {"posted":31})
        self.assertRaises(Invalid, self.evaluate, bank=REFERENCE | {"email":"test"})
        self.assertRaises(Invalid, self.evaluate, revision="b"*40)
        self.assertRaises(Invalid, self.evaluate, policy=example_policy())

    def test_snapshot(self):
        self.act("request","fixture-owner")
        self.act("approve")
        with history(self.path) as (_, rows):
            raw = encode(rows)
        copy = self.base / "copy.db"
        restore_snapshot(copy, raw)
        self.assertRaises(Invalid, restore_snapshot, copy, raw)
        self.assertRaises(Invalid, restore_snapshot, self.base / "bad.db",
                          raw.replace(b"fixture-owner", b"changed-owner"))
        with history(copy) as (_, restored):
            self.assertEqual(restored, rows)

    def test_public_release_reports(self):
        from gate.report import write_reports
        out = self.base / "public"
        write_reports([self.result], out)
        for report in out.iterdir():
            for raw in ("BANK-22", self.grant["reason"], "fixture-owner", "security-reviewer"):
                self.assertNotIn(raw, report.read_text())
        self.assertEqual(self.result["exceptions"][0]["owner"], "fixture-owner")

    def test_unexceptioned_release(self):
        reports = examples()
        reports["gitleaks"] = []
        reports["trivy"]["Results"][0]["Vulnerabilities"] = []
        reports["codeql"]["runs"][0]["results"] = []
        bundle(self.base, reports, self.rev, self.at)
        policy = example_policy()
        scan = assess(self.base, "release", self.rev, policy, self.at)
        self.assertEqual(scan["verdict"], "PASS")
        result = audit(self.base / "scanner.db", "release", scan)[-1]
        self.assertEqual(self.evaluate(result=result,policy=policy)["verdict"], "GO")
