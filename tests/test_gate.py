import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from datetime import timedelta
from copy import deepcopy
from xml.etree import ElementTree as ET
import subprocess
import sys

from gate.adapters import Invalid, decode, encode, parse, score_band, TOOLS
from gate.demo import bundle, examples, example_policy, simulate
from gate.engine import assess, EXITS, now_utc, receipt
from gate.history import audit
from gate.report import write_reports, junit, sarif


class Checks(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.time = now_utc()
        self.rev = "b" * 40
        self.reports = examples()
        self.reports["gitleaks"] = []
        self.reports["codeql"]["runs"][0]["results"] = []
        self.reports["trivy"]["Results"][0]["Vulnerabilities"] = []
        self.policy = example_policy()
        self.save()

    def save(self):
        bundle(self.root, self.reports, self.rev, self.time)

    def result(self, scope="release", at=None):
        return assess(self.root, scope, self.rev, self.policy, at or self.time)

    def incomplete(self):
        item = self.result()
        self.assertEqual(item["verdict"], "INCOMPLETE")
        self.assertFalse(item["eligible"])
        self.assertTrue(item["errors"])

    def grant(self, name="codeql"):
        self.reports[name] = examples()[name]
        self.save()
        fid = parse(name, encode(self.reports[name]))[0]["fingerprint"]
        e = dict(ticket="SEC-42", fingerprint=fid, owner="service-owner", approver="security-reviewer",
                 approved_at=self.time.isoformat(), expires_at=(self.time + timedelta(days=1)).isoformat(),
                 reason="Remediation tracked for the next milestone.")
        self.policy["exceptions"].append(e)
        return e

    def test_exact_medium_budget(self):
        result = self.result()
        self.assertEqual(result["counts"]["medium"], 2)
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["eligible"])

    def test_exceeded_medium_budget(self):
        self.policy["max_medium"] = 1
        self.assertEqual(self.result()["verdict"], "BLOCK")

    def test_high_blocks(self):
        self.reports["trivy"] = examples()["trivy"]
        self.save()
        self.assertEqual(self.result()["verdict"], "BLOCK")

    def test_demo_and_local_never_authorize(self):
        for scope in ("demo", "local"):
            self.assertEqual(self.result(scope)["verdict"], "PASS")
            self.assertFalse(self.result(scope)["eligible"])

    def test_missing_tool_even_if_another_blocks(self):
        self.reports["gitleaks"] = examples()["gitleaks"]
        self.save()
        (self.root / "zap.json").unlink()
        self.incomplete()

    def test_each_receipt_is_required(self):
        for name in TOOLS:
            with self.subTest(name=name):
                self.save()
                (self.root / (name + ".receipt.json")).unlink()
                self.incomplete()

    def test_failed_tool_or_incorrect_receipt(self):
        path = self.root / "zap.receipt.json"
        initial = decode(path.read_bytes())
        for edit in [dict(success=False), dict(success=1), dict(tool="trivy"),
                     dict(revision="a"*40), dict(finished="missing")]:
            path.write_bytes(encode(dict(initial, **edit)))
            self.incomplete()

    def test_tampered_report(self):
        (self.root / "gitleaks.json").write_bytes(b"[]\n")
        self.incomplete()

    def test_symlink_rejected(self):
        p = self.root / "gitleaks.json"
        p.rename(self.root / "backup")
        p.symlink_to(self.root / "backup")
        self.incomplete()

    def test_age_limit_inclusive(self):
        self.assertTrue(self.result(at=self.time + timedelta(minutes=90))["eligible"])
        for minutes in (-1, 91):
            self.assertEqual(self.result(at=self.time + timedelta(minutes=minutes))["verdict"], "INCOMPLETE")

    def test_invalid_json_even_with_matching_hash(self):
        for raw in (b"", b"null", b"NaN", b"{}", b"{", b'{"x":2,"x":1}'):
            (self.root / "gitleaks.json").write_bytes(raw)
            record = receipt(raw, "gitleaks", self.rev, self.time)
            (self.root / "gitleaks.receipt.json").write_bytes(encode(record))
            self.incomplete()

    def test_duplicate_keys_and_nonfinite_values(self):
        for value in (b'{"results":[1],"results":[]}', b'[NaN]', b'Infinity'):
            with self.assertRaises(Invalid):
                decode(value)

    def test_disallow_unknown_policy_fields(self):
        self.policy["ignore"] = "*"
        self.incomplete()

    def test_reject_invalid_limits(self):
        for field, val in [("max_medium", True), ("max_exception_days", 31), ("max_medium", -1),
                           ("max_evidence_minutes", 0), ("approvers", [])]:
            self.policy = dict(example_policy(), **{field: val})
            self.incomplete()

    def test_active_exception(self):
        self.grant()
        r = self.result()
        self.assertEqual(r["verdict"], "ACCEPTED")
        self.assertTrue(r["eligible"])
        self.assertEqual(r["findings"][0]["ticket"], "SEC-42")
        self.assertEqual(r["counts"]["high"], 0)

    def test_exact_expiry(self):
        e = self.grant()
        e.update(approved_at=(self.time - timedelta(days=1)).isoformat(), expires_at=self.time.isoformat())
        self.assertEqual(self.result()["verdict"], "BLOCK")
        self.assertEqual(self.result()["exceptions"][0]["status"], "expired")

    def test_scheduled(self):
        self.grant()["approved_at"] = (self.time + timedelta(hours=1)).isoformat()
        self.assertEqual(self.result()["verdict"], "BLOCK")
        self.assertEqual(self.result()["exceptions"][0]["status"], "scheduled")

    def test_unmatched_exception_cannot_cover_other_item(self):
        self.grant()["fingerprint"] = "1" * 64
        self.assertEqual(self.result()["verdict"], "BLOCK")
        self.assertEqual(self.result()["exceptions"][0]["status"], "unmatched")

    def test_critical_and_secret_never_waived(self):
        self.grant("gitleaks")
        self.grant("codeql")
        self.reports["codeql"]["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = "9.9"
        self.save()
        self.assertEqual(self.result()["verdict"], "BLOCK")
        self.assertEqual([e["status"] for e in self.result()["exceptions"]], ["prohibited"] * 2)

    def test_no_self_review_or_unknown_approver(self):
        e = self.grant()
        e["owner"] = "SECURITY-REVIEWER"
        self.incomplete()
        e.update(owner="team", approver="anonymous")
        self.incomplete()

    def test_no_duplicate_exceptions(self):
        e = self.grant()
        self.policy["exceptions"].append(e.copy())
        self.incomplete()

    def test_required_exception_metadata(self):
        e = self.grant()
        for field in e:
            self.policy["exceptions"] = [{k:v for k,v in e.items() if k != field}]
            self.incomplete()

    def test_expiry_limits_and_timezones(self):
        e = self.grant()
        for value in [self.time.isoformat(), (self.time + timedelta(days=15)).isoformat(),
                      (self.time + timedelta(hours=3)).replace(tzinfo=None).isoformat()]:
            e.update(expires_at=value)
            self.incomplete()

    def test_severity_boundaries(self):
        self.assertEqual([score_band(s) for s in (0, .1, 4, 7, 9, 10)],
                         ["info","low","medium","high","critical","critical"])
        for value in (True, 11, -1, "nan"):
            with self.assertRaises(Invalid):
                score_band(value)

    def test_unknown_severity(self):
        self.reports["semgrep"]["results"][0]["extra"]["severity"] = "unknown"
        self.save()
        self.incomplete()

    def test_duplicate_results_keep_worst(self):
        d = self.reports["semgrep"]
        for new in ("ERROR", "INFO"):
            item = deepcopy(d["results"][0])
            item["extra"]["severity"] = new
            d["results"].append(item)
        self.save()
        self.assertEqual(len(parse("semgrep", encode(d))), 1)
        self.assertEqual(self.result()["verdict"], "BLOCK")

    def test_missing_coverage(self):
        mutations = {
            "semgrep": {"paths": {"scanned": []}},
            "codeql": {"runs": []},
            "dependency-check": {"dependencies": [{"fileName":"unexpected.jar"}]},
            "trivy": {"ArtifactName": "different:tag"},
            "zap": {"site": []}
        }
        for tool, edits in mutations.items():
            with self.subTest(tool=tool), self.assertRaises(Invalid):
                parse(tool, encode(dict(self.reports[tool], **edits)))

    def test_scanner_embedded_error(self):
        self.reports["semgrep"]["errors"] = ["internal error"]
        self.reports["codeql"]["runs"][0]["invocations"][0]["executionSuccessful"] = False
        self.reports["dependency-check"]["analysisExceptions"] = ["analysis failed"]
        self.save()
        self.assertEqual(len(self.result()["errors"]), 3)
        self.incomplete()

    def test_zap_only_sample_routes(self):
        site = self.reports["zap"]["site"][0]
        site["alerts"][0]["instances"][0]["uri"] += "other"
        self.save()
        self.incomplete()
        site.update({"@name":"unexpected", "alerts":[]})
        self.save()
        self.incomplete()

    def test_trivy_archive_identity(self):
        img = self.reports["trivy"]
        img.update(ArtifactName="/reports/sample.tar", Metadata={"RepoTags":["quality-sample:v1"]})
        self.save()
        self.assertEqual(self.result()["verdict"], "PASS")

    def test_hash_chain_detects_modification(self):
        db = self.root / "history.db"
        one = audit(db, "release", self.result())[0]
        two = audit(db, "release", self.result())[-1]
        self.assertEqual(one["audit_sha256"], two["previous_sha256"])
        conn = sqlite3.connect(db)
        with conn:
            conn.execute("UPDATE runs SET body='{}' WHERE id=1")
        conn.close()
        with self.assertRaises(Invalid):
            audit(db, "release")

    def test_cannot_mix_histories(self):
        db = self.root / "history.db"
        audit(db, "local", self.result("local"))
        with self.assertRaises(Invalid):
            audit(db, "release", self.result())

    def test_release_guard(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS":"false"}):
            with TemporaryDirectory() as cwd:
                env = dict(os.environ, PYTHONPATH=str(Path.cwd()))
                Path(cwd, "config").mkdir()
                Path(cwd, "config", "policy.json").write_bytes(encode(self.policy))
                r = subprocess.run([sys.executable, "-m", "gate", "release"], env=env, cwd=cwd, capture_output=True)
                self.assertEqual(r.returncode, 2)
                self.assertIn(b"main-branch workflow", r.stderr)


class Demo(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = simulate()

    def test_verdict_sequence_and_exit_codes(self):
        self.assertEqual([EXITS[r["verdict"]] for r in self.rows], [1,0,1,2,0,1])
        self.assertFalse(any(r["eligible"] for r in self.rows))

    def test_remediation_skips_incomplete(self):
        self.assertFalse(self.rows[3]["changes"]["verified"])
        self.assertEqual(self.rows[3]["changes"]["resolved"], [])
        self.assertEqual(len(self.rows[4]["changes"]["resolved"]), 3)
        self.assertEqual(len(self.rows[5]["changes"]["new"]), 4)

    def test_no_raw_matched_content_in_exports(self):
        with TemporaryDirectory() as tmp:
            write_reports(self.rows[:1], tmp)
            files = list(Path(tmp).iterdir())
            self.assertEqual(len(files), 4)
            for f in files:
                raw = f.read_bytes()
                self.assertNotIn(b"SYNTHETIC-DO-NOT-EXPORT", raw)
                self.assertNotIn(b"fixture.properties", raw)

    def test_dashboard_protects_embedded_json(self):
        with TemporaryDirectory() as tmp:
            rows = deepcopy(self.rows)
            rows[1]["exceptions"][0]["reason"] = "</script><div>untrusted & input</div>"
            write_reports(rows, tmp)
            page = Path(tmp, "index.html").read_text()
            self.assertNotIn("</script><div>", page)
            self.assertIn(r"\u003c/script\u003e", page)

    def test_sarif_exception_and_incomplete(self):
        r = sarif(self.rows[1])["runs"][0]
        self.assertEqual(r["results"][0]["suppressions"][0]["justification"], "SEC-142")
        self.assertFalse(sarif(self.rows[3])["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_junit_counts(self):
        for item in self.rows:
            root = ET.fromstring(junit(item))
            self.assertEqual(int(root.attrib["tests"]), len(root.findall("testcase")))
            for label in ("error", "failure"):
                self.assertEqual(int(root.attrib[label + "s"]), len(root.findall(".//" + label)))
