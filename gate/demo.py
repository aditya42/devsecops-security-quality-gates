"""Synthetic examples only. Every snapshot exercises the same adapters as CI."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from .adapters import digest, encode, parse
from .engine import assess, now_utc, receipt
from .history import audit


def examples():
    return {
        "codeql": {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [
                {"id": "java/demo-policy", "properties": {"security-severity": "7.8"}}]}},
            "invocations": [{"executionSuccessful": True}],
            "results": [{"ruleId": "java/demo-policy", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "sample/Example.java"}, "region": {"startLine": 18}}}]}]
        }]},
        "semgrep": {"paths": {"scanned": ["sample/Sample.java"]}, "errors": [], "results": [
            {"check_id": "discourage-debug-output", "path": "sample/Sample.java",
             "start": {"line": 34}, "extra": {"severity": "WARNING"}}]},
        "gitleaks": [{"RuleID": "test-marker", "File": "fixture.properties", "StartLine": 5,
                      "Match": "SYNTHETIC-DO-NOT-EXPORT", "Secret": "SYNTHETIC-DO-NOT-EXPORT"}],
        "dependency-check": {"dependencies": [{"fileName": "commons-lang3-example.jar"},
            {"fileName": "sample-util.jar", "vulnerabilities": [
                {"name": "DEMO-SCA-02", "severity": "MEDIUM"}]}]},
        "trivy": {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": "quality-sample:demo",
                  "Results": [{"Class": "os-pkgs", "Target": "demo-os", "Vulnerabilities": [
                      {"VulnerabilityID": "DEMO-IMG-06", "Severity": "HIGH", "PkgName": "sample-lib",
                       "InstalledVersion": "0.0-demo"}]}]},
        "zap": {"site": [{"@name": "http://127.0.0.1:18086", "alerts": [
            {"pluginid": "10020", "riskcode": "1",
             "instances": [{"uri": "http://127.0.0.1:18086/"}]}]}]},
    }


def bundle(folder, sources, rev, when):
    folder.mkdir(exist_ok=True, parents=True)
    for name, obj in sources.items():
        data = encode(obj)
        (folder / (name + ".json")).write_bytes(data)
        (folder / (name + ".receipt.json")).write_bytes(encode(receipt(data, name, rev, when)))


def example_policy():
    return {"version": 1, "max_medium": 2, "max_exception_days": 14, "max_evidence_minutes": 90,
            "approvers": ["security-reviewer"], "exceptions": []}


def simulate():
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        path = base / "demo.sqlite3"
        start = now_utc() - timedelta(days=5)
        policy = example_policy()
        reports = examples()
        fid = parse("codeql", encode(reports["codeql"]))[0]["fingerprint"]
        for index, title in enumerate(["First review", "Temporary exception", "Exception expired",
                                       "Missing evidence", "Fix verified", "New regression"]):
            at = start + timedelta(days=index)
            if index == 1:
                reports["gitleaks"] = []
                reports["trivy"]["Results"][0]["Vulnerabilities"] = []
                policy["exceptions"] = [{"fingerprint": fid, "owner": "demo-team", "ticket": "SEC-142",
                    "approver": "security-reviewer", "reason": "Temporary approval during the sample migration.",
                    "approved_at": at.isoformat(), "expires_at": (at + timedelta(hours=20)).isoformat()}]
            if index == 3:
                reports["codeql"]["runs"][0]["results"] = []
                reports["semgrep"]["results"] = []
                reports["dependency-check"]["dependencies"][1].pop("vulnerabilities")
            if index == 5:
                reports = examples()
                reports["gitleaks"] = []
                policy["exceptions"] = []
            revision = digest(("simulated/" + title).encode())[:40]
            folder = base / str(index)
            bundle(folder, {k: v for k, v in reports.items() if not (index == 3 and k == "codeql")}, revision, at)
            result = assess(folder, "demo", revision, policy, at)
            result["label"] = title
            records = audit(path, "demo", result)
        return records
