"""Portable evidence. No raw results, source snippets or matched secrets are exported."""
from pathlib import Path
import json
import xml.etree.ElementTree as ET


def sarif(result):
    rows = []
    for f in result["findings"]:
        row = {"ruleId": f["scanner"] + "/" + f["rule"],
               "level": {"block": "error", "accepted": "note", "review": "warning"}[f["action"]],
               "message": {"text": f["severity"].upper() + " · " + f["rule"] + " · " + f["component"]},
               "partialFingerprints": {"gateFingerprint/v1": f["fingerprint"]},
               "properties": {"action": f["action"], "severity": f["severity"], "scanner": f["scanner"]}}
        if "ticket" in f:
            row["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f["ticket"]}]
        rows.append(row)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "DevSecOps Security Quality Gates", "version": "1.0.0"}},
                      "invocations": [{"executionSuccessful": result["verdict"] != "INCOMPLETE"}],
                      "properties": {"decision": result["verdict"], "scope": result["scope"]},
                      "results": rows}]}


def junit(result):
    failures = int(result["verdict"] == "BLOCK")
    errors = sum(c["status"] != "complete" for c in result["checks"]) + int(result["verdict"] == "INCOMPLETE")
    root = ET.Element("testsuite", name="security-quality-" + result["scope"],
                      tests=str(len(result["checks"]) + 1), failures=str(failures), errors=str(errors))
    for sc in result["checks"]:
        case = ET.SubElement(root, "testcase", name=sc["name"], classname="Evidence")
        if sc["status"] != "complete":
            ET.SubElement(case, "error", message=sc["reason"])
    gate = ET.SubElement(root, "testcase", name="Policy", classname="Decision")
    if failures:
        ET.SubElement(gate, "failure", message=" / ".join(result["reasons"]))
    elif errors:
        ET.SubElement(gate, "error", message=" / ".join(result["errors"]))
    return ET.tostring(root, encoding="unicode")


def write_reports(runs, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    # Keep unredacted governance records in the private history only.
    if runs[-1]["scope"] == "release":
        from copy import deepcopy
        from .adapters import digest
        runs = deepcopy(runs)
        for row in runs:
            for grant in row["exceptions"]:
                for field in ("owner", "approver", "ticket"):
                    grant[field] = "ref-" + digest(grant[field].encode())[:16]
                grant["reason"] = "Restricted to authorized reviewers"
            for finding in row["findings"]:
                if "ticket" in finding:
                    finding["ticket"] = "ref-" + digest(finding["ticket"].encode())[:16]
    data = runs[-1]
    page = Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    blob = json.dumps(runs[-40:], ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    blob = blob.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    results = {"index.html": page.replace("__HISTORY__", blob),
               "decision.json": json.dumps(data, indent=2),
               "results.sarif": json.dumps(sarif(data), indent=2),
               "junit.xml": junit(data)}
    for name, text in results.items():
        temp = output / (name + ".tmp")
        temp.write_text(text + "\n", encoding="utf-8")
        temp.replace(output / name)
