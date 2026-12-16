"""Map native scanner formats to a small allowlist of fields. Never retain raw messages."""
import hashlib
import json
import math
import re

TOOLS = {
    "codeql": ("CodeQL", "Static analysis"),
    "semgrep": ("Semgrep", "Static analysis"),
    "dependency-check": ("Dependency-Check", "Dependencies"),
    "gitleaks": ("Gitleaks", "Secrets"),
    "trivy": ("Trivy", "Container image"),
    "zap": ("ZAP", "Passive HTTP"),
}
LOCAL = ("semgrep", "gitleaks", "zap")
LEVELS = ("critical", "high", "medium", "low", "info")
MAX_BYTES = 64 * 1024 * 1024


class Invalid(ValueError):
    """Missing, unsupported or incomplete input."""


def check(ok, reason="Invalid report structure"):
    if not ok:
        raise Invalid(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(data):
    def unique(pairs):
        obj = dict(pairs)
        check(len(obj) == len(pairs), "Duplicate JSON key")
        return obj

    def reject(_):
        raise Invalid("Non-finite number")
    check(0 < len(data) <= MAX_BYTES, "Invalid evidence size")
    try:
        return json.loads(data, object_pairs_hook=unique, parse_constant=reject)
    except (ValueError, RecursionError) as exc:
        raise Invalid("Unreadable JSON") from exc


def items(v, required=False):
    check(isinstance(v, list) and (not required or len(v) > 0))
    return v


def string(v):
    check(isinstance(v, str) and 0 < len(v.strip()) <= 4096)
    return v.strip()


def level(raw):
    name = string(raw).lower()
    name = {"moderate": "medium", "informational": "info", "none": "info"}.get(name, name)
    check(name in LEVELS, "Unknown severity")
    return name


def score_band(value):
    check(not isinstance(value, bool))
    score = float(value)
    check(math.isfinite(score) and 0 <= score <= 10)
    for threshold, name in [(9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")]:
        if score >= threshold:
            return name
    return "info"


def label(s):
    return re.sub(r"[^A-Za-z0-9._@+/-]", "_", string(s))[:120]


def finding(tool, rule, severity, location, line=0, identity=None):
    rule = string(rule)
    check(severity in LEVELS and type(line) is int and 0 <= line < 100_000_000)
    location = string(location).replace("\\", "/")
    component = label(location.rsplit("/", 1)[-1] or "root")
    if tool == "gitleaks":
        component = "Source file " + digest(location.encode())[:10]
    fid = digest(encode([tool, rule, location, identity or line]))
    return dict(scanner=tool, rule=label(rule), severity=severity,
                component=component, line=line, fingerprint=fid)


def codeql(data):
    check(data["version"] == "2.1.0")
    for run in items(data["runs"], True):
        driver = run["tool"]["driver"]
        check(driver["name"] == "CodeQL")
        rules = {string(r["id"]): r for group in [driver] + items(run["tool"].get("extensions", []))
                 for r in items(group.get("rules", []))}
        check(rules, "Missing CodeQL rule inventory")
        for invocation in items(run.get("invocations", [])):
            check(invocation["executionSuccessful"] is True, "CodeQL execution failed")
        for r in items(run["results"]):
            rid = string(r["ruleId"])
            meta = rules[rid]
            score = meta.get("properties", {}).get("security-severity")
            if score is not None:
                sev = score_band(score)
            else:
                raw = r.get("level", meta.get("defaultConfiguration", {}).get("level", "warning"))
                sev = {"error": "high", "warning": "medium", "note": "low", "none": "info"}[raw]
            loc = items(r["locations"], True)[0]["physicalLocation"]
            yield finding("codeql", rid, sev, loc["artifactLocation"]["uri"],
                          loc.get("region", {}).get("startLine", 0),
                          r.get("partialFingerprints", {}).get("primaryLocationLineHash"))


def semgrep(data):
    check(items(data["errors"]) == [], "Semgrep reported errors")
    check(any(string(p).endswith("/Sample.java") for p in items(data["paths"]["scanned"], True)),
          "Semgrep missed the Java sample")
    for r in items(data["results"]):
        raw = string(r["extra"]["severity"]).upper()
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(raw)
        yield finding("semgrep", r["check_id"], sev or level(raw), r["path"], r["start"]["line"])


def dependencies(data):
    check(not data.get("analysisExceptions"), "Dependency analysis errors")
    rows = items(data["dependencies"], True)
    check(any("commons-lang3" in string(r["fileName"]) for r in rows), "Missing dependency inventory")
    for dep in rows:
        check(not dep.get("analysisExceptions"), "Dependency analysis errors")
        for v in items(dep.get("vulnerabilities", [])):
            raw = v.get("severity") or v.get("cvssv3", {}).get("baseSeverity")
            yield finding("dependency-check", v["name"], level(raw), dep["fileName"])


def gitleaks(data):
    for r in items(data):
        yield finding("gitleaks", r["RuleID"], "critical", r["File"], r["StartLine"])


def trivy(data):
    check(data["SchemaVersion"] == 2 and data["ArtifactType"] == "container_image")
    name = string(data["ArtifactName"])
    tags = items(data.get("Metadata", {}).get("RepoTags") or [])
    check(name.startswith("quality-sample:") or
          (name == "/reports/sample.tar" and any(string(t).startswith("quality-sample:") for t in tags)),
          "Unexpected container")
    for row in items(data["Results"], True):
        check(row["Class"] in {"os-pkgs", "lang-pkgs"})
        for v in items(row.get("Vulnerabilities", [])):
            yield finding("trivy", v["VulnerabilityID"], level(v["Severity"]), v["PkgName"],
                          identity=[row["Class"], string(v["InstalledVersion"])])


def zap(data):
    origin = "http://127.0.0.1:18086"
    for site in items(data["site"], True):
        check(site["@name"] == origin, "Unexpected passive scan scope")
        for alert in items(site["alerts"]):
            sev = {"0": "info", "1": "low", "2": "medium", "3": "high"}[str(alert["riskcode"])]
            for instance in items(alert["instances"], True):
                uri = instance["uri"]
                check(uri in (origin + "/", origin + "/health"), "Unexpected passive scan route")
                yield finding("zap", str(int(alert["pluginid"])), sev, uri[len(origin):],
                              identity=instance.get("param") or "response")


PARSERS = {"codeql": codeql, "semgrep": semgrep, "dependency-check": dependencies,
           "gitleaks": gitleaks, "trivy": trivy, "zap": zap}


def parse(tool, raw):
    try:
        results = list(PARSERS[tool](decode(raw)))
        # When duplicate rows disagree, the highest severity wins.
        ranked = sorted(results, key=lambda r: LEVELS.index(r["severity"]), reverse=True)
        return list({r["fingerprint"]: r for r in ranked}.values())
    except Invalid:
        raise
    except (TypeError, AttributeError, ValueError, IndexError, KeyError, OverflowError) as exc:
        raise Invalid("Unrecognized report structure") from exc
