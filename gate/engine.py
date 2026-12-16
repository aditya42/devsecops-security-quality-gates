"""Pure policy evaluation. A successful check is different from a release authorization."""
from datetime import datetime, timezone, timedelta
import re

from .adapters import TOOLS, LOCAL, LEVELS, MAX_BYTES, check, digest, encode, decode, parse, Invalid

SCOPES = {"demo": tuple(TOOLS), "release": tuple(TOOLS), "local": LOCAL}
EXITS = {"PASS": 0, "ACCEPTED": 0, "BLOCK": 1, "INCOMPLETE": 2}


def now_utc():
    return datetime.now(timezone.utc).replace(microsecond=0)


def moment(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    check(dt.utcoffset() == timedelta(0), "UTC timestamp required")
    return dt


def validate_policy(policy):
    check(isinstance(policy, dict) and set(policy) == {"version", "max_medium", "max_exception_days",
          "max_evidence_minutes", "approvers", "exceptions"}, "Invalid policy fields")
    check(type(policy["version"]) is int and policy["version"] == 1, "Unsupported policy")
    for field, low, high in [("max_medium", 0, 100), ("max_exception_days", 1, 30),
                             ("max_evidence_minutes", 1, 240)]:
        v = policy[field]
        check(type(v) is int and low <= v <= high, "Invalid policy limit")
    approvers = policy["approvers"]
    check(isinstance(approvers, list) and approvers and all(
        isinstance(a, str) and re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", a) for a in approvers), "Invalid approver")
    check(isinstance(policy["exceptions"], list), "Invalid exception list")
    seen = set()
    for e in policy["exceptions"]:
        check(isinstance(e, dict) and set(e) == {"fingerprint", "ticket", "owner", "approver",
              "reason", "approved_at", "expires_at"}, "Invalid exception fields")
        check(all(isinstance(v, str) for v in e.values()), "Invalid exception values")
        check(re.fullmatch(r"[a-f0-9]{64}", e["fingerprint"]) and e["fingerprint"] not in seen,
              "Invalid or duplicate exception fingerprint")
        seen.add(e["fingerprint"])
        check(e["approver"] in approvers and e["owner"].casefold() != e["approver"].casefold(),
              "Independent approver required")
        check(re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", e["owner"]) and
              re.fullmatch(r"[A-Z][A-Z0-9]{1,14}-[1-9][0-9]{0,9}", e["ticket"]), "Missing owner or ticket")
        check(12 <= len(e["reason"].strip()) <= 220 and e["reason"].isprintable(), "Invalid reason")
        duration = moment(e["expires_at"]) - moment(e["approved_at"])
        check(timedelta(0) < duration <= timedelta(days=policy["max_exception_days"]),
              "Invalid exception window")


def receipt(raw, tool, revision, at, success=True):
    return {"tool": tool, "revision": revision, "finished": at.isoformat(),
            "success": success, "sha256": digest(raw)}


def assess(directory, scope, revision, policy, when=None):
    when = when or now_utc()
    check(scope in SCOPES, "Unknown execution mode")
    check(re.fullmatch("[a-f0-9]{40,64}", revision), "Invalid revision")
    errors, checks, findings, grants = [], [], [], []
    try:
        validate_policy(policy)
        cutoff = policy["max_evidence_minutes"]
    except (ValueError, TypeError, AttributeError, OverflowError):
        errors.append("Invalid policy or exception configuration")
        policy = None
        cutoff = 60
    for tool in SCOPES[scope]:
        state = {"tool": tool, "name": TOOLS[tool][0], "category": TOOLS[tool][1],
                 "status": "incomplete", "count": None}
        checks.append(state)
        try:
            record = directory / (tool + ".receipt.json")
            path = directory / (tool + ".json")
            check(not record.is_symlink() and record.is_file() and record.stat().st_size <= 8192,
                  "Missing or invalid receipt")
            meta = decode(record.read_bytes())
            check(meta["success"] is True, "Scanner did not complete")
            check(meta["tool"] == tool and meta["revision"] == revision, "Revision or tool mismatch")
            age = when - moment(meta["finished"])
            check(timedelta(0) <= age <= timedelta(minutes=cutoff), "Stale or future evidence")
            check(not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_BYTES,
                  "Missing or oversized report")
            raw = path.read_bytes()
            check(digest(raw) == meta["sha256"], "Report digest mismatch")
            rows = parse(tool, raw)
            state.update(status="complete", count=len(rows), sha256=digest(raw), finished=meta["finished"])
            findings.extend(rows)
        except (Invalid, KeyError, OSError, ValueError, TypeError, AttributeError, OverflowError) as exc:
            reason = str(exc) if isinstance(exc, Invalid) else "Invalid evidence"
            state["reason"] = reason
            errors.append(state["name"] + " — " + reason)
    by_id = {r["fingerprint"]: r for r in findings}
    if policy:
        for request in policy["exceptions"]:
            row = by_id.get(request["fingerprint"])
            start, end = moment(request["approved_at"]), moment(request["expires_at"])
            if not row:
                status = "unmatched"
            elif row["severity"] == "critical" or row["scanner"] == "gitleaks":
                status = "prohibited"
            elif end <= when:
                status = "expired"
            elif when < start:
                status = "scheduled"
            else:
                status = "active"
                row["ticket"] = request["ticket"]
            grants.append(dict(request, status=status))
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["scanner"], f["fingerprint"]))
    counts = {sev: sum(r["severity"] == sev and "ticket" not in r for r in findings) for sev in LEVELS}
    reasons = []
    limit = policy["max_medium"] if policy else 0
    if counts["critical"]:
        reasons.append("Critical findings require remediation")
    if counts["high"]:
        reasons.append("High findings need remediation or a valid exception")
    if counts["medium"] > limit:
        reasons.append("Medium count exceeds the budget of " + str(limit))
    verdict = ("INCOMPLETE" if errors else "BLOCK" if reasons else
               "ACCEPTED" if any("ticket" in r for r in findings) else "PASS")
    for row in findings:
        row["action"] = "accepted" if "ticket" in row else (
            "block" if row["severity"] in ("critical", "high") or
            (row["severity"] == "medium" and counts["medium"] > limit) else "review")
    return {"scope": scope, "revision": revision, "observed": when.isoformat(), "verdict": verdict,
            "eligible": scope == "release" and EXITS[verdict] == 0, "errors": errors, "reasons": reasons,
            "policy_sha256": digest(encode(policy)) if policy else None, "max_medium": limit,
            "checks": checks, "findings": findings, "exceptions": grants, "counts": counts}
