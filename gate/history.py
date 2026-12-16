"""Append normalized decisions to SQLite. External storage is needed to independently anchor a hash."""
import json
import sqlite3
from contextlib import closing
from .adapters import check, digest, encode


def compare(result, baseline):
    complete = result["verdict"] != "INCOMPLETE"
    previous = {r["fingerprint"]: r for r in baseline["findings"]} if baseline else {}
    current = {r["fingerprint"] for r in result["findings"]}
    delta = {"new": [], "persistent": [], "resolved": [], "verified": complete and baseline is not None}
    for f in result["findings"]:
        state = "unverified" if not complete else "persistent" if f["fingerprint"] in previous else "new"
        f["change"] = state
        if complete:
            delta[state].append(f["fingerprint"])
    if delta["verified"]:
        delta["resolved"] = [{k: r[k] for k in ("fingerprint", "rule", "severity", "scanner")}
                             for fid, r in previous.items() if fid not in current]
    result["changes"] = delta
    return result


def audit(path, scope, append=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)")
        records, previous = [], "0" * 64
        for index, body, expected in conn.execute("SELECT id, body, hash FROM runs ORDER BY id"):
            check(index == len(records) + 1 and digest(previous.encode() + body.encode()) == expected,
                  "Audit history failed verification")
            item = json.loads(body)
            check(item["scope"] == scope, "History belongs to a different mode")
            records.append(dict(item, audit_sha256=expected))
            previous = expected
        if append is not None:
            check(append["scope"] == scope, "Scope mismatch")
            baseline = next((r for r in reversed(records) if r["verdict"] != "INCOMPLETE"), None)
            item = compare(append, baseline)
            item["run"] = len(records) + 1
            item["previous_sha256"] = previous
            body = encode(item)
            head = digest(previous.encode() + body)
            conn.execute("INSERT INTO runs(body,hash) VALUES (?,?)", (body.decode(), head))
            records.append(dict(item, audit_sha256=head))
        return records
