"""Banking release overlay. Only an existing eligible scanner run can qualify."""
import argparse
import hmac
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from .adapters import check, digest, encode, decode, Invalid
from .engine import moment, now_utc, validate_policy
from .history import audit

GENERATOR = "83d72c63e50339d833398ec2f06e12ead7c38e80"
REFERENCE = {"schema": 1, "currency": "INR", "customers": 10, "accounts": 10,
             "payments": 40, "posted": 32, "entries": 64, "reconciled": True,
             "maskedDigest": "3ae5e664990fa73a867611f2b190095fc0cfdc009f0f49735a8cac9e841b0e9a"}
ROLES = {"request": "owner", "approve": "reviewer", "reject": "reviewer",
         "revoke": "reviewer", "history": "auditor", "decide": "release"}


def authenticate(action, users, token):
    check(len(token) >= 32, "Access denied")
    matches = [(name, row) for name, row in users.items()
               if hmac.compare_digest(row["token"].encode(), token.encode())]
    check(len(matches) == 1, "Access denied")
    name, row = matches[0]
    check(re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", name) and
          row["role"] == ROLES[action], "Access denied")
    return name


@contextmanager
def history(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body TEXT, hash TEXT)")
            records = []
            head = "0" * 64
            for seq, body, fingerprint in db.execute("SELECT * FROM events ORDER BY seq"):
                row = decode(body.encode())
                check(seq == len(records)+1 and isinstance(row, dict) and row.get("previous") == head
                      and digest(body.encode()) == fingerprint, "Invalid governance history")
                records.append(dict(row, hash=fingerprint))
                head = fingerprint
            yield db, records
    finally:
        db.close()


def append(db, records, action, actor, at, **attributes):
    event = dict(action=action, actor=actor, at=at.isoformat(), **attributes,
                 previous=records[-1]["hash"] if records else "0"*64)
    raw = encode(event)
    head = digest(raw)
    db.execute("INSERT INTO events(body,hash) VALUES(?,?)", (raw.decode(), head))
    return dict(event, hash=head)


def review(path, action, actor, grant, policy, now):
    check(action in {"request","approve","reject","revoke"}, "Unknown transition")
    validate_policy(policy)
    check(grant in policy["exceptions"], "Grant absent from policy")
    check(actor == grant["owner" if action == "request" else "approver"], "Wrong identity")
    fingerprint = digest(encode(grant))
    with history(path) as (db, records):
        past = [r for r in records if r.get("grant") == fingerprint]
        last = past[-1]["action"] if past else None
        check(last == {"request": None, "approve": "request", "reject": "request",
                       "revoke": "approve"}[action], "Invalid approval transition")
        if action in ("request","approve"):
            check(now < moment(grant["expires_at"]), "Expired exception")
        return append(db, records, action, actor, now, grant=fingerprint, ticket=grant["ticket"],
                      finding=grant["fingerprint"], expires=grant["expires_at"])


def decide(path, actor, result, policy, bank, revision, now):
    validate_policy(policy)
    check(encode(bank) == encode(REFERENCE), "Missing or mismatched banking evidence")
    check(result["revision"] == revision and result["policy_sha256"] == digest(encode(policy)),
          "Revision or policy mismatch")
    with history(path) as (db, records):
        approvals = []
        reasons = []
        if not (result["eligible"] and result["scope"] == "release"
                and result["verdict"] in {"PASS", "ACCEPTED"} and not result["errors"]):
            reasons.append("Security gate not eligible")
        age = now - moment(result["observed"])
        if not timedelta(0) <= age <= timedelta(minutes=policy["max_evidence_minutes"]):
            reasons.append("Stale scanner decision")
        active = [g for g in result["exceptions"] if g["status"] == "active"]
        if result["verdict"] == "ACCEPTED" and not active:
            reasons.append("Missing approval evidence")
        for grant in active:
            fields = {k:v for k,v in grant.items() if k != "status"}
            key = digest(encode(fields))
            latest = next((r for r in reversed(records) if r.get("grant") == key), None)
            if (fields not in policy["exceptions"] or not latest or latest["action"] != "approve"
                    or latest["actor"] != grant["approver"] or moment(latest["at"]) > now
                    or not moment(grant["approved_at"]) <= now < moment(grant["expires_at"])):
                reasons.append("Unapproved or expired exception")
            else:
                approvals.append(latest["hash"])
        return append(db, records, "decision", actor, now,
                      revision=revision, generator=GENERATOR, fixture=digest(encode(bank)),
                      scanner=result["audit_sha256"], policy=result["policy_sha256"],
                      approvals=approvals, verdict="BLOCK" if reasons else "GO", reasons=reasons)


def export(records):
    # No free text, actor names, token values or raw scanner observations in reports.
    return [{**{k:v for k,v in r.items() if k not in {"actor","ticket"}},
             "actor_ref": digest(r["actor"].encode())[:16]} for r in records]


def restore_snapshot(path, raw):
    """Import an auditor snapshot supplied through a trusted CI secret."""
    records = decode(raw)
    check(isinstance(records, list) and records, "Invalid review snapshot")
    with history(path) as (db, existing):
        check(not existing, "Refusing to replace existing review history")
        head = "0"*64
        for row in records:
            expected = row.pop("hash")
            body = encode(row)
            check(row["previous"] == head and digest(body) == expected, "Invalid snapshot chain")
            db.execute("INSERT INTO events(body,hash) VALUES(?,?)", (body.decode(), expected))
            head = expected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=ROLES)
    parser.add_argument("--ticket")
    parser.add_argument("--private-snapshot", action="store_true")
    parser.add_argument("--revision")
    parser.add_argument("--fixture", type=Path, default=Path("build/banking/bank.json"))
    args = parser.parse_args()
    root = Path("build/banking")
    output = root / "public" / (args.action + ".json")
    output.unlink(missing_ok=True)
    users = decode(os.environ.get("BANK_IDENTITIES", "{}").encode())
    actor = authenticate(args.action, users, os.environ.get("BANK_TOKEN", ""))
    policy = decode(Path("config/policy.json").read_bytes())
    path = root / "reviews.sqlite3"
    if args.action == "history":
        with history(path) as (_, records):
            data = export(records)
            if args.private_snapshot:
                with (root / "snapshot.json").open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(encode(records))
    elif args.action == "decide":
        records = audit(Path("build/release/history.sqlite3"), "release")
        check(records and args.revision, "A verified release run is required")
        data = export([decide(path, actor, records[-1], policy, decode(args.fixture.read_bytes()),
                              args.revision, now_utc())])[0]
    else:
        matches = [e for e in policy["exceptions"] if e["ticket"] == args.ticket]
        check(len(matches) == 1, "One policy exception must match")
        data = export([review(path, args.action, actor, matches[0], policy, now_utc())])[0]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(encode(data))
    print(output)
    return int(args.action == "decide" and data["verdict"] != "GO")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Invalid, OSError, KeyError, sqlite3.Error, ValueError, TypeError, AttributeError):
        raise SystemExit("BLOCK: authorization, evidence or transition invalid")
