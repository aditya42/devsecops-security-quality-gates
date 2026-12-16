# Engineering notes

## Follow a decision through the code

1. `gate/collect.py` invokes only the bundled sample checks. The collector writes a short-lived receipt containing the tool, revision, UTC completion time, success flag and report SHA-256. The release revision comes from the checked-out Git commit. The local revision hashes the Java sources, Dockerfile and POM.
2. `gate/adapters.py` maps six report formats to a common record. Generic scanner messages, code fragments and match values are dropped. Gitleaks file names become short source identifiers. Rule IDs, sanitized component names, source lines, exception metadata and report digests remain visible. Avoid sensitive ticket descriptions.
3. `gate/engine.py` checks the required tool list for the scope, the policy structure and each receipt. Defaults permit evidence up to 90 minutes old. Missing, stale, failed, mismatched, oversized or malformed evidence blocks authorization. Reports are capped at 64 MiB. A missing scanner can never be replaced with an empty list from another scanner.
4. `gate/history.py` appends normalized decisions inside a SQLite transaction. A run compares only with its most recent complete predecessor from the same scope. An incomplete run has no verified resolutions. Each hash covers the previous hash concatenated with the canonical JSON bytes of the current record, excluding its own digest.
5. `gate/report.py` emits the latest decision in JSON, JUnit and SARIF. The HTML embeds the latest 40 decisions for offline review. Its filter applies to one selected run. The number of findings includes accepted items, while severity totals in `counts` exclude them. The report distinguishes scanner completion from release approval.

## Exception review

The shipped policy has no active exemptions. The role `security-reviewer` is illustrative. Change the allowlist through independent code review. An exception binds one full fingerprint to an owner, reviewer, ticket, reason and UTC interval. Example data for a test follows.

```json
{
  "fingerprint": "5ccac6b3f3b477f72c01fe8561ed7b8457b78d092b2a0995016f993eec7d0f4c",
  "ticket": "SEC-142",
  "owner": "demo-team",
  "approver": "security-reviewer",
  "reason": "Temporary approval during the sample migration.",
  "approved_at": "2026-01-01T00:00:00+00:00",
  "expires_at": "2026-01-02T00:00:00+00:00"
}
```

This example has expired. To review a real request, inspect the full fingerprint in the selected decision, confirm a real tracked remediation and record the authorized interval under `exceptions` in the policy. Never include credentials. The default maximum is 14 days. The approval time is inclusive and the expiry time is exclusive. A scheduled, unmatched, prohibited or expired exception grants no relief. A malformed request invalidates the policy.

A configured name is a claim. Protect policy changes with required reviews by authorized people and keep a separate record of who approved the ticket. If proof of identity is required, integrate the approval system before using this for deployment.

## Matching and limits

Fingerprints combine scanner ID, rule ID, location and an identity such as a source line, scanner location hash, image package version or passive response parameter. The highest severity wins for duplicate findings within one tool. Counts across different scanners are intentionally separate. A change in line numbers, versions or scanner rules can make a finding appear new or resolved. Confirm the underlying fix with code review and targeted tests.

The normalized SARIF supports evidence review. Source locations are omitted from the combined export to minimize disclosure. The hosted workflow does not upload this combined file to code scanning. Native reports are processed in temporary storage. The actions cache holds normalized release history for continuity and may be evicted. Keep a trusted external copy of the last audit hash for independent verification. A person who controls both the runner and its data can replace reports and recompute the local chain. The hash chain alone cannot prove origin, prevent truncation or guarantee retention.

The shipped scanners cover only the demo service. Semgrep uses three specific checks. Gitleaks scans the source directory. Passive DAST observes only the two configured HTTP responses. No part of the demo tests external applications. Before adopting a release workflow, review action and image versions, pin reviewed digests, isolate runners and limit artifact access.

## Troubleshooting and testing

| Symptom | First check |
| --- | --- |
| Red result in the demo | Run 6 deliberately contains two high findings. Select run 5 for a passing example. |
| Java build failure | Check `java -version` and `mvn -version` both use JDK 21. Confirm Maven can obtain the dependencies. |
| Local scanner incomplete | Check `command -v semgrep`, `command -v gitleaks`, `test -x "$ZAP_SH"`, port 18086 and the ZAP automation and reporting add-ons. |
| Dependency analysis incomplete | Review trusted runner connectivity, data update availability and the optional NVD key. A cold database download can time out. |
| Release artifact absent | Check prerequisites, branch, event and CodeQL availability. The decision step may not have started. |
| Audit verification fails | Preserve the history and compare it with trusted prior artifacts before resuming. |
| Packaged evidence differs after edits | Run fresh local checks and inspect the new report. The packaged snapshot represents the original sample and policy. |

To repeat the optional UI checks in an environment with Playwright and Chromium, run the following from the root.

```sh
make demo
python3 -m pip install playwright
python3 -m playwright install chromium
python3 scripts/ui_check.py
```

Set `CHROME_BIN` to an existing Chromium executable if needed. Each viewport checks all six decisions, drill-down, action filter, exception expiry, missing evidence, resolved findings, JSON download and offline rendering.

## Portfolio walkthrough

Start with run 3. Show why the high finding blocks as soon as its exception expires. Move to run 4 and identify the missing receipt in Evidence. In run 5, use Resolved to explain why the comparison skipped the incomplete run. Finish with the actual three-check local snapshot and identify what remains to validate in hosted CI. This demonstrates policy testing, reproducibility and release judgment without overstating coverage.
