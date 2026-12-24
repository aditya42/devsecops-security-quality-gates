# Banking release governance

The CI workflow checks out the generator at `83d72c63e50339d833398ec2f06e12ead7c38e80`. The reference seed is 42. The expected evidence contains 10 customers, 10 accounts, 40 payment attempts, 32 posted payments and 64 signed entries. A reviewed digest covers the deterministic masked dataset. Only this exact aggregate schema is accepted. Update both the workflow pin and gate/banking.py together when reviewing a new dataset.

## Access model

Run the commands below on a trusted host with the private SQLite history and user directory accessible only to its operator. Supply BANK_IDENTITIES from a secret manager as a JSON object keyed by actor ID. Each entry has role and token fields. Each token must be unique and at least 32 characters. The calling identity supplies BANK_TOKEN. Never commit tokens, snapshot contents or real banking records.

| Role | Allowed operation |
| --- | --- |
| owner | Request an exception for the same owner named in config/policy.json |
| reviewer | Approve, reject or revoke the specific ticket as its designated independent reviewer |
| auditor | Export sanitized event history or an explicitly requested private snapshot |
| release | Evaluate the latest verified release history against the banking evidence |

The command-line interface assumes the environment and filesystem are controlled by a trusted operator. It provides no remote identity provider or isolation from administrators who can rewrite those inputs.

## Review a ticket

Use the existing policy format. Give each exception a unique ticket and configure a distinct listed approver. The example ticket below must first exist in your policy. Run each command under the appropriate credential.

```sh
python -m gate.banking request --ticket BANK-22
python -m gate.banking approve --ticket BANK-22
python -m gate.banking history
```

Use `reject` instead of approval for a pending request. To withdraw approval run `python -m gate.banking revoke --ticket BANK-22`. Rejected and revoked requests cannot be reactivated. Submit a new ticket after review. A change to any grant field invalidates the previous approval. Critical and secret findings retain the existing policy restrictions.

The private store lives at `build/banking/reviews.sqlite3`. The auditor can export a new `build/banking/snapshot.json` using `python -m gate.banking history --private-snapshot`. Move the file to protected storage before exporting again. Store its contents as the trusted BANK_REVIEW_SNAPSHOT Actions secret for runs with exceptions. Replace it after every approval or revocation. A stale snapshot can omit a recent revocation. No snapshot is required when the policy has no active exceptions. The hash chain detects inconsistent edits but does not authenticate its source or prevent rollback. Protect the secret, GitHub workflow, policy and branch independently.

## Evidence and decision

Use `python -m gate.banking decide --revision "$(git rev-parse HEAD)" --fixture path/to/evidence.json` with a verified release history on the review host. Public output is under `build/banking/public/`. Review events include timestamp, action, finding fingerprint, grant digest and a pseudonymous actor reference. Decisions reference the scanner audit head, policy digest, generator revision, fixture digest and approvals. Store exported decisions externally to retain an independent checkpoint.

The PR workflow publishes a deliberately blocked demo. Tests cover eligible and blocked paths using fixtures. The six-scanner job runs only on main. A scanner failure stops qualification before the banking check. Invalid evidence causes a nonzero exit. The security decision alone does not grant deployment authority. This repository deploys nothing and provides no regulatory certification.
