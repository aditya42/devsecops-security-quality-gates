# DevSecOps Security Quality Gates

**Can a release proceed if a high severity finding disappears because a scanner stopped reporting?** This project answers that question with a running Java sample, a Python decision engine, a GitHub Actions workflow and an offline review dashboard.

An incomplete run blocks release eligibility and leaves the last complete comparison intact. A reviewer can see which scanner failed, what changed since the previous complete run and why the gate reached its decision.

## Banking governance

[Banking operations guide](docs/banking.md) · [Synthetic banking generator](https://github.com/aditya42/synthetic-test-data-generator/tree/83d72c63e50339d833398ec2f06e12ead7c38e80)

The workflow generates and reconciles two isolated databases at a pinned revision, removes their rows and compares aggregate evidence to a reviewed baseline. PRs prove a simulated security result cannot authorize release. On main the banking gate additionally requires an eligible scanner decision for the same commit and matching, independent approval history for any active exception. Require the complete release job before deploying.

## Try the portfolio demo

Clone the repository or download and extract it. Open [docs/demo.html](docs/demo.html) locally in a browser, or regenerate it with Python 3.11+ and Make. The demo and its tests use only the Python standard library.

```sh
git clone https://github.com/aditya42/devsecops-security-quality-gates.git
cd devsecops-security-quality-gates
make verify
make evidence
open build/demo/public/index.html
```

`open` is the macOS command. On other systems, open the HTML file directly. Without Make, run `python3 -m unittest discover -s tests -v`, `python3 -m gate demo` and `python3 -m scripts.verify_evidence` from the project root.

The last simulated run is intentionally blocked. `make demo` succeeds when it reproduces all six expected decisions. Use the bars or the run menu to switch snapshots. Expand any rule for guidance and a fingerprint. **Export JSON** saves the selected run. No server or login is needed.

| Run | Decision | What to inspect |
| --- | --- | --- |
| 1 · First review | BLOCK | The synthetic secret and two high findings stop the release. The exported evidence omits the match. |
| 2 · Temporary exception | ACCEPTED | The secret and image finding disappear. SEC-142 covers the remaining high finding. Two medium findings fit the limit. |
| 3 · Exception expired | BLOCK | An unchanged report now fails because its approval expired. |
| 4 · Missing evidence | INCOMPLETE | CodeQL is absent. The low count cannot establish a fix. |
| 5 · Fix verified | PASS | All six reports are present. The Resolved tab compares against run 3 and shows three findings absent. |
| 6 · New regression | BLOCK | Two high findings return. Filter to blocking items and compare their scanner and component. |

## What actually ran

| Evidence | Scope | Result during packaging |
| --- | --- | --- |
| Automated suite | Policy, adapters, collector test doubles, audit history and exports | 44 tests passed |
| Native local runs | Maven Java sample, Semgrep, Gitleaks and passive ZAP | Two complete runs with zero findings in this limited scope |
| Dashboard | Chromium at 1280 and 390 pixels, filters, history, exception expiry, export, offline use | Passed |
| Machine-readable reports | All six simulated SARIF reports validated against the SARIF 2.1.0 schema | Passed |
| GitHub Actions | Workflow lint using actionlint | Passed locally |
| Hosted release job | CodeQL, OWASP Dependency-Check, Trivy and container-based execution | Pending a GitHub-hosted run |

The checked-in [local report](docs/evidence/local.html) contains actual normalized output. [Decision JSON](docs/evidence/local.json), [JUnit](docs/evidence/local.junit.xml) and [SARIF](docs/evidence/local.sarif) accompany it. `make evidence` recomputes the packaged chain and compares the sample and policy with the snapshot. It will flag differences after intentional edits. It does not launch scanners. These checks have a narrow scope and provide no certification of security or regulatory compliance.

## Architecture

```mermaid
flowchart TD
  A["Java sample"] --> B["CodeQL and Semgrep"]
  A --> C["Dependency-Check and Trivy"]
  A --> D["Gitleaks and passive ZAP"]
  B --> E["Check reports and normalize findings"]
  C --> E
  D --> E
  E --> F["Evaluate severity and exceptions"]
  P["Versioned policy"] --> F
  F --> G["Record decision and compare complete runs"]
  G --> H["HTML, JSON, JUnit and SARIF"]
  G --> I["CI exit code"]
```

| Scanner | Evidence checked | Local | Main workflow |
| --- | --- | --- | --- |
| Semgrep | Java source matched against three repository rules | Yes | Yes |
| Gitleaks | Current files in `sample/src`, excluding Git history | Yes | Yes |
| OWASP ZAP | Passive inspection of two fixed loopback GET responses | Yes | Yes |
| CodeQL | Java SARIF with rule inventory, execution status where present and result locations | Fixtures | Yes |
| OWASP Dependency-Check | Runtime dependency JAR inventory and associated findings | Fixtures | Yes |
| Trivy | Vulnerability report for the built sample image archive | Fixtures | Yes |

## Run the three native checks

Use macOS or Linux with Bash, curl, Make, JDK 21, Maven, Gitleaks and ZAP including the automation and reporting add-ons. The verified setup used Python 3.12, Maven 3.9.11, Semgrep 1.136.0, Gitleaks 8.28.0 and ZAP 2.16.1. Install the two native scanner applications through their distribution channels and point `ZAP_SH` to the executable on your machine. Maven and pip require network access for initial dependencies.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r scripts/requirements.txt
export ZAP_SH="/absolute/path/to/zap.sh"
make local
make audit
open build/local/public/index.html
```

Keep loopback port `18086` free. The launcher builds the sample, waits for health, runs the passive plan and stops the Java process. The plan has two GET requests, no crawler and no active jobs. A local pass always has `eligible=false`.

## Run the hosted workflow

The repository includes [.github/workflows/security.yml](.github/workflows/security.yml). Keep the hidden `.github` folder when adding the files to the repository root. Enable GitHub Actions and confirm the repository can use CodeQL. Configure an optional repository secret named `NVD_API_KEY` to help with initial dependency data downloads. Keep credentials out of the repository.

- A pull request runs the offline tests and six synthetic scenarios. The artifact is named `simulated-decisions`.
- A push to `main` or a manual **Security quality gates** run on `main` also starts the **Six-tool release gate** job. It builds Java under CodeQL, collects all reports and runs the same policy. The scan job does not deploy or publish the application.
- Download `release-decision` and inspect `index.html`, `decision.json`, `junit.xml` and `results.sarif`. A scanner failure during collection produces an incomplete decision. A failed prerequisite such as CodeQL initialization can stop the job before a report exists.
- Require a successful release job before deployment. Protect the workflow, policy, rules and evaluator with independent review. The workflow cannot configure branch protections or verify approver identity by itself.

## Decision policy

[config/policy.json](config/policy.json) contains the editable limits. For a complete run, unaccepted critical or high findings block. More than two unaccepted medium findings block by default. Low and informational results stay visible. A critical finding or Gitleaks match cannot be waived.

| Outcome | Evaluator exit | Full release eligible |
| --- | --- | --- |
| PASS | 0 | Yes |
| ACCEPTED | 0 | Yes, with recorded exceptions |
| BLOCK | 1 | No |
| INCOMPLETE | 2 | No |

These are Python evaluator exit codes. Make may translate a failed command into its own failure code. A missing, stale, invalid, altered or failed required report takes precedence over severity. Local and demo modes never authorize releases.

See the [engineering notes](docs/engineering.md) for exception fields, matching, trust boundaries, troubleshooting and extension points. Check [GitHub Actions](https://github.com/aditya42/devsecops-security-quality-gates/actions/workflows/security.yml) for current workflow results.
