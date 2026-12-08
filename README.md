# Secure Cloud Landing Zone with CI/CD Security Guardrails

[![Security Pipeline](https://github.com/zulu74/secure-cloud-landing-zone/actions/workflows/security-pipeline.yml/badge.svg)](https://github.com/zulu74/secure-cloud-landing-zone/actions/workflows/security-pipeline.yml)
![Terraform](https://img.shields.io/badge/IaC-Terraform-5C4EE5)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-lightgrey)](LICENSE)

A small, deliberately end-to-end DevSecOps project: it provisions a
minimal AWS "landing zone" with Terraform, gates every change through
automated security scanning before it can merge, continuously checks
the deployed environment against a security baseline, and documents
how to respond when something goes wrong anyway. Everything runs
against [LocalStack](https://www.localstack.cloud/) so the whole thing
is reproducible at zero cost — no AWS bill required to prove it works.

Most portfolios show the "ship infrastructure" half of DevSecOps.
This one shows the half that actually fills most of the job: catching
problems before they ship, catching drift after they ship, and having
a rehearsed plan for when prevention fails anyway.

## Architecture

```
┌─────────────┐      PR opened      ┌───────────────────────────────┐
│  Terraform   │ ──────────────────▶ │     GitHub Actions Pipeline    │
│  (terraform/)│                      │                                │
└─────────────┘                      │  ① tfsec + checkov  (IaC scan) │
      │                              │  ② gitleaks         (secrets)  │
      │ terraform apply              │  ③ trivy             (CVEs)    │
      ▼                              │  ④ deploy → LocalStack          │
┌─────────────┐                      │  ⑤ posture_check.py (baseline) │
│  LocalStack  │◀─────────────────── └───────────────────────────────┘
│ (fake AWS)   │
└─────────────┘
      │
      ▼
 docs/incident-response-runbook.md  ← what to do when a check fails anyway
```

| Layer | What it does | Where |
|---|---|---|
| **Provision** | VPC, locked-down default security group, least-privilege IAM role, encrypted + access-blocked S3 bucket with logging | `terraform/` |
| **Shift-left gates** | Fail the PR on IaC misconfig, leaked secrets, or vulnerable container images | `.github/workflows/security-pipeline.yml` |
| **Detect drift** | After deploy, independently re-check the live environment against a CIS-style baseline: public or unencrypted buckets, admin-equivalent IAM (customer-managed *and* inline policies, plus the `AdministratorAccess` managed policy), service-wide IAM wildcards, and security groups open to the internet over IPv4 or IPv6. A check that cannot run counts as a failure, not a pass. | `scripts/posture_check.py` |
| **Verify the verifier** | 28 unit tests (moto, no AWS needed) build each misconfiguration and assert it is caught, with a control that must not be flagged | `tests/` |
| **Respond** | A runbook a person under pressure can actually follow for a leaked-credential incident | `docs/incident-response-runbook.md` |

## Running it locally

1. **Start LocalStack:**
   ```bash
   pip install localstack
   localstack start -d
   ```

2. **Provision the landing zone:**
   ```bash
   cd terraform
   terraform init
   terraform apply -auto-approve
   ```

3. **Run the posture check against it:**
   ```bash
   cd ..
   pip install -r scripts/requirements.txt
   export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
   export AWS_ENDPOINT_URL=http://localhost:4566
   python scripts/posture_check.py
   ```
   Expect `✅ Posture check passed — no findings.` on a clean apply.
   Try manually loosening the S3 public access block or widening a
   security group to see it catch the drift.

4. **Run the unit tests** (no LocalStack or AWS needed):
   ```bash
   pip install -r requirements-dev.txt
   python -m pytest tests -q
   ```

5. **See the gates fail on purpose:** comment out the
   `aws_s3_bucket_public_access_block` resource in `terraform/s3.tf`
   and open a PR — `checkov`/`tfsec` should block the merge before it
   ever reaches LocalStack.

## Making the gates binding

The pipeline can only *report* a failure; it is GitHub that blocks the merge.
In **Settings → Branches → branch protection rule for `main`**, enable
"Require status checks to pass before merging" and select the `iac-scan`,
`secret-scan`, `container-scan`, `unit-tests` and `posture-check` jobs.
Without that rule these are advisory, not hard gates.

## Design decisions worth noting

- **"Could not check" is a failure, not a pass.** If the posture check's
  credentials are revoked or an API call is denied, it reports the check as
  unknown and `--fail-on-critical` fails. Reporting "no findings" because it
  could not look would be the most dangerous possible bug in a security tool.
- **One deliberate encryption exception.** The access-log bucket uses SSE-S3
  while everything else uses KMS. S3 server access logging cannot deliver into a
  bucket whose default encryption is SSE-KMS
  ([AWS docs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshooting-server-access-logging.html)),
  so the KMS-by-default check is skipped for that one bucket, in a comment next
  to the resource, rather than project-wide. The bucket also carries the bucket
  policy that lets the logging service write to it; without it, Terraform applies
  cleanly and no logs ever arrive.
- **Accepted risks are written down.** `.checkov.yaml` lists every project-wide
  skip with its reason, and the two resource-scoped skips are named in its
  header. The file must be a plain list of IDs; a nested `- id:` form is
  silently ignored by Checkov.
- **Checkov runs from a pinned PyPI release**, not from a `@master` action ref.

## Why each tool, not just "a" tool

- **tfsec / checkov** — two IaC scanners instead of one on purpose;
  they catch overlapping but not identical issues, which mirrors how
  real pipelines are built (defense in depth, not a single point of
  failure in the tooling itself).
- **gitleaks** — scans full git history on every run, not just the
  diff, because a secret committed three commits ago and then
  "removed" is still exposed.
- **trivy** — scans container images for known CVEs with a hard fail
  on CRITICAL/HIGH, the same gate most real CI/CD security policies
  enforce. Until this project ships a Dockerfile it scans a placeholder
  Alpine image, so the job stays wired up and ready rather than scanning
  anything of ours.
- **LocalStack** — makes the "deploy and verify" half of the pipeline
  runnable in CI and on a laptop with no AWS credentials, no cost, and
  no risk of a demo project leaving real infrastructure running.

## Summary

> Built a Terraform-provisioned AWS landing zone (VPC, least-privilege
> IAM, encrypted/access-blocked S3) with a GitHub Actions pipeline
> enforcing IaC scanning (tfsec, checkov), secret scanning (gitleaks)
> and container CVE scanning (trivy) as hard merge gates; added a
> Python posture-check tool that re-validates the deployed environment
> against CIS-style controls after every deploy (covering inline IAM
> policies, AdministratorAccess attachments and IPv6 exposure, and failing
> closed when a check cannot run), backed by 28 moto-based unit tests, and
> a documented incident-response runbook for credential-leak scenarios.
> Entire stack runs against LocalStack for zero-cost, fully reproducible CI.

## Roadmap

- Add a Lambda function as the actual workload the `app_role` assumes,
  so the IAM policy has something real to protect.
- Wire `posture_check.py` findings to auto-file GitHub Issues.
- Add a `terraform plan` drift-detection job on a schedule (not just
  on PR) to catch manual console changes between deploys.

## How this was built

This repo was built with an AI assistant (Claude) as a pair-programmer, and I used it the way I would use a junior engineer who works fast and can be confidently wrong: it drafts, and I verify.

**How I worked**
- I set the goals (merge-blocking security gates, a posture check that fails builds) and chose what to accept.
- The AI drafted the posture-check logic, the tests and the pipeline changes. Commits it wrote carry a `Co-Authored-By` trailer, so the history shows which work was AI-assisted.
- I ran everything on my own machine (WSL, Terraform, LocalStack) before it reached CI, and I configured the branch protection ruleset on `main` myself.

**How I verified it**
- CI is the independent check: five required jobs must pass before a merge (IaC scan, secret scan, container scan, unit tests, and the posture check against LocalStack).
- The posture check has its own tests (moto, no AWS account needed), including cases where a naive check would miss a problem, such as inline admin policies and `NotAction`.

**Where the AI was wrong, and what caught it**
- A first fix for the container-scan failure would not have worked: the base image was end-of-life, so patching packages was not enough. The CI log showed it, and the fix was a supported base image.
- A first guess for a LocalStack timeout on the S3 lifecycle resource was wrong. I tested it, it still failed, and the real cause was a provider version change. Pinning the provider fixed it, confirmed on my machine and in CI.
- An outside code review found a risky default (`force_destroy = true`), over-broad workflow permissions, IAM check gaps, and unpinned actions. I fixed all of them in follow-up pull requests, and the Actions are now pinned to commit SHAs.

**What I take from this:** AI speeds up drafting, but the security value comes from tests, required checks, least privilege and review, and from not trusting a fix until it passes somewhere I can see it.

## Related projects

| Repository | Focus |
|---|---|
| [secure-ingest-vault](https://github.com/zulu74/secure-ingest-vault) | Post-quantum hybrid encryption, sessions and WebAuthn passkeys |
| [secure-cloud-landing-zone](https://github.com/zulu74/secure-cloud-landing-zone) | Terraform landing zone with merge-blocking security gates |
| [breach-replay-aws](https://github.com/zulu74/breach-replay-aws) | Replaying documented cloud breaches to test detection and containment |
| [sentinelit-nextgen-security](https://github.com/zulu74/sentinelit-nextgen-security) | Risk-based vulnerability triage (KEV + EPSS + CVSS) |
| [nexus-workspace](https://github.com/zulu74/nexus-workspace) | Microservice workspace with tests and CI |

Built by [James Zulu](https://github.com/zulu74).
