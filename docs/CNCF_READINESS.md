# CNCF submission readiness — 20 December 2026

Trust Boundary is an experimental reusable Go security library and associated CLI
utilities. The disposable Kubernetes harness exercises the library; it is not an
installed production control plane. The supported launch remains a developer
preview. CNCF acceptance and production safety are separate decisions.

## Eligibility check

The [current official Sandbox application](https://github.com/cncf/sandbox/blob/main/.github/ISSUE_TEMPLATE/application.yml)
was checked on 20 December 2026. It requires a repository at least six months old
with active development, a reusable project, Apache-2.0 licensing and a direct
maintainer-file link containing name, GitHub ID and company/organization columns.
Acceptance also requires TOC approval and a signed contribution agreement.

GitHub's repository API reports creation at `2026-10-30T11:25:21Z`. Six calendar
months elapse on 30 April 2027; continued active development and the rules in force
then still need checking. Imported historical archives do not change that date.
Apache-2.0 is present. A compliant maintainer file, declared affiliations and
contribution-agreement signatory details have not been established in this review.
No application or legal agreement was submitted or signed by this work.

## Engineering evidence required before a production claim

Track the authoritative [release gates](RELEASE_GATES.md). The next operational
acceptance run needs the following concrete evidence:

1. Separately controlled validators with independently installed policies, real
   reruns of the exact source/artifact candidate and fresh signed receipts.
2. A protected executor installation in the intended environment, restricted
   credentials and tested issuance, expiry and revocation. Current runtime code
   remains a library; the test harness is not that installation.
3. Preventive admission controls and verification of resulting Pods, together
   with demonstrated network/kernel isolation using allowed and denied probes.
4. Crash, disk-failure and restore drills on the intended journal storage. Keep
   deployment paused during uncertain recovery, reconcile state and retire the
   old release key before resuming after possible nonce rollback.
5. A security review with its actual scope and reviewer control recorded.

The repository's two required CI checks and zero required human approvals do not
supply independent review. Fixture validator keys are not production trust roots.
Bishop was asked to review the pinned source; no reply had arrived at this check.
There is no established production adopter or CNCF endorsement to cite.