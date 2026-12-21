# Verification — 20 December 2026

## Scope

Go source revision: `08df08391d95c6192797578eec56ebb76a2239b8`.
The follow-up changes add CI repetition and documentation; no Go runtime code
changed. The source remains a developer preview with the existing architecture
and release gates intact.

## Source security review

Codex Security scan `d0f31fd4-3709-4696-8994-155891d0ccdd` completed on
20 December 2026 with zero reportable findings in its bounded source review.
Snapshot digest:
`codex-security-snapshot/v1:sha256:e88d39e3148a360db2cca53e2ad49b7e9d1c3ade25e64ebd5bd4c5622866148e`.
Sealed manifest digest returned by the scan service:
`sha256:35c763e17185ab27848933ee8488c651f4bbb231eaf2302528d3aca8f5992005`.

Reviewed surfaces included signed authorization/replay and recovery, quorum and
issuer inputs, deployment parsing/readback, credentials/API access and CI/harness
trust boundaries. A separate assistant pass examined these implementation paths.
This was a source review, not an external organizational audit or proof that no
vulnerabilities exist. Archive interiors were not exhaustively audited. Protected
host configuration, root and cluster administrators remain trusted. Actual
validator independence, production isolation and target-storage recovery were
not established by the scan.

## Runtime validation

Environment: existing Ubuntu-26.04 WSL, Go 1.26.8 linux/amd64, `GOMAXPROCS=2`,
package parallelism one. No new runtime or cloud infrastructure was provisioned.

Build, vet and the full race-enabled test suite passed. The first repeated-test
attempt failed before execution when the linker exhausted the shared 1.5 GiB
`/tmp` tmpfs. This is a host-capacity failure, not a journal-durability test.
The failure is retained in the evidence directory. Git initially required a
process-local `safe.directory` setting for this Windows-owned checkout; no global
Git trust or VCS verification was disabled.

The remaining checks were resumed using a private temporary directory on the
existing Linux ext4 filesystem. No unrelated files were deleted. Final commands,
results and log hashes follow. The resumed command exited zero.

```sh
go build -p 1 ./...
go vet -p 1 ./...
go test -p 1 -race -count=1 -timeout=180s ./...
go test -p 1 -race -count=10 -timeout=240s ./kubeexecutor ./evidence ./gate
go test -p 1 -c -tags integration -o /tmp/tb-integration.test ./kubeexecutor
for script in scripts/*.sh; do bash -n "$script"; done
sed 's#history/#docs/history/archives/#' docs/history/HISTORY_SHA256SUMS.txt | sha256sum -c -
```

The full race suite passed. All three repeated packages passed ten runs; executor
39.971 seconds, evidence 2.978 seconds, gate 10.248 seconds. Integration compilation,
all shell syntax checks and all 13 historical archive checksums passed.

Raw logs (SHA-256):

- [Initial run and capacity failure](evidence/20261220/attempt1-no-space.log):
  `7c2bf55595c1c372baf19c852d39bc7e06fde4a8dd985c720844d169d55cd887`.
- [Successful resumed checks](evidence/20261220/resumed.log):
  `d59824a6e9a3f20f0caad94bf05de6a8e59ab6da2223501b8f6fb88b82cfb0b7`.

These are unsigned local receipts, not independent validator attestations. The
CI update repeats six selected crash/replay/rotation/quorum regressions ten times
on both configured Go versions. Its execution is checked through the protected PR.

## Release limits

No real Kubernetes integration run was repeated in this session; tagged-test
compilation alone is not cluster execution. Earlier real-cluster receipts retain
their original source revisions. No production cluster, enforceable production
network isolation, independent validator receipts, resulting-Pod continuous
verification or intended-storage disk/power-failure drill was established.
Bishop's requested review remained unanswered at this checkpoint.

[Release gates](RELEASE_GATES.md) and [CNCF readiness](CNCF_READINESS.md) describe
the remaining acceptance evidence. Passing source checks does not close them.