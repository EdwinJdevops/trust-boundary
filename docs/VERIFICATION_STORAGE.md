# Journal capacity-failure verification — 21 December 2026

The new Linux test exercises real filesystem exhaustion rather than injecting a
mock write error. `scripts/storage-fault.sh` creates a private, disposable 64 KiB
tmpfs, limits its inodes, and unmounts it on exit. Only this tiny filesystem is
filled. Build/test temporary files stay on the ordinary Linux disk.

Executed locally with Go 1.26.8 linux/amd64 and the race detector:

```sh
sudo env "PATH=$PATH" bash scripts/storage-fault.sh
```

The test passed and asserted:

- Filling the dedicated filesystem actually returns `ENOSPC`.
- A correctly signed, quorum-approved request fails writing its journal and
  causes zero requests to the synthetic TLS Kubernetes API.
- The empty consumed nonce record remains on disk.
- After freeing capacity and constructing a replacement executor, replay and
  recovery of the damaged record are denied before any API request.
- A separately authorized fresh operation succeeds with exactly one POST and
  one GET. The damaged record is preserved for operator reconciliation.

The initial test fixture returned HTTP 200 for a successful create instead of
HTTP 201, so its final fresh-operation assertion failed. The synthetic response
was corrected; no executor behavior was weakened. Both receipts are retained:

- [Successful run](evidence/20261221/storage-fault-20261221.log), SHA-256
  `23bb36f99eaa7afbd9ffde987a5c266d2d8a74edfdff955a363535833c2c8d08`.
- [Initial fixture failure](evidence/20261221/storage-fault-fixture-failure-20261221.log), SHA-256
  `7b55bab8601be057ef8dca488cd6114ffa3413d64357ee25ef112b48e50a46c1`.

The required Go CI jobs now run this script on both supported Go versions.
Normal unprivileged `go test` skips this test unless the dedicated filesystem
is supplied; such a skip must not be reported as an executed storage-fault test.

This establishes fail-closed behavior for journal write-time ENOSPC on tmpfs.
It does not establish physical durability, disk-controller/fsync error handling,
power-loss behavior, backup rollback safety or results on the intended production
volume. The API here is synthetic, not a real cluster. The [remaining release
gates](RELEASE_GATES.md) still require those operational tests.