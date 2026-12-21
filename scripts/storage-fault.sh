#!/usr/bin/env bash
# Trusted supervisor on a disposable Linux host. No cloud credentials required.
set -euo pipefail
umask 077
[[ $(id -u) == 0 ]] || { echo 'root required for dedicated tmpfs mount'; exit 1; }
repo=$(cd "$(dirname "$0")/.." && pwd)
run=$(mktemp -d /var/tmp/trust-boundary-storage.XXXXXXXX)
mounted=0
cleanup() {
  if [[ $mounted == 1 ]]; then
    umount "$run/mount" || { echo "FAIL: mount retained at $run/mount" >&2; return 1; }
  fi
  [[ $run == /var/tmp/trust-boundary-storage.* ]] && rm -rf -- "$run"
}
trap cleanup EXIT
mkdir "$run/mount" "$run/tmp"
mount -t tmpfs -o size=64k,nr_inodes=64,mode=0700,nosuid,nodev,noexec tmpfs "$run/mount"
mounted=1
mkdir "$run/mount/journal"
cd "$repo"
# Build and ordinary test temp files stay outside the exhausted filesystem.
export TMPDIR="$run/tmp" TB_TEST_FULL_JOURNAL="$run/mount/journal"
go version
go test -p 1 -race -count=1 -timeout=90s -v -run '^TestJournalDiskFullNeverCreatesOrReplays$' ./kubeexecutor
echo 'PASS: actual ENOSPC blocks API, preserves nonce and denies replay after capacity restoration'
