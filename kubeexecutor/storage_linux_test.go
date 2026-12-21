package kubeexecutor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// scripts/storage-fault.sh supplies a dedicated, disposable tiny filesystem.
// This test must never fill a caller's ordinary journal or host filesystem.
func TestJournalDiskFullNeverCreatesOrReplays(t *testing.T) {
	dir := os.Getenv("TB_TEST_FULL_JOURNAL")
	if dir == "" {
		t.Skip("requires dedicated filesystem from scripts/storage-fault.sh")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != 0x01021994 || fs.Blocks*uint64(fs.Bsize) > 128<<10 {
		t.Fatal("dedicated tmpfs of at most 128 KiB required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("empty dedicated journal required")
	}
	doc := document()
	env, pub := signed(t, doc)
	var calls, posts atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodPost {
			posts.Add(1)
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = w.Write(observed(doc))
	}))
	defer s.Close()
	c := config(t, s, pub)
	c.JournalDir = dir
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	filler := filepath.Join(dir, "capacity-fill")
	f, err := os.OpenFile(filler, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(filler)
	var fillErr error
	for written := 0; written < 256<<10; written += 4096 {
		_, fillErr = f.Write(make([]byte, 4096))
		if fillErr != nil {
			break
		}
	}
	_ = f.Close()
	if !errors.Is(fillErr, syscall.ENOSPC) {
		t.Fatalf("expected actual ENOSPC, got %v", fillErr)
	}
	if _, err = e.Execute(context.Background(), env, doc, imageHash); err == nil || !strings.Contains(err.Error(), "journal durability failed") {
		t.Fatalf("expected journal write failure, got %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, env.Intent.Nonce))
	if err != nil || info.Size() != 0 {
		t.Fatalf("failed write must preserve consumed empty record: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("storage failure reached API")
	}
	t.Log("actual ENOSPC preserved an empty consumed journal; no API request")
	if err = os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.Execute(context.Background(), env, doc, imageHash); err == nil {
		t.Fatal("damaged nonce replay accepted after capacity returned")
	}
	if _, err = restarted.Recover(context.Background(), env.Intent.Nonce); err == nil {
		t.Fatal("incomplete journal accepted for recovery")
	}
	if calls.Load() != 0 {
		t.Fatal("damaged-record replay or recovery reached API")
	}
	t.Log("after capacity restoration and executor restart, replay and damaged recovery denied before API")
	// Restored capacity supports a separately authorized operation, while the
	// damaged record remains preserved for operator reconciliation.
	fresh, freshPub := signedWithNonce(t, doc, strings.Repeat("d", 32))
	c.PublicKey = freshPub
	freshExecutor, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = freshExecutor.Execute(context.Background(), fresh, doc, imageHash); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 1 || calls.Load() != 2 {
		t.Fatalf("fresh operation calls=%d posts=%d", calls.Load(), posts.Load())
	}
}
