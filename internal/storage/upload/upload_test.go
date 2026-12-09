package upload

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestPutOpenRemove(t *testing.T) {
	store, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id := uuid.New()
	body := []byte("hello multipart")
	part, err := store.PutPart(ctx, id, 1, bytes.NewReader(body), 1024)
	if err != nil {
		t.Fatalf("PutPart: %v", err)
	}
	if part.Size != int64(len(body)) || part.Number != 1 {
		t.Fatalf("part = %+v", part)
	}
	wantHash := sha256Hex(body)
	if got := hex.EncodeToString(part.Hash[:]); got != wantHash {
		t.Fatalf("hash = %s, want %s", got, wantHash)
	}

	r, err := store.OpenPart(ctx, id, 1)
	if err != nil {
		t.Fatalf("OpenPart: %v", err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("read = %q, %v", got, err)
	}

	// Overwriting a part is allowed (retry/resume).
	updated := []byte("updated")
	if _, err := store.PutPart(ctx, id, 1, bytes.NewReader(updated), 1024); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	r, _ = store.OpenPart(ctx, id, 1)
	got, _ = io.ReadAll(r)
	_ = r.Close()
	if !bytes.Equal(got, updated) {
		t.Fatalf("overwrite read = %q", got)
	}

	if err := store.RemovePart(ctx, id, 1); err != nil {
		t.Fatalf("RemovePart: %v", err)
	}
	if _, err := store.OpenPart(ctx, id, 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("open removed part = %v", err)
	}
	if err := store.RemoveUpload(ctx, id); err != nil {
		t.Fatalf("RemoveUpload: %v", err)
	}
}

func TestPutPartLimits(t *testing.T) {
	store, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id := uuid.New()
	if _, err := store.PutPart(ctx, id, 1, strings.NewReader("12345"), 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	if _, err := store.PutPart(ctx, id, 0, strings.NewReader("x"), 4); err == nil {
		t.Fatal("expected invalid part number")
	}
	if _, err := store.PutPart(ctx, uuid.Nil, 1, strings.NewReader("x"), 4); err == nil {
		t.Fatal("expected nil id error")
	}
	// Failed writes must not leave a committed part.
	if _, err := store.OpenPart(ctx, id, 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial part leaked: %v", err)
	}
}

func TestPutPartContextCanceled(t *testing.T) {
	store, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.PutPart(ctx, uuid.New(), 1, strings.NewReader("x"), 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func sha256Hex(b []byte) string {
	h := sha256Sum(b)
	return hex.EncodeToString(h)
}
