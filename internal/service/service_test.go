package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// fakeRepo is an in-memory Repository used to test the service in isolation.
type fakeRepo struct {
	mu    sync.Mutex
	files map[uuid.UUID]domain.File
	blobs map[[32]byte]domain.Blob
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		files: make(map[uuid.UUID]domain.File),
		blobs: make(map[[32]byte]domain.Blob),
	}
}

func (r *fakeRepo) CreateFile(_ context.Context, f domain.File, b domain.Blob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[f.ID]; ok {
		return domain.ErrDuplicate
	}
	if existing, ok := r.blobs[f.Hash]; ok {
		existing.RefCount++
		r.blobs[f.Hash] = existing
	} else {
		b.RefCount = 1
		b.CreatedAt = f.CreatedAt
		r.blobs[f.Hash] = b
	}
	r.files[f.ID] = f
	return nil
}

func (r *fakeRepo) GetFile(_ context.Context, id uuid.UUID) (domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	return f, nil
}

func (r *fakeRepo) ListFiles(_ context.Context, owner uuid.UUID, all bool, limit int, cursor string) ([]domain.File, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	afterTime, afterID, err := domain.DecodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	out := make([]domain.File, 0, len(r.files))
	for _, f := range r.files {
		if !all && f.OwnerID != owner {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID.String() > out[j].ID.String()
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	start := 0
	if !afterTime.IsZero() {
		for start < len(out) {
			f := out[start]
			if f.CreatedAt.Before(afterTime) || (f.CreatedAt.Equal(afterTime) && f.ID.String() < afterID.String()) {
				break
			}
			start++
		}
	}
	out = out[start:]
	next := ""
	if len(out) > limit {
		out = out[:limit]
		last := out[len(out)-1]
		next = domain.EncodeCursor(last.CreatedAt, last.ID)
	}
	return out, next, nil
}

func (r *fakeRepo) DeleteFile(_ context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok {
		return domain.File{}, false, domain.ErrNotFound
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, false, domain.ErrForbidden
	}
	delete(r.files, id)
	b := r.blobs[f.Hash]
	b.RefCount--
	orphaned := b.RefCount <= 0
	if orphaned {
		delete(r.blobs, f.Hash)
	} else {
		r.blobs[f.Hash] = b
	}
	return f, orphaned, nil
}

func (r *fakeRepo) BlobExists(_ context.Context, hash [32]byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.blobs[hash]
	return ok, nil
}

func (r *fakeRepo) GetBlob(_ context.Context, hash [32]byte) (domain.Blob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.blobs[hash]
	if !ok {
		return domain.Blob{}, domain.ErrNotFound
	}
	return b, nil
}

func (r *fakeRepo) DeleteBlobRow(_ context.Context, hash [32]byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.blobs[hash]
	if !ok || b.RefCount > 0 {
		return false, nil
	}
	delete(r.blobs, hash)
	return true, nil
}

func (r *fakeRepo) ListUnreferencedBlobs(_ context.Context, olderThan time.Time, limit int) ([][32]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][32]byte
	for h, b := range r.blobs {
		if b.RefCount == 0 && b.CreatedAt.Before(olderThan) {
			out = append(out, h)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

type testEnv struct {
	svc  *Service
	repo *fakeRepo
	fs   *blob.FS
	dir  string
	now  time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	fs, err := blob.NewFS(blob.Options{
		Dir:             dir,
		Compression:     "zstd",
		ZstdLevel:       1,
		MinCompressSize: 64,
	})
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	repo := newFakeRepo()
	env := &testEnv{repo: repo, fs: fs, dir: dir, now: time.Now().UTC()}
	svc, err := New(Options{
		Repository:     repo,
		Blobs:          fs,
		Spooler:        fs,
		MaxUploadBytes: 1 << 20,
		Logger:         slog.New(slog.DiscardHandler),
		Now:            func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.svc = svc
	return env
}

func (e *testEnv) principal(scopes ...auth.Scope) auth.Principal {
	m := make(map[auth.Scope]bool, len(scopes))
	for _, s := range scopes {
		m[s] = true
	}
	if len(scopes) == 0 {
		m[auth.ScopeRead] = true
		m[auth.ScopeWrite] = true
	}
	return auth.Principal{KeyID: uuid.New(), Name: "test", Scopes: m}
}

func (e *testEnv) upload(t *testing.T, p auth.Principal, name, content string) UploadResult {
	t.Helper()
	res, err := e.svc.Upload(context.Background(), UploadRequest{
		Principal:   p,
		Name:        name,
		ContentType: "text/plain",
		Size:        int64(len(content)),
		Body:        bytes.NewReader([]byte(content)),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	return res
}

func TestUploadDeduplicatesContent(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()

	first := e.upload(t, p, "a.txt", "same content")
	if !first.FileCreated || !first.BlobCreated {
		t.Fatalf("first upload: %+v", first)
	}
	second := e.upload(t, p, "b.txt", "same content")
	if !second.FileCreated || second.BlobCreated {
		t.Fatalf("second upload should dedupe blob: %+v", second)
	}
	if first.File.Hash != second.File.Hash {
		t.Fatal("expected identical hashes")
	}
	b, err := e.repo.GetBlob(context.Background(), first.File.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if b.RefCount != 2 {
		t.Fatalf("refcount = %d, want 2", b.RefCount)
	}

	dl, err := e.svc.Download(context.Background(), p, second.File.ID)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	defer dl.Body.Close()
	got, err := io.ReadAll(dl.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "same content" {
		t.Fatalf("content = %q", got)
	}
}

func TestUploadIdempotentRetry(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	id := uuid.New()
	req := UploadRequest{
		Principal: p, Name: "a.txt", Size: 4, Body: bytes.NewReader([]byte("data")), FileID: &id,
	}
	first, err := e.svc.Upload(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !first.FileCreated {
		t.Fatal("first upload should create")
	}
	req.Body = bytes.NewReader([]byte("data"))
	second, err := e.svc.Upload(context.Background(), req)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if second.FileCreated {
		t.Fatal("retry should not create a new file")
	}
	if second.File.ID != first.File.ID {
		t.Fatal("retry should return the original file")
	}

	req.Body = bytes.NewReader([]byte("other"))
	req.Size = 5
	if _, err := e.svc.Upload(context.Background(), req); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestUploadValidation(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()

	_, err := e.svc.Upload(context.Background(), UploadRequest{
		Principal: p, Name: "big.bin", Size: 2 << 20, Body: bytes.NewReader(nil),
	})
	if !errors.Is(err, domain.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	_, err = e.svc.Upload(context.Background(), UploadRequest{
		Principal: p, Name: "x.bin", Size: 3, Body: bytes.NewReader([]byte("four")),
	})
	if !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for size mismatch, got %v", err)
	}
}

func TestUploadEmptyFile(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	res := e.upload(t, p, "empty.txt", "")
	if res.File.Size != 0 {
		t.Fatalf("size = %d", res.File.Size)
	}
	dl, err := e.svc.Download(context.Background(), p, res.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Body.Close()
	b, _ := io.ReadAll(dl.Body)
	if len(b) != 0 {
		t.Fatalf("expected empty content, got %d bytes", len(b))
	}
}

func TestValidateFileName(t *testing.T) {
	t.Parallel()
	valid := []string{"a.txt", "报告.pdf", "  trimmed.txt  ", "a b c"}
	for _, name := range valid {
		if _, err := ValidateFileName(name); err != nil {
			t.Errorf("ValidateFileName(%q) error = %v", name, err)
		}
	}
	invalid := []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\nb", string(bytes.Repeat([]byte("a"), 256))}
	for _, name := range invalid {
		if _, err := ValidateFileName(name); err == nil {
			t.Errorf("ValidateFileName(%q) should fail", name)
		}
	}
}

func TestDownloadAndDeletePermissions(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	owner := e.principal()
	other := e.principal()
	result := e.upload(t, owner, "secret.txt", "top secret")

	if _, err := e.svc.Download(context.Background(), other, result.File.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	admin := e.principal(auth.ScopeAdmin)
	dl, err := e.svc.Download(context.Background(), admin, result.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = dl.Body.Close()

	if err := e.svc.Delete(context.Background(), other, result.File.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	if err := e.svc.Delete(context.Background(), owner, result.File.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := e.svc.Get(context.Background(), owner, result.File.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := e.fs.Stat(context.Background(), result.File.Hash); !blob.IsNotFound(err) {
		t.Fatalf("blob payload should be deleted, got %v", err)
	}
}

func TestDeleteKeepsSharedBlob(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	a := e.upload(t, p, "a.txt", "shared")
	b := e.upload(t, p, "b.txt", "shared")
	if err := e.svc.Delete(context.Background(), p, a.File.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fs.Stat(context.Background(), a.File.Hash); err != nil {
		t.Fatalf("blob should survive while referenced: %v", err)
	}
	if err := e.svc.Delete(context.Background(), p, b.File.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fs.Stat(context.Background(), a.File.Hash); !blob.IsNotFound(err) {
		t.Fatalf("blob should be deleted after last reference: %v", err)
	}
}

func TestListPagination(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	for i := 0; i < 5; i++ {
		e.now = e.now.Add(time.Second)
		e.upload(t, p, "f.txt", string(rune('a'+i)))
	}
	page1, cursor, err := e.svc.List(context.Background(), p, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || cursor == "" {
		t.Fatalf("page1 len=%d cursor=%q", len(page1), cursor)
	}
	page2, cursor2, err := e.svc.List(context.Background(), p, 2, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || cursor2 == "" {
		t.Fatalf("page2 len=%d cursor=%q", len(page2), cursor2)
	}
	page3, cursor3, err := e.svc.List(context.Background(), p, 2, cursor2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page3) != 1 || cursor3 != "" {
		t.Fatalf("page3 len=%d cursor=%q", len(page3), cursor3)
	}
	seen := make(map[uuid.UUID]bool)
	for _, f := range append(append(page1, page2...), page3...) {
		if seen[f.ID] {
			t.Fatal("pagination returned duplicate file")
		}
		seen[f.ID] = true
	}
	if len(seen) != 5 {
		t.Fatalf("saw %d files, want 5", len(seen))
	}
}

func TestGCRemovesOrphans(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()

	// Payload with no metadata row (simulating a crash after write).
	content := []byte("orphan payload that is long enough to be compressed by the store")
	hash := sha256.Sum256(content)
	if _, _, err := e.fs.Put(ctx, hash, bytes.NewReader(content), int64(len(content))); err != nil {
		t.Fatal(err)
	}
	hexHash := blob.HashHex(hash)
	path := e.dir + "/" + hexHash[:2] + "/" + hexHash[2:4] + "/" + hexHash
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	// Metadata row with no references.
	zeroHash := sha256.Sum256([]byte("zero ref"))
	e.repo.blobs[zeroHash] = domain.Blob{Hash: zeroHash, Size: 8, RefCount: 0, CreatedAt: time.Now().Add(-2 * time.Hour)}

	dry, err := e.svc.GC(ctx, GCOptions{DryRun: true, Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if dry.BlobRowsDeleted != 1 || dry.OrphanFilesFound != 1 {
		t.Fatalf("dry run report = %+v", dry)
	}
	if _, err := e.fs.Stat(ctx, hash); err != nil {
		t.Fatal("dry run must not delete payload")
	}

	report, err := e.svc.GC(ctx, GCOptions{Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if report.BlobRowsDeleted != 1 || report.OrphanFilesDelete != 1 {
		t.Fatalf("report = %+v", report)
	}
	if _, err := e.fs.Stat(ctx, hash); !blob.IsNotFound(err) {
		t.Fatalf("orphan should be deleted: %v", err)
	}
	if _, err := e.repo.GetBlob(ctx, zeroHash); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unreferenced row should be deleted: %v", err)
	}

	// A live file must survive GC.
	res := e.upload(t, e.principal(), "keep.txt", "keep me")
	if _, err := e.svc.GC(ctx, GCOptions{Retention: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fs.Stat(ctx, res.File.Hash); err != nil {
		t.Fatalf("live blob should survive: %v", err)
	}
}

func TestUploadRepairsMissingBlobPayload(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	res := e.upload(t, p, "a.txt", "repair me")
	if err := e.fs.Delete(context.Background(), res.File.Hash); err != nil {
		t.Fatal(err)
	}
	again := e.upload(t, p, "b.txt", "repair me")
	if !again.BlobCreated {
		t.Fatal("missing payload should be rewritten")
	}
	dl, err := e.svc.Download(context.Background(), p, again.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Body.Close()
	got, _ := io.ReadAll(dl.Body)
	if string(got) != "repair me" {
		t.Fatalf("content = %q", got)
	}
}

func TestNormalizeContentType(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"":                          "application/octet-stream",
		"text/plain":                "text/plain",
		"text/plain; charset=utf-8": "text/plain",
		"not a media type":          "application/octet-stream",
	}
	for in, want := range tests {
		if got := normalizeContentType(in); got != want {
			t.Errorf("normalizeContentType(%q) = %q, want %q", in, got, want)
		}
	}
}
