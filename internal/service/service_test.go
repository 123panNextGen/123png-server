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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	partstore "github.com/123panNextGen/123png-server/internal/storage/upload"
)

// fakeRepo is an in-memory Repository used to test the service in isolation.
type fakeRepo struct {
	mu          sync.Mutex
	files       map[uuid.UUID]domain.File
	blobs       map[[32]byte]domain.Blob
	audits      []domain.AuditEvent
	shares      map[uuid.UUID]domain.Share
	uploads     map[uuid.UUID]domain.UploadSession
	uploadParts map[uuid.UUID]map[int]domain.UploadPart
	gcLeaseBusy bool
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		files:       make(map[uuid.UUID]domain.File),
		blobs:       make(map[[32]byte]domain.Blob),
		shares:      make(map[uuid.UUID]domain.Share),
		uploads:     make(map[uuid.UUID]domain.UploadSession),
		uploadParts: make(map[uuid.UUID]map[int]domain.UploadPart),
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

func (r *fakeRepo) FindFileByHash(_ context.Context, owner uuid.UUID, hash [32]byte) (domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var newest *domain.File
	for _, f := range r.files {
		if f.OwnerID == owner && f.Hash == hash && f.DeletedAt == nil {
			if newest == nil || f.CreatedAt.After(newest.CreatedAt) {
				cpy := f
				newest = &cpy
			}
		}
	}
	if newest == nil {
		return domain.File{}, domain.ErrNotFound
	}
	return *newest, nil
}

func (r *fakeRepo) ListFiles(_ context.Context, owner uuid.UUID, all bool, state domain.FileState, limit int, cursor string) ([]domain.File, string, error) {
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
		switch state {
		case domain.StateActive:
			if f.DeletedAt != nil {
				continue
			}
		case domain.StateDeleted:
			if f.DeletedAt == nil {
				continue
			}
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

func (r *fakeRepo) SoftDeleteFile(_ context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, domain.ErrForbidden
	}
	if f.DeletedAt == nil {
		deleted := now
		f.DeletedAt = &deleted
		r.files[id] = f
	}
	return f, nil
}

func (r *fakeRepo) RestoreFile(_ context.Context, id, owner uuid.UUID, admin bool) (domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, domain.ErrForbidden
	}
	f.DeletedAt = nil
	r.files[id] = f
	return f, nil
}

func (r *fakeRepo) PurgeFile(_ context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error) {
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

func (r *fakeRepo) ListExpiredDeleted(_ context.Context, cutoff time.Time, limit int) ([]domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.File
	for _, f := range r.files {
		if f.DeletedAt != nil && f.DeletedAt.Before(cutoff) {
			out = append(out, f)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (r *fakeRepo) OwnerUsage(_ context.Context, owner uuid.UUID) (int64, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var files, bytes int64
	for _, f := range r.files {
		if f.OwnerID == owner && f.DeletedAt == nil {
			files++
			bytes += f.Size
		}
	}
	return files, bytes, nil
}

func (r *fakeRepo) CreateShare(_ context.Context, share domain.Share) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.shares[share.ID] = share
	return nil
}

func (r *fakeRepo) ListShares(_ context.Context, owner uuid.UUID, all bool, fileID *uuid.UUID, limit int) ([]domain.Share, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.Share, 0, len(r.shares))
	for _, sh := range r.shares {
		if !all && sh.OwnerID != owner {
			continue
		}
		if fileID != nil && sh.FileID != *fileID {
			continue
		}
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *fakeRepo) RevokeShare(_ context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.Share, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	share, ok := r.shares[id]
	if !ok {
		return domain.Share{}, domain.ErrNotFound
	}
	if !admin && share.OwnerID != owner {
		return domain.Share{}, domain.ErrForbidden
	}
	if share.RevokedAt == nil {
		revoked := now
		share.RevokedAt = &revoked
		r.shares[id] = share
	}
	return share, nil
}

func (r *fakeRepo) GetShareByTokenHash(_ context.Context, hash [32]byte) (domain.Share, domain.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sh := range r.shares {
		if sh.TokenHash == hash {
			file, ok := r.files[sh.FileID]
			if !ok || file.DeletedAt != nil {
				return domain.Share{}, domain.File{}, domain.ErrNotFound
			}
			return sh, file, nil
		}
	}
	return domain.Share{}, domain.File{}, domain.ErrNotFound
}

func (r *fakeRepo) ConsumeShareDownload(_ context.Context, id uuid.UUID, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	share, ok := r.shares[id]
	if !ok || !share.Active(now) {
		return false, nil
	}
	share.DownloadCount++
	r.shares[id] = share
	return true, nil
}

func (r *fakeRepo) CreateUploadSession(_ context.Context, up domain.UploadSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.uploads[up.ID]; ok {
		return domain.ErrDuplicate
	}
	r.uploads[up.ID] = up
	return nil
}

func (r *fakeRepo) GetUploadSession(_ context.Context, id uuid.UUID) (domain.UploadSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[id]
	if !ok {
		return domain.UploadSession{}, domain.ErrNotFound
	}
	return up, nil
}

func (r *fakeRepo) ListUploadSessions(_ context.Context, owner uuid.UUID, limit int) ([]domain.UploadSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.UploadSession
	for _, up := range r.uploads {
		if up.OwnerID == owner && up.Status == domain.UploadActive {
			out = append(out, up)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *fakeRepo) CountActiveUploadSessions(_ context.Context, owner uuid.UUID, now time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for _, up := range r.uploads {
		if up.OwnerID == owner && (up.Status == domain.UploadActive || up.Status == domain.UploadCompleting) && now.Before(up.ExpiresAt) {
			n++
		}
	}
	return n, nil
}

func (r *fakeRepo) ListUploadParts(_ context.Context, uploadID uuid.UUID) ([]domain.UploadPart, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	parts := r.uploadParts[uploadID]
	out := make([]domain.UploadPart, 0, len(parts))
	for _, p := range parts {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

func (r *fakeRepo) PutUploadPart(_ context.Context, p domain.UploadPart, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[p.UploadID]
	if !ok || up.Status != domain.UploadActive || !now.Before(up.ExpiresAt) {
		return false, nil
	}
	if r.uploadParts[p.UploadID] == nil {
		r.uploadParts[p.UploadID] = make(map[int]domain.UploadPart)
	}
	r.uploadParts[p.UploadID][p.Number] = p
	return true, nil
}

func (r *fakeRepo) ClaimUploadSession(_ context.Context, id uuid.UUID) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[id]
	if !ok || up.Status != domain.UploadActive {
		return false, nil
	}
	up.Status = domain.UploadCompleting
	r.uploads[id] = up
	return true, nil
}

func (r *fakeRepo) ReleaseUploadSession(_ context.Context, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[id]
	if ok && up.Status == domain.UploadCompleting {
		up.Status = domain.UploadActive
		r.uploads[id] = up
	}
	return nil
}

func (r *fakeRepo) CompleteUploadSession(_ context.Context, id uuid.UUID, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[id]
	if !ok || up.Status != domain.UploadCompleting {
		return false, nil
	}
	up.Status = domain.UploadCompleted
	up.CompletedAt = &now
	r.uploads[id] = up
	return true, nil
}

func (r *fakeRepo) AbortUploadSession(_ context.Context, id uuid.UUID, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, ok := r.uploads[id]
	if !ok || up.Status != domain.UploadActive {
		return false, nil
	}
	up.Status = domain.UploadAborted
	up.CompletedAt = &now
	r.uploads[id] = up
	return true, nil
}

func (r *fakeRepo) ListExpiredUploadSessions(_ context.Context, cutoff time.Time, limit int) ([]domain.UploadSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.UploadSession
	for _, up := range r.uploads {
		if !up.ExpiresAt.After(cutoff) {
			out = append(out, up)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(out[j].ExpiresAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *fakeRepo) DeleteUploadSession(_ context.Context, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.uploads, id)
	delete(r.uploadParts, id)
	return nil
}

func (r *fakeRepo) TryGCLease(context.Context) (func(), bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gcLeaseBusy {
		return nil, false, nil
	}
	return func() {}, true, nil
}

func (r *fakeRepo) StorageStats(context.Context) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var total int64
	for _, b := range r.blobs {
		total += b.StoredSize
	}
	return total, nil
}

func (r *fakeRepo) RecordAudit(_ context.Context, ev domain.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev.ID = int64(len(r.audits) + 1)
	ev.CreatedAt = time.Now().UTC()
	r.audits = append(r.audits, ev)
	return nil
}

func (r *fakeRepo) PruneAudit(_ context.Context, cutoff time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.audits[:0]
	var pruned int64
	for _, ev := range r.audits {
		if ev.CreatedAt.Before(cutoff) {
			pruned++
			continue
		}
		kept = append(kept, ev)
	}
	r.audits = kept
	return pruned, nil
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
	return newTestEnvWith(t, Options{})
}

func newTestEnvWith(t testing.TB, overrides Options) *testEnv {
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
	parts, err := partstore.New(dir, false)
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}
	env := &testEnv{repo: repo, fs: fs, dir: dir, now: time.Now().UTC()}
	overrides.Repository = repo
	overrides.Blobs = fs
	overrides.Spooler = fs
	overrides.Parts = parts
	if overrides.PartSize == 0 {
		overrides.PartSize = 1 << 20
	}
	if overrides.MaxUploadBytes == 0 {
		overrides.MaxUploadBytes = 1 << 20
	}
	overrides.Logger = slog.New(slog.DiscardHandler)
	overrides.Now = func() time.Time { return env.now }
	svc, err := New(overrides)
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
	id := uuid.New()
	return auth.Principal{UserID: id, KeyID: id, Name: "test", Scopes: m}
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

	if err := e.svc.Delete(context.Background(), other, result.File.ID, false); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	if err := e.svc.Delete(context.Background(), owner, result.File.ID, true); err != nil {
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
	if err := e.svc.Delete(context.Background(), p, a.File.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fs.Stat(context.Background(), a.File.Hash); err != nil {
		t.Fatalf("blob should survive while referenced: %v", err)
	}
	if err := e.svc.Delete(context.Background(), p, b.File.ID, true); err != nil {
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
	page1, cursor, err := e.svc.List(context.Background(), p, domain.StateActive, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || cursor == "" {
		t.Fatalf("page1 len=%d cursor=%q", len(page1), cursor)
	}
	page2, cursor2, err := e.svc.List(context.Background(), p, domain.StateActive, 2, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || cursor2 == "" {
		t.Fatalf("page2 len=%d cursor=%q", len(page2), cursor2)
	}
	page3, cursor3, err := e.svc.List(context.Background(), p, domain.StateActive, 2, cursor2)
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

func TestRecycleBinLifecycle(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	res := e.upload(t, p, "trash.txt", "trash content")

	if err := e.svc.Delete(context.Background(), p, res.File.ID, false); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := e.svc.Get(context.Background(), p, res.File.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted file should be hidden, got %v", err)
	}
	if _, err := e.svc.Download(context.Background(), p, res.File.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted file download should be hidden, got %v", err)
	}
	// Blob payload is retained while the file sits in the recycle bin.
	if _, err := e.fs.Stat(context.Background(), res.File.Hash); err != nil {
		t.Fatalf("blob should survive soft delete: %v", err)
	}
	active, _, err := e.svc.List(context.Background(), p, domain.StateActive, 10, "")
	if err != nil || len(active) != 0 {
		t.Fatalf("active list = %d, %v", len(active), err)
	}
	trash, _, err := e.svc.List(context.Background(), p, domain.StateDeleted, 10, "")
	if err != nil || len(trash) != 1 || trash[0].DeletedAt == nil {
		t.Fatalf("trash list = %+v, %v", trash, err)
	}
	// Administrators may read recycle-bin content for recovery.
	admin := e.principal(auth.ScopeAdmin)
	dl, err := e.svc.Download(context.Background(), admin, res.File.ID)
	if err != nil {
		t.Fatalf("admin download: %v", err)
	}
	_ = dl.Body.Close()

	restored, err := e.svc.Restore(context.Background(), p, res.File.ID)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored.DeletedAt != nil {
		t.Fatal("restored file should not be deleted")
	}
	if _, err := e.svc.Get(context.Background(), p, res.File.ID); err != nil {
		t.Fatalf("restored file should be visible: %v", err)
	}
	// Soft delete again and purge permanently.
	if err := e.svc.Delete(context.Background(), p, res.File.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(context.Background(), p, res.File.ID, true); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if _, err := e.fs.Stat(context.Background(), res.File.Hash); !blob.IsNotFound(err) {
		t.Fatalf("blob should be deleted after purge, got %v", err)
	}
}

func TestInstantUpload(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	first := e.upload(t, p, "a.txt", "instant content")
	other := e.principal()

	// Foreign content cannot be claimed.
	if _, err := e.svc.UploadExisting(context.Background(), InstantUploadRequest{
		Principal: other, Name: "steal.txt", Hash: first.File.Hash, Size: first.File.Size,
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for foreign content, got %v", err)
	}

	res, err := e.svc.UploadExisting(context.Background(), InstantUploadRequest{
		Principal: p, Name: "b.txt", ContentType: "text/plain", Hash: first.File.Hash, Size: first.File.Size,
	})
	if err != nil {
		t.Fatalf("instant upload: %v", err)
	}
	if !res.FileCreated || res.BlobCreated {
		t.Fatalf("unexpected result: %+v", res)
	}
	dl, err := e.svc.Download(context.Background(), p, res.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dl.Body.Close() }()
	got, _ := io.ReadAll(dl.Body)
	if string(got) != "instant content" {
		t.Fatalf("content = %q", got)
	}

	if _, err := e.svc.UploadExisting(context.Background(), InstantUploadRequest{
		Principal: p, Name: "c.txt", Hash: first.File.Hash, Size: first.File.Size + 1,
	}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for size mismatch, got %v", err)
	}

	size, ok, err := e.svc.HasHash(context.Background(), p, first.File.Hash)
	if err != nil || !ok || size != first.File.Size {
		t.Fatalf("HasHash(owner) = %d %v %v", size, ok, err)
	}
	if _, ok, _ := e.svc.HasHash(context.Background(), other, first.File.Hash); ok {
		t.Fatal("foreign owner should not see the hash")
	}
	admin := e.principal(auth.ScopeAdmin)
	if _, ok, _ := e.svc.HasHash(context.Background(), admin, first.File.Hash); !ok {
		t.Fatal("admin should see the global blob")
	}
}

func TestQuotas(t *testing.T) {
	t.Parallel()
	t.Run("files per key", func(t *testing.T) {
		e := newTestEnvWith(t, Options{QuotaFilesPerKey: 1})
		p := e.principal()
		e.upload(t, p, "a.txt", "one")
		if _, err := e.svc.Upload(context.Background(), UploadRequest{
			Principal: p, Name: "b.txt", Size: 3, Body: bytes.NewReader([]byte("two")),
		}); !errors.Is(err, domain.ErrQuota) {
			t.Fatalf("expected ErrQuota, got %v", err)
		}
	})
	t.Run("bytes per key", func(t *testing.T) {
		e := newTestEnvWith(t, Options{QuotaBytesPerKey: 10})
		p := e.principal()
		e.upload(t, p, "a.txt", "12345678")
		if _, err := e.svc.Upload(context.Background(), UploadRequest{
			Principal: p, Name: "b.txt", Size: 5, Body: bytes.NewReader([]byte("abcde")),
		}); !errors.Is(err, domain.ErrQuota) {
			t.Fatalf("expected ErrQuota, got %v", err)
		}
	})
	t.Run("global storage", func(t *testing.T) {
		e := newTestEnvWith(t, Options{QuotaStorageBytes: 100})
		p := e.principal()
		e.upload(t, p, "a.txt", string(bytes.Repeat([]byte("a"), 60)))
		if _, err := e.svc.Upload(context.Background(), UploadRequest{
			Principal: p, Name: "b.txt", Size: 60, Body: bytes.NewReader(bytes.Repeat([]byte("b"), 60)),
		}); !errors.Is(err, domain.ErrQuota) {
			t.Fatalf("expected ErrQuota, got %v", err)
		}
	})
}

func TestContentTypeAllowlist(t *testing.T) {
	t.Parallel()
	e := newTestEnvWith(t, Options{AllowedContentTypes: []string{"text/*"}})
	p := e.principal()
	if _, err := e.svc.Upload(context.Background(), UploadRequest{
		Principal: p, Name: "a.txt", ContentType: "text/plain; charset=utf-8", Size: 2, Body: bytes.NewReader([]byte("ok")),
	}); err != nil {
		t.Fatalf("allowed upload: %v", err)
	}
	for _, ct := range []string{"image/png", ""} {
		if _, err := e.svc.Upload(context.Background(), UploadRequest{
			Principal: p, Name: "b.bin", ContentType: ct, Size: 2, Body: bytes.NewReader([]byte("no")),
		}); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("content type %q should be rejected, got %v", ct, err)
		}
	}
	// Invalid allowlist configuration is rejected at construction time.
	if _, err := New(Options{
		Repository: newFakeRepo(), Blobs: e.fs, Spooler: e.fs, MaxUploadBytes: 1024,
		AllowedContentTypes: []string{"not-a-type"},
	}); err == nil {
		t.Fatal("expected invalid allowlist to be rejected")
	}
}

func TestBatchDelete(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	var ids []uuid.UUID
	for i := 0; i < 3; i++ {
		res := e.upload(t, p, "f.txt", string(rune('a'+i)))
		ids = append(ids, res.File.ID)
	}
	res, err := e.svc.BatchDelete(context.Background(), p, ids[:2], false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 2 || len(res.Errors) != 0 {
		t.Fatalf("batch delete = %+v", res)
	}
	active, _, _ := e.svc.List(context.Background(), p, domain.StateActive, 10, "")
	if len(active) != 1 {
		t.Fatalf("active = %d", len(active))
	}
	res, err = e.svc.BatchDelete(context.Background(), p, ids, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 3 {
		t.Fatalf("purge all = %+v", res)
	}
	missing := uuid.New()
	res, err = e.svc.BatchDelete(context.Background(), p, []uuid.UUID{missing}, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Errors[missing] != "not found" {
		t.Fatalf("missing id error = %q", res.Errors[missing])
	}
	if _, err := e.svc.BatchDelete(context.Background(), p, nil, false); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestAuditEventsRecorded(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	res := e.upload(t, p, "a.txt", "audited")
	dl, err := e.svc.Download(context.Background(), p, res.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = dl.Body.Close()
	if err := e.svc.Delete(context.Background(), p, res.File.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Restore(context.Background(), p, res.File.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(context.Background(), p, res.File.ID, true); err != nil {
		t.Fatal(err)
	}

	e.repo.mu.Lock()
	audits := append([]domain.AuditEvent(nil), e.repo.audits...)
	e.repo.mu.Unlock()

	want := []string{domain.ActionFileUpload, domain.ActionFileDownload, domain.ActionFileDelete, domain.ActionFileRestore, domain.ActionFilePurge}
	if len(audits) != len(want) {
		t.Fatalf("audit count = %d, want %d: %+v", len(audits), len(want), audits)
	}
	for i, action := range want {
		if audits[i].Action != action {
			t.Errorf("audit[%d] = %s, want %s", i, audits[i].Action, action)
		}
		if audits[i].ActorKeyID != p.KeyID {
			t.Errorf("audit[%d] actor = %s", i, audits[i].ActorKeyID)
		}
	}
}

func TestGCPurgesExpiredTrash(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	res := e.upload(t, p, "a.txt", "expire me")
	if err := e.svc.Delete(context.Background(), p, res.File.ID, false); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(30 * 24 * time.Hour)
	report, err := e.svc.GC(context.Background(), GCOptions{TrashRetention: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if report.TrashPurged != 1 {
		t.Fatalf("trash purged = %d", report.TrashPurged)
	}
	if _, err := e.fs.Stat(context.Background(), res.File.Hash); !blob.IsNotFound(err) {
		t.Fatalf("blob should be purged, got %v", err)
	}
}

func TestVerifyBlobs(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	first := e.upload(t, p, "a.txt", "verify a")
	e.now = e.now.Add(time.Second)
	second := e.upload(t, p, "b.txt", "verify bbb")

	report, err := e.svc.VerifyBlobs(context.Background(), 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Checked != 2 || report.Failed != 0 || report.LastHash != nil {
		t.Fatalf("report = %+v", report)
	}
	// Resume semantics: a limited run returns the last hash and continues next time.
	report, err = e.svc.VerifyBlobs(context.Background(), 1, nil)
	if err != nil || report.Checked != 1 || report.LastHash == nil {
		t.Fatalf("limited report = %+v, %v", report, err)
	}
	if _, err := e.svc.VerifyBlobs(context.Background(), 1, report.LastHash); err != nil {
		t.Fatal(err)
	}

	// Corrupt one blob payload; verification must report it.
	hashes := []string{blob.HashHex(first.File.Hash), blob.HashHex(second.File.Hash)}
	sort.Strings(hashes)
	target := hashes[0]
	path := e.dir + "/" + target[:2] + "/" + target[2:4] + "/" + target
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("X"), 49); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	report, err = e.svc.VerifyBlobs(context.Background(), 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Failed != 1 {
		t.Fatalf("failed = %d, report = %+v", report.Failed, report)
	}
}

func TestShareLifecycle(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	file := e.upload(t, p, "share.txt", "shared content").File

	res, err := e.svc.CreateShare(context.Background(), CreateShareRequest{
		Principal: p, FileID: file.ID, ExpiresIn: time.Hour, MaxDownloads: 1,
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if res.Token == "" || res.Share.TokenPrefix == "" || !strings.HasPrefix(res.Token, auth.ShareTokenPrefix) {
		t.Fatalf("unexpected share result: %+v", res)
	}

	// HEAD does not consume the download budget.
	head, err := e.svc.DownloadShared(context.Background(), res.Token, "", false)
	if err != nil {
		t.Fatalf("HEAD share: %v", err)
	}
	_ = head.Body.Close()
	if head.Share.DownloadCount != 0 {
		t.Fatalf("HEAD consumed budget: %+v", head.Share)
	}

	dl, err := e.svc.DownloadShared(context.Background(), res.Token, "", true)
	if err != nil {
		t.Fatalf("GET share: %v", err)
	}
	body, _ := io.ReadAll(dl.Body)
	_ = dl.Body.Close()
	if string(body) != "shared content" {
		t.Fatalf("content = %q", body)
	}
	// Limit reached.
	if _, err := e.svc.DownloadShared(context.Background(), res.Token, "", true); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("expected ErrGone, got %v", err)
	}

	shares, err := e.svc.ListShares(context.Background(), p, &file.ID, 10)
	if err != nil || len(shares) != 1 {
		t.Fatalf("list shares = %d, %v", len(shares), err)
	}
	if _, err := e.svc.RevokeShare(context.Background(), otherPrincipal(), res.Share.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden revoke, got %v", err)
	}
	if _, err := e.svc.RevokeShare(context.Background(), p, res.Share.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := e.svc.DownloadShared(context.Background(), res.Token, "", false); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("revoked share should be gone, got %v", err)
	}

	// Share creation is owner-only and refuses recycle-bin files.
	if _, err := e.svc.CreateShare(context.Background(), CreateShareRequest{
		Principal: otherPrincipal(), FileID: file.ID,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	if err := e.svc.Delete(context.Background(), p, file.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateShare(context.Background(), CreateShareRequest{Principal: p, FileID: file.ID}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestShareExpiry(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	file := e.upload(t, p, "expire.txt", "expiring content").File
	res, err := e.svc.CreateShare(context.Background(), CreateShareRequest{
		Principal: p, FileID: file.ID, ExpiresIn: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(2 * time.Hour)
	if _, err := e.svc.DownloadShared(context.Background(), res.Token, "", true); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("expected ErrGone, got %v", err)
	}
	if _, err := e.svc.DownloadShared(context.Background(), "shr_not-a-token", "", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for bad token, got %v", err)
	}
}

func otherPrincipal() auth.Principal {
	id := uuid.New()
	return auth.Principal{UserID: id, KeyID: id, Name: "other", Scopes: map[auth.Scope]bool{
		auth.ScopeRead: true, auth.ScopeWrite: true,
	}}
}

func TestBatchRestore(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	p := e.principal()
	var ids []uuid.UUID
	for i := 0; i < 2; i++ {
		ids = append(ids, e.upload(t, p, "r.txt", string(rune('x'+i))).File.ID)
	}
	if _, err := e.svc.BatchDelete(context.Background(), p, ids, false); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.BatchRestore(context.Background(), p, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Restored) != 2 || len(res.Errors) != 0 {
		t.Fatalf("restore result = %+v", res)
	}
	active, _, _ := e.svc.List(context.Background(), p, domain.StateActive, 10, "")
	if len(active) != 2 {
		t.Fatalf("active = %d", len(active))
	}
	missing := uuid.New()
	res, err = e.svc.BatchRestore(context.Background(), p, []uuid.UUID{missing})
	if err != nil || res.Errors[missing] != "not found" {
		t.Fatalf("missing restore = %+v, %v", res, err)
	}
	if _, err := e.svc.BatchRestore(context.Background(), p, nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestGCSkipsWhenLeaseHeld(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	e.repo.gcLeaseBusy = true
	report, err := e.svc.GC(context.Background(), GCOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Skipped {
		t.Fatalf("expected skipped report, got %+v", report)
	}
}

func TestSharePassword(t *testing.T) {
	e := newTestEnvWith(t, Options{SharePasswordCost: 4})
	p := e.principal()
	file := e.upload(t, p, "protected.txt", "protected content").File
	res, err := e.svc.CreateShare(context.Background(), CreateShareRequest{
		Principal: p, FileID: file.ID, Password: "secret123",
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if !res.Share.HasPassword() || res.Share.PasswordHash == "" || res.Share.PasswordHash == "secret123" {
		t.Fatalf("unexpected password hash: %+v", res.Share)
	}
	if _, err := e.svc.DownloadShared(context.Background(), res.Token, "", false); !errors.Is(err, domain.ErrSharePasswordRequired) {
		t.Fatalf("expected required, got %v", err)
	}
	if _, err := e.svc.DownloadShared(context.Background(), res.Token, "wrong", false); !errors.Is(err, domain.ErrSharePasswordInvalid) {
		t.Fatalf("expected invalid, got %v", err)
	}
	dl, err := e.svc.DownloadShared(context.Background(), res.Token, "secret123", true)
	if err != nil {
		t.Fatalf("DownloadShared: %v", err)
	}
	body, err := io.ReadAll(dl.Body)
	_ = dl.Body.Close()
	if err != nil || string(body) != "protected content" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if _, err := e.svc.CreateShare(context.Background(), CreateShareRequest{
		Principal: p, FileID: file.ID, Password: "short",
	}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("short password error = %v", err)
	}
}
