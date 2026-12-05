package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/config"
	"github.com/123panNextGen/123png-server/internal/db"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// testPool connects to TEST_DATABASE_URL and resets the schema. Integration
// tests are skipped when the variable is unset.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, config.DB{
		URL:             url,
		MaxConns:        10,
		MinConns:        0,
		ConnectTimeout:  5 * time.Second,
		MaxConnLifetime: time.Minute,
		MaxConnIdleTime: time.Minute,
		StatementTime:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE files, blobs, api_keys RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return pool
}

func createKey(t *testing.T, repo *Store) auth.Key {
	t.Helper()
	_, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	key := auth.Key{
		ID:        uuid.New(),
		Name:      "test-" + uuid.NewString()[:8],
		Hash:      hash,
		Prefix:    prefix,
		Scopes:    []auth.Scope{auth.ScopeRead, auth.ScopeWrite},
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := repo.CreateAPIKey(context.Background(), key); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	return key
}

func TestAPIKeyLifecycle(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()

	key := createKey(t, repo)
	got, err := repo.FindAPIKey(ctx, key.Hash)
	if err != nil {
		t.Fatalf("FindAPIKey: %v", err)
	}
	if got.ID != key.ID || got.Name != key.Name || got.Prefix != key.Prefix || len(got.Scopes) != 2 {
		t.Fatalf("key mismatch: %+v != %+v", got, key)
	}
	keys, err := repo.ListAPIKeys(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListAPIKeys = %d, %v", len(keys), err)
	}

	if _, err := repo.FindAPIKey(ctx, auth.HashToken("pnk_does-not-exist")); !errors.Is(err, auth.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got %v", err)
	}

	ok, err := repo.RevokeAPIKey(ctx, key.ID)
	if err != nil || !ok {
		t.Fatalf("RevokeAPIKey = %v, %v", ok, err)
	}
	if _, err := repo.FindAPIKey(ctx, key.Hash); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked, got %v", err)
	}
	if ok, _ := repo.RevokeAPIKey(ctx, key.ID); ok {
		t.Fatal("second revoke should report no change")
	}
}

func TestFileAndBlobLifecycle(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	owner := createKey(t, repo)

	content := []byte("hello blob")
	hash := sha256.Sum256(content)
	now := time.Now().UTC().Truncate(time.Microsecond)
	blobMeta := domain.Blob{Hash: hash, Size: int64(len(content)), StoredSize: 60, Codec: blob.CodecZstd}
	first := domain.File{ID: uuid.New(), OwnerID: owner.ID, Name: "a.txt", ContentType: "text/plain", Size: int64(len(content)), Hash: hash, CreatedAt: now}
	if err := repo.CreateFile(ctx, first, blobMeta); err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if err := repo.CreateFile(ctx, first, blobMeta); !errors.Is(err, domain.ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	second := domain.File{ID: uuid.New(), OwnerID: owner.ID, Name: "b.txt", ContentType: "text/plain", Size: int64(len(content)), Hash: hash, CreatedAt: now.Add(time.Second)}
	if err := repo.CreateFile(ctx, second, blobMeta); err != nil {
		t.Fatalf("CreateFile second: %v", err)
	}

	meta, err := repo.GetBlob(ctx, hash)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	if meta.RefCount != 2 || meta.Codec != blob.CodecZstd {
		t.Fatalf("blob meta = %+v", meta)
	}

	got, err := repo.GetFile(ctx, first.ID)
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	if got.Name != "a.txt" || got.Hash != hash || got.Size != int64(len(content)) {
		t.Fatalf("file = %+v", got)
	}

	// Pagination.
	files, cursor, err := repo.ListFiles(ctx, owner.ID, false, 1, "")
	if err != nil || len(files) != 1 || cursor == "" {
		t.Fatalf("page 1 = %d %q %v", len(files), cursor, err)
	}
	if files[0].ID != second.ID {
		t.Fatalf("newest first expected %s, got %s", second.ID, files[0].ID)
	}
	files, cursor, err = repo.ListFiles(ctx, owner.ID, false, 1, cursor)
	if err != nil || len(files) != 1 || cursor != "" {
		t.Fatalf("page 2 = %d %q %v", len(files), cursor, err)
	}

	// Only the owner (or an admin) may delete.
	stranger := createKey(t, repo)
	if _, _, err := repo.DeleteFile(ctx, first.ID, stranger.ID, false); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}

	_, orphaned, err := repo.DeleteFile(ctx, first.ID, owner.ID, false)
	if err != nil || orphaned {
		t.Fatalf("DeleteFile first = orphaned %v, err %v", orphaned, err)
	}
	if _, err := repo.GetBlob(ctx, hash); err != nil {
		t.Fatalf("blob should still exist: %v", err)
	}
	_, orphaned, err = repo.DeleteFile(ctx, second.ID, stranger.ID, true)
	if err != nil || !orphaned {
		t.Fatalf("admin delete = orphaned %v, err %v", orphaned, err)
	}
	if _, err := repo.GetBlob(ctx, hash); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("blob row should be gone, got %v", err)
	}
	if _, err := repo.GetFile(ctx, second.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Unreferenced rows are reported for GC.
	orphanHash := sha256.Sum256([]byte("orphan"))
	orphan := domain.Blob{Hash: orphanHash, Size: 6, StoredSize: 54, Codec: blob.CodecRaw, RefCount: 0, CreatedAt: time.Now().UTC().Add(-2 * time.Hour)}
	if _, err := pool.Exec(ctx, `INSERT INTO blobs (hash, size_bytes, stored_bytes, codec, ref_count, created_at) VALUES ($1,$2,$3,$4,0,$5)`,
		orphan.Hash[:], orphan.Size, orphan.StoredSize, int16(orphan.Codec), orphan.CreatedAt); err != nil {
		t.Fatal(err)
	}
	hashes, err := repo.ListUnreferencedBlobs(ctx, time.Now().UTC().Add(-time.Hour), 10)
	if err != nil || len(hashes) != 1 || hashes[0] != orphanHash {
		t.Fatalf("unreferenced = %v, %v", hashes, err)
	}
	if deleted, err := repo.DeleteBlobRow(ctx, orphanHash); err != nil || !deleted {
		t.Fatalf("DeleteBlobRow = %v, %v", deleted, err)
	}

	st, err := repo.Stats(ctx)
	if err != nil || st.Files != 0 {
		t.Fatalf("stats = %+v, %v", st, err)
	}
}

func TestConcurrentDedupReferenceCounting(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	owner := createKey(t, repo)
	ctx := context.Background()

	content := []byte("concurrent content")
	hash := sha256.Sum256(content)
	meta := domain.Blob{Hash: hash, Size: int64(len(content)), StoredSize: 55, Codec: blob.CodecZstd}

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := domain.File{
				ID: uuid.New(), OwnerID: owner.ID, Name: "f.txt", ContentType: "text/plain",
				Size: int64(len(content)), Hash: hash, CreatedAt: time.Now().UTC(),
			}
			if err := repo.CreateFile(ctx, f, meta); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent CreateFile: %v", err)
	}
	got, err := repo.GetBlob(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got.RefCount != workers {
		t.Fatalf("refcount = %d, want %d", got.RefCount, workers)
	}
}

func TestMigrateTwiceIsIdempotent(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if len(applied) != 0 {
		t.Fatalf("expected no migrations on second run, got %v", applied)
	}
}
