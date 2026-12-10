package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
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
	if _, err := pool.Exec(ctx, `TRUNCATE files, blobs, api_keys, shares, sessions, audit_events, upload_sessions, p2p_peer_blobs, p2p_peers, p2p_manifests, users RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return pool
}

func createKey(t *testing.T, repo *Store) auth.Key {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	// Legacy-style mapping: user id equals key id so existing tests can keep
	// using owner.ID as the user id.
	id := uuid.New()
	user := domain.User{
		ID:        id,
		Username:  "test-" + strings.ReplaceAll(id.String(), "-", ""),
		Status:    domain.UserActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := repo.CreateUser(ctx, user, ""); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	key := auth.Key{
		ID:        id,
		UserID:    id,
		Name:      "test-" + uuid.NewString()[:8],
		Hash:      hash,
		Prefix:    prefix,
		Scopes:    []auth.Scope{auth.ScopeRead, auth.ScopeWrite},
		CreatedAt: now,
	}
	if err := repo.CreateAPIKey(ctx, key); err != nil {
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

	// Expiry is persisted and returned with the key.
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	_, expiringHash, expiringPrefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	expiring := auth.Key{
		ID: uuid.New(), UserID: key.UserID, Name: "expiring", Hash: expiringHash, Prefix: expiringPrefix,
		Scopes: []auth.Scope{auth.ScopeRead}, CreatedAt: time.Now().UTC(), ExpiresAt: &expires,
	}
	if err := repo.CreateAPIKey(ctx, expiring); err != nil {
		t.Fatalf("create expiring key: %v", err)
	}
	gotExpiring, err := repo.FindAPIKey(ctx, expiring.Hash)
	if err != nil || gotExpiring.ExpiresAt == nil || !gotExpiring.ExpiresAt.Equal(expires) {
		t.Fatalf("expiring key = %+v, %v", gotExpiring, err)
	}

	// Rotation revokes the old key and inserts the replacement atomically.
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	_ = token
	now := time.Now().UTC().Truncate(time.Microsecond)
	newKey := auth.Key{
		ID: uuid.New(), UserID: expiring.UserID, Name: "rotated", Hash: hash, Prefix: prefix,
		Scopes: []auth.Scope{auth.ScopeRead}, CreatedAt: now,
	}
	oldHash, err := repo.RotateAPIKeyForUser(ctx, expiring.ID, expiring.UserID, newKey, now)
	if err != nil || oldHash != expiring.Hash {
		t.Fatalf("RotateAPIKeyForUser = %x, %v", oldHash, err)
	}
	if _, err := repo.GetAPIKeyForUser(ctx, expiring.ID, expiring.UserID); err != nil {
		t.Fatalf("get old key: %v", err)
	}
	if _, err := repo.FindAPIKey(ctx, expiring.Hash); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("old key after rotate = %v", err)
	}
	gotOld, err := repo.GetAPIKeyForUser(ctx, expiring.ID, expiring.UserID)
	if err != nil || gotOld.RevokedAt == nil {
		t.Fatalf("old key record = %+v, %v", gotOld, err)
	}
	if _, err := repo.FindAPIKey(ctx, newKey.Hash); err != nil {
		t.Fatalf("new key: %v", err)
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
	if stored, err := repo.StorageStats(ctx); err != nil || stored != blobMeta.StoredSize {
		t.Fatalf("StorageStats = %d, %v", stored, err)
	}

	got, err := repo.GetFile(ctx, first.ID)
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	if got.Name != "a.txt" || got.Hash != hash || got.Size != int64(len(content)) {
		t.Fatalf("file = %+v", got)
	}

	// Pagination.
	files, cursor, err := repo.ListFiles(ctx, owner.ID, false, domain.StateActive, 1, "")
	if err != nil || len(files) != 1 || cursor == "" {
		t.Fatalf("page 1 = %d %q %v", len(files), cursor, err)
	}
	if files[0].ID != second.ID {
		t.Fatalf("newest first expected %s, got %s", second.ID, files[0].ID)
	}
	files, cursor, err = repo.ListFiles(ctx, owner.ID, false, domain.StateActive, 1, cursor)
	if err != nil || len(files) != 1 || cursor != "" {
		t.Fatalf("page 2 = %d %q %v", len(files), cursor, err)
	}

	stranger := createKey(t, repo)

	// Recycle bin: soft delete keeps the blob, restore returns it to service.
	deleted, err := repo.SoftDeleteFile(ctx, first.ID, owner.ID, false, time.Now().UTC())
	if err != nil || deleted.DeletedAt == nil {
		t.Fatalf("SoftDeleteFile = %+v, %v", deleted, err)
	}
	active, _, err := repo.ListFiles(ctx, owner.ID, false, domain.StateActive, 10, "")
	if err != nil || len(active) != 1 {
		t.Fatalf("active after soft delete = %d, %v", len(active), err)
	}
	trash, _, err := repo.ListFiles(ctx, owner.ID, false, domain.StateDeleted, 10, "")
	if err != nil || len(trash) != 1 || trash[0].ID != first.ID {
		t.Fatalf("trash = %+v, %v", trash, err)
	}
	if _, err := repo.GetFile(ctx, first.ID); err != nil {
		t.Fatalf("trashed file metadata should exist: %v", err)
	}
	if _, err := repo.RestoreFile(ctx, first.ID, owner.ID, false); err != nil {
		t.Fatalf("RestoreFile: %v", err)
	}
	if f, _ := repo.GetFile(ctx, first.ID); f.DeletedAt != nil {
		t.Fatal("restored file still marked deleted")
	}

	// Only the owner (or an admin) may purge.
	if _, _, err := repo.PurgeFile(ctx, first.ID, stranger.ID, false); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	_, orphaned, err := repo.PurgeFile(ctx, first.ID, owner.ID, false)
	if err != nil || orphaned {
		t.Fatalf("PurgeFile first = orphaned %v, err %v", orphaned, err)
	}
	if _, err := repo.GetBlob(ctx, hash); err != nil {
		t.Fatalf("blob should still exist: %v", err)
	}
	_, orphaned, err = repo.PurgeFile(ctx, second.ID, stranger.ID, true)
	if err != nil || !orphaned {
		t.Fatalf("admin purge = orphaned %v, err %v", orphaned, err)
	}
	if _, err := repo.GetBlob(ctx, hash); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("blob row should be gone, got %v", err)
	}
	if _, err := repo.GetFile(ctx, second.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Recycle-bin expiry is reported for GC.
	expiredFile := domain.File{ID: uuid.New(), OwnerID: owner.ID, Name: "old.txt", ContentType: "text/plain", Size: int64(len(content)), Hash: hash, CreatedAt: now}
	expiredHash := sha256.Sum256([]byte("trash"))
	expiredFile.Hash = expiredHash
	if err := repo.CreateFile(ctx, expiredFile, domain.Blob{Hash: expiredHash, Size: expiredFile.Size, StoredSize: 60, Codec: blob.CodecRaw}); err != nil {
		t.Fatal(err)
	}
	oldDelete := time.Now().UTC().Add(-48 * time.Hour)
	if _, err := repo.SoftDeleteFile(ctx, expiredFile.ID, owner.ID, false, oldDelete); err != nil {
		t.Fatal(err)
	}
	expired, err := repo.ListExpiredDeleted(ctx, time.Now().UTC().Add(-24*time.Hour), 10)
	if err != nil || len(expired) != 1 || expired[0].ID != expiredFile.ID {
		t.Fatalf("expired = %+v, %v", expired, err)
	}
	if _, _, err := repo.PurgeFile(ctx, expiredFile.ID, uuid.Nil, true); err != nil {
		t.Fatal(err)
	}

	fileCount, byteCount, err := repo.OwnerUsage(ctx, owner.ID)
	if err != nil || fileCount != 0 || byteCount != 0 {
		t.Fatalf("OwnerUsage = %d %d %v", fileCount, byteCount, err)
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
	if err != nil || st.ActiveFiles != 0 || st.DeletedFiles != 0 || st.BlobRows != 0 {
		t.Fatalf("stats = %+v, %v", st, err)
	}
	if stored, err := repo.StorageStats(ctx); err != nil || stored != 0 {
		t.Fatalf("StorageStats after cleanup = %d, %v", stored, err)
	}
}

func TestAuditEvents(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	owner := createKey(t, repo)
	other := createKey(t, repo)
	hash := sha256.Sum256([]byte("audited"))

	events := []domain.AuditEvent{
		{ActorKeyID: owner.ID, Action: domain.ActionFileUpload, Outcome: "success", FileID: uuid.New(), Hash: &hash, Size: 7, RequestID: "req-1", RemoteAddr: "127.0.0.1"},
		{ActorKeyID: owner.ID, Action: domain.ActionFileDelete, Outcome: "success"},
		{ActorKeyID: other.ID, Action: domain.ActionFileDownload, Outcome: "success"},
		{Action: domain.ActionFilePurge, Outcome: "expired"},
	}
	for _, ev := range events {
		if err := repo.RecordAudit(ctx, ev); err != nil {
			t.Fatalf("RecordAudit: %v", err)
		}
	}
	all, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10})
	if err != nil || len(all) != len(events) {
		t.Fatalf("ListAudit = %d, %v", len(all), err)
	}
	if all[0].Action != domain.ActionFilePurge || all[0].ActorKeyID != uuid.Nil {
		t.Fatalf("newest event = %+v", all[0])
	}
	if all[3].Hash == nil || *all[3].Hash != hash || all[3].RequestID != "req-1" {
		t.Fatalf("hash/request metadata lost: %+v", all[3])
	}
	filtered, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, Action: domain.ActionFileUpload})
	if err != nil || len(filtered) != 1 {
		t.Fatalf("action filter = %d, %v", len(filtered), err)
	}
	byActor, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, ActorKeyID: other.ID})
	if err != nil || len(byActor) != 1 || byActor[0].Action != domain.ActionFileDownload {
		t.Fatalf("actor filter = %+v, %v", byActor, err)
	}
	// File, hash and time-range filters.
	fileID := events[0].FileID
	byFile, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, FileID: fileID})
	if err != nil || len(byFile) != 1 || byFile[0].FileID != fileID {
		t.Fatalf("file filter = %+v, %v", byFile, err)
	}
	byHash, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, Hash: &hash})
	if err != nil || len(byHash) != 1 {
		t.Fatalf("hash filter = %+v, %v", byHash, err)
	}
	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(time.Hour)
	recent, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, After: &past})
	if err != nil || len(recent) != len(events) {
		t.Fatalf("after filter = %d, %v", len(recent), err)
	}
	beforeFuture, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, Before: &future})
	if err != nil || len(beforeFuture) != len(events) {
		t.Fatalf("before filter = %d, %v", len(beforeFuture), err)
	}
	ancient, err := repo.ListAudit(ctx, domain.AuditQuery{Limit: 10, Before: &past})
	if err != nil || len(ancient) != 0 {
		t.Fatalf("old time filter = %d, %v", len(ancient), err)
	}

	pruned, err := repo.PruneAudit(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || pruned != int64(len(events)) {
		t.Fatalf("PruneAudit = %d, %v", pruned, err)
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

func TestShares(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	owner := createKey(t, repo)
	other := createKey(t, repo)

	content := []byte("share me")
	hash := sha256.Sum256(content)
	now := time.Now().UTC().Truncate(time.Microsecond)
	file := domain.File{ID: uuid.New(), OwnerID: owner.ID, Name: "share.txt", ContentType: "text/plain", Size: int64(len(content)), Hash: hash, CreatedAt: now}
	if err := repo.CreateFile(ctx, file, domain.Blob{Hash: hash, Size: file.Size, StoredSize: 60, Codec: blob.CodecZstd}); err != nil {
		t.Fatal(err)
	}

	token, tokenHash, prefix, err := auth.GenerateShareToken()
	if err != nil || token == "" {
		t.Fatalf("GenerateShareToken: %v", err)
	}
	expires := now.Add(time.Hour)
	share := domain.Share{
		ID: uuid.New(), FileID: file.ID, OwnerID: owner.ID, TokenPrefix: prefix,
		TokenHash: tokenHash, PasswordHash: "bcrypt-hash-placeholder-20", ExpiresAt: &expires,
		MaxDownloads: 1, CreatedAt: now,
	}
	if err := repo.CreateShare(ctx, share); err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	shares, err := repo.ListShares(ctx, owner.ID, false, &file.ID, 10)
	if err != nil || len(shares) != 1 || shares[0].ID != share.ID {
		t.Fatalf("ListShares = %+v, %v", shares, err)
	}
	if shares, _ := repo.ListShares(ctx, other.ID, false, nil, 10); len(shares) != 0 {
		t.Fatalf("foreign owner sees shares: %+v", shares)
	}
	if shares, _ := repo.ListShares(ctx, other.ID, true, nil, 10); len(shares) != 1 {
		t.Fatalf("admin listing = %+v", shares)
	}

	gotShare, gotFile, err := repo.GetShareByTokenHash(ctx, auth.HashToken(token))
	if err != nil {
		t.Fatalf("GetShareByTokenHash: %v", err)
	}
	if gotShare.ID != share.ID || gotFile.ID != file.ID || gotShare.PasswordHash != share.PasswordHash {
		t.Fatalf("resolved share/file = %+v %+v", gotShare, gotFile)
	}

	if ok, err := repo.ConsumeShareDownload(ctx, share.ID, now); err != nil || !ok {
		t.Fatalf("first consume = %v, %v", ok, err)
	}
	if ok, err := repo.ConsumeShareDownload(ctx, share.ID, now); err != nil || ok {
		t.Fatalf("second consume should fail, got %v, %v", ok, err)
	}

	if _, err := repo.RevokeShare(ctx, share.ID, other.ID, false, now); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	revoked, err := repo.RevokeShare(ctx, share.ID, owner.ID, false, now)
	if err != nil || revoked.RevokedAt == nil {
		t.Fatalf("RevokeShare = %+v, %v", revoked, err)
	}
	if revoked.Active(now) {
		t.Fatal("revoked share should be inactive")
	}

	// Soft-deleted files are not resolvable through share links.
	if _, err := repo.SoftDeleteFile(ctx, file.ID, owner.ID, false, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.GetShareByTokenHash(ctx, auth.HashToken(token)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after soft delete, got %v", err)
	}
}

func TestGCLease(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()

	release, ok, err := repo.TryGCLease(ctx)
	if err != nil || !ok {
		t.Fatalf("first lease = %v, %v", ok, err)
	}
	if _, ok, err := repo.TryGCLease(ctx); err != nil || ok {
		t.Fatalf("second lease should fail, got %v, %v", ok, err)
	}
	release()

	release2, ok, err := repo.TryGCLease(ctx)
	if err != nil || !ok {
		t.Fatalf("lease after release = %v, %v", ok, err)
	}
	release2()
}

func TestUsersSessionsAndUserKeys(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	email := "Alice@Example.com"
	user := domain.User{
		ID: uuid.New(), Username: "Alice", Email: &email,
		Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	}
	if err := repo.CreateUser(ctx, user, "hash-1"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	// Case-insensitive uniqueness.
	if err := repo.CreateUser(ctx, domain.User{ID: uuid.New(), Username: "alice", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate username = %v", err)
	}
	loaded, hash, err := repo.FindUserByLogin(ctx, "alice")
	if err != nil || loaded.ID != user.ID || hash != "hash-1" {
		t.Fatalf("FindUserByLogin(username) = %+v %q %v", loaded, hash, err)
	}
	if _, _, err := repo.FindUserByLogin(ctx, "alice@example.com"); err != nil {
		t.Fatalf("FindUserByLogin(email): %v", err)
	}
	if _, _, err := repo.FindUserByLogin(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if users, err := repo.ListUsers(ctx, 10); err != nil || len(users) != 1 {
		t.Fatalf("ListUsers = %d, %v", len(users), err)
	}

	// Sessions resolve to the user.
	token, tokenHash, prefix, err := auth.GenerateSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	session := domain.Session{
		ID: uuid.New(), UserID: user.ID, TokenHash: tokenHash, TokenPrefix: prefix,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := repo.CreateSession(ctx, session); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	gotSession, gotUser, err := repo.FindSessionByHash(ctx, auth.HashToken(token))
	if err != nil || gotSession.ID != session.ID || gotUser.ID != user.ID || gotUser.Status != domain.UserActive {
		t.Fatalf("FindSessionByHash = %+v %+v %v", gotSession, gotUser, err)
	}
	if ok, err := repo.RevokeSession(ctx, session.ID, now); err != nil || !ok {
		t.Fatalf("RevokeSession = %v, %v", ok, err)
	}
	if ok, _ := repo.RevokeSession(ctx, session.ID, now); ok {
		t.Fatal("double revoke should report no change")
	}

	// User-owned API keys and status propagation.
	keyToken, keyHash, keyPrefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	key := auth.Key{
		ID: uuid.New(), UserID: user.ID, Name: "cli", Hash: keyHash, Prefix: keyPrefix,
		Scopes: []auth.Scope{auth.ScopeRead, auth.ScopeWrite}, CreatedAt: now,
	}
	if err := repo.CreateAPIKey(ctx, key); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	foundKey, err := repo.FindAPIKey(ctx, auth.HashToken(keyToken))
	if err != nil || foundKey.UserID != user.ID || foundKey.Username != "Alice" || foundKey.UserStatus != domain.UserActive {
		t.Fatalf("FindAPIKey = %+v, %v", foundKey, err)
	}
	keys, err := repo.ListAPIKeysByUser(ctx, user.ID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListAPIKeysByUser = %d, %v", len(keys), err)
	}
	if ok, _, err := repo.RevokeAPIKeyForUser(ctx, key.ID, uuid.New()); err != nil || ok {
		t.Fatalf("foreign key revoke = %v, %v", ok, err)
	}
	ok, revokedHash, err := repo.RevokeAPIKeyForUser(ctx, key.ID, user.ID)
	if err != nil || !ok || revokedHash != key.Hash {
		t.Fatalf("key revoke = %v %x, %v", ok, revokedHash, err)
	}
	if _, err := repo.FindAPIKey(ctx, auth.HashToken(keyToken)); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked, got %v", err)
	}

	// Disabling a user revokes all sessions and is visible on keys.
	_, tokenHash2, prefix2, _ := auth.GenerateSessionToken()
	session2 := domain.Session{ID: uuid.New(), UserID: user.ID, TokenHash: tokenHash2, TokenPrefix: prefix2, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := repo.CreateSession(ctx, session2); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateUserStatus(ctx, user.ID, domain.UserDisabled, now); err != nil {
		t.Fatal(err)
	}
	if n, err := repo.RevokeUserSessions(ctx, user.ID, now); err != nil || n != 1 {
		t.Fatalf("RevokeUserSessions = %d, %v", n, err)
	}
	adminKeyToken, adminHash, adminPrefix, _ := auth.GenerateToken()
	adminKey := auth.Key{ID: uuid.New(), UserID: user.ID, Name: "cli2", Hash: adminHash, Prefix: adminPrefix, Scopes: []auth.Scope{auth.ScopeRead}, CreatedAt: now}
	if err := repo.CreateAPIKey(ctx, adminKey); err != nil {
		t.Fatal(err)
	}
	if k, err := repo.FindAPIKey(ctx, auth.HashToken(adminKeyToken)); err != nil || k.UserStatus != domain.UserDisabled {
		t.Fatalf("disabled user key = %+v, %v", k, err)
	}

	if _, err := repo.UpdateUserAdmin(ctx, user.ID, true, now); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetUserPassword(ctx, user.ID, "hash-2", now); err != nil {
		t.Fatal(err)
	}
	_, hash, _ = repo.FindUserByLogin(ctx, "alice")
	if hash != "hash-2" {
		t.Fatalf("password hash = %q", hash)
	}
	if err := repo.UpdateLastLogin(ctx, user.ID, now); err != nil {
		t.Fatal(err)
	}
	if u, _ := repo.GetUser(ctx, user.ID); u.IsAdmin != true || u.LastLoginAt == nil {
		t.Fatalf("updated user = %+v", u)
	}
}

func TestUploadSessionLifecycle(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	key := createKey(t, repo)
	now := time.Now().UTC().Truncate(time.Microsecond)
	hash := sha256.Sum256([]byte("part"))
	id := uuid.New()
	fileID := uuid.New()
	up := domain.UploadSession{
		ID: id, OwnerID: key.UserID, Name: "big.bin", ContentType: "application/octet-stream",
		Size: 2 << 20, PartSize: 1 << 20, Status: domain.UploadActive,
		FileID: &fileID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := repo.CreateUploadSession(ctx, up); err != nil {
		t.Fatalf("CreateUploadSession: %v", err)
	}
	got, err := repo.GetUploadSession(ctx, id)
	if err != nil || got.OwnerID != key.UserID || got.PartCount() != 2 || got.FileID == nil {
		t.Fatalf("GetUploadSession = %+v, %v", got, err)
	}
	sessions, err := repo.ListUploadSessions(ctx, key.UserID, 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListUploadSessions = %d, %v", len(sessions), err)
	}
	if n, err := repo.CountActiveUploadSessions(ctx, key.UserID, now); err != nil || n != 1 {
		t.Fatalf("CountActiveUploadSessions = %d, %v", n, err)
	}

	part := domain.UploadPart{UploadID: id, Number: 1, Size: 1 << 20, Hash: hash, CreatedAt: now}
	ok, err := repo.PutUploadPart(ctx, part, now)
	if err != nil || !ok {
		t.Fatalf("PutUploadPart = %v, %v", ok, err)
	}
	// Overwrite is allowed while active.
	part.CreatedAt = now.Add(time.Second)
	if ok, err := repo.PutUploadPart(ctx, part, now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("overwrite part = %v, %v", ok, err)
	}
	parts, err := repo.ListUploadParts(ctx, id)
	if err != nil || len(parts) != 1 || parts[0].Hash != hash {
		t.Fatalf("ListUploadParts = %+v, %v", parts, err)
	}

	if ok, err := repo.ClaimUploadSession(ctx, id); err != nil || !ok {
		t.Fatalf("Claim = %v, %v", ok, err)
	}
	// Parts cannot be added while completing.
	if ok, _ := repo.PutUploadPart(ctx, part, now.Add(2*time.Second)); ok {
		t.Fatal("part accepted while completing")
	}
	if err := repo.ReleaseUploadSession(ctx, id); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if ok, _ := repo.ClaimUploadSession(ctx, id); !ok {
		t.Fatal("claim after release failed")
	}
	if ok, err := repo.CompleteUploadSession(ctx, id, now.Add(3*time.Second)); err != nil || !ok {
		t.Fatalf("Complete = %v, %v", ok, err)
	}
	got, _ = repo.GetUploadSession(ctx, id)
	if got.Status != domain.UploadCompleted || got.CompletedAt == nil {
		t.Fatalf("completed session = %+v", got)
	}
	if n, err := repo.CountActiveUploadSessions(ctx, key.UserID, now); err != nil || n != 0 {
		t.Fatalf("active count after complete = %d, %v", n, err)
	}

	expired, err := repo.ListExpiredUploadSessions(ctx, now.Add(2*time.Hour), 10)
	if err != nil || len(expired) != 1 {
		t.Fatalf("ListExpiredUploadSessions = %d, %v", len(expired), err)
	}
	if err := repo.DeleteUploadSession(ctx, id); err != nil {
		t.Fatalf("DeleteUploadSession: %v", err)
	}
	if _, err := repo.GetUploadSession(ctx, id); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("session after delete = %v", err)
	}
}

func TestListBlobsAfter(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	var hashes [][32]byte
	for i := 1; i <= 3; i++ {
		var h [32]byte
		h[0] = byte(i)
		hashes = append(hashes, h)
		if _, err := pool.Exec(ctx, `INSERT INTO blobs (hash,size_bytes,stored_bytes,codec,ref_count,created_at)
			VALUES ($1,$2,$3,0,1,now())`, h[:], i*10, i*20); err != nil {
			t.Fatalf("insert blob %d: %v", i, err)
		}
	}
	first, err := repo.ListBlobsAfter(ctx, nil, 2)
	if err != nil || len(first) != 2 || first[0].Hash != hashes[0] || first[1].Hash != hashes[1] {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	next, err := repo.ListBlobsAfter(ctx, &first[1].Hash, 2)
	if err != nil || len(next) != 1 || next[0].Hash != hashes[2] {
		t.Fatalf("next page = %+v, %v", next, err)
	}
	if next[0].Size != 30 || next[0].StoredSize != 60 {
		t.Fatalf("blob fields = %+v", next[0])
	}
}

func TestSessionListingAndRevocation(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	key := createKey(t, repo)
	now := time.Now().UTC().Truncate(time.Microsecond)
	ids := make([]uuid.UUID, 0, 2)
	for i, ua := range []string{"laptop", "phone"} {
		_, hash, prefix, err := auth.GenerateSessionToken()
		if err != nil {
			t.Fatal(err)
		}
		session := domain.Session{
			ID: uuid.New(), UserID: key.UserID, TokenHash: hash, TokenPrefix: prefix,
			CreatedAt: now.Add(time.Duration(i) * time.Second), ExpiresAt: now.Add(time.Hour),
			LastSeenAt: &now, UserAgent: ua, RemoteAddr: "127.0.0.1",
		}
		if err := repo.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, session.ID)
	}
	sessions, err := repo.ListSessions(ctx, key.UserID, now, 10)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ListSessions = %d, %v", len(sessions), err)
	}
	if sessions[0].UserAgent != "phone" || sessions[0].RemoteAddr != "127.0.0.1" {
		t.Fatalf("latest session = %+v", sessions[0])
	}
	if ok, err := repo.RevokeSessionForUser(ctx, ids[1], uuid.New(), now); err != nil || ok {
		t.Fatalf("foreign revoke = %v, %v", ok, err)
	}
	if n, err := repo.RevokeOtherSessions(ctx, key.UserID, ids[1], now); err != nil || n != 1 {
		t.Fatalf("RevokeOtherSessions = %d, %v", n, err)
	}
	sessions, err = repo.ListSessions(ctx, key.UserID, now, 10)
	if err != nil || len(sessions) != 1 || sessions[0].ID != ids[1] {
		t.Fatalf("remaining sessions = %+v, %v", sessions, err)
	}
}
